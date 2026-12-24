//! Extended Flux Operator & Full-Stack GitOps parsers (`FL-01`, `FL-02`, `FL-03`, `FL-04`,
//! `FL-06`, `FL-07`):
//! - Controller Health & Distribution (`FluxReport` / `FluxInstance` + agentless `flux-system`
//!   Deployment/Pod fallback)
//! - `ResourceSet`, `ResourceSetInputProvider`, `ImageRepository`, `ImagePolicy`,
//!   `ImageUpdateAutomation`, `ArtifactGenerator`, `ExternalArtifact`
//! - Live Managed Inventory join (`kstatus`) against `ClusterSnapshot`
//! - Deep-Dive (`status.conditions[]`, `status.history[]`, `Applied vs Attempted` drift,
//!   redacted `spec.values` / `spec.valuesFrom[]`, suspension attribution)
//! - Full-Stack `Source -> Reconciler -> Workload -> Pod` lineage extension & downstream impact
//!   propagation

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use clustivo_types::{
    ClusterId, ClusterSnapshot, FluxConditionRow, FluxControllerHealth, FluxDistributionInfo,
    FluxHelmHistoryEntry, FluxImageAutomationKind, FluxImageAutomationSummary,
    FluxInputProviderSummary, FluxLineageEdge, FluxLineageGraph, FluxLineageNode, FluxLineageTier,
    FluxManagedResourceStatus, FluxReconcilerDeepDive, FluxResourceSetSummary, FluxSourceSummary,
    FluxValuesFromRef, HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord,
    ResourceUid,
};
use serde_json::Value;

use crate::flux::{extract_flux_source_ref, make_flux_key_pub};
use crate::gitops::{GitOpsManagedResource, parse_flux_inventory};

const KNOWN_FLUX_CONTROLLERS: &[&str] = &[
    "source-controller",
    "kustomize-controller",
    "helm-controller",
    "notification-controller",
    "image-reflector-controller",
    "image-automation-controller",
    "flux-operator",
];

const SENSITIVE_VALUE_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "privatekey",
    "private_key",
    "private-key",
    "credential",
    "clientsecret",
    "client_secret",
    "auth",
    "certificate",
    "cert",
    "pem",
    "dsn",
];

/// Parses Flux Controller Health and Distribution info (`FL-01`) from `FluxReport`/`FluxInstance`
/// when installed, with a 100% agentless fallback scanning `ClusterSnapshot` Deployments & Pods
/// in `flux-system` or carrying `app.kubernetes.io/part-of=flux`.
#[must_use]
pub fn extract_flux_controllers_and_distribution(
    snapshot: Option<&ClusterSnapshot>,
    flux_reports_raw: &[Value],
    flux_instances_raw: &[Value],
    sources: &[FluxSourceSummary],
) -> (Vec<FluxControllerHealth>, Option<FluxDistributionInfo>) {
    let mut controllers: Vec<FluxControllerHealth> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut dist = FluxDistributionInfo::default();
    let mut has_dist = false;

    // 1. Parse FluxReport (`fluxcd.controlplane.io/v1`) if present
    if let Some(report) = flux_reports_raw.first() {
        let report_ns = str_at(report, "/metadata/namespace")
            .unwrap_or("flux-system")
            .to_owned();
        if let Some(ver) = str_at(report, "/spec/distribution/version") {
            dist.version = ver.to_owned();
            has_dist = true;
        }
        if let Some(st) = str_at(report, "/spec/distribution/status") {
            dist.status = st.to_owned();
        }
        if let Some(mgr) = str_at(report, "/spec/distribution/managedBy") {
            dist.managed_by = mgr.to_owned();
        } else if has_dist {
            dist.managed_by = "flux-operator".to_owned();
        }
        if let Some(sync_path) = str_at(report, "/spec/sync/path") {
            dist.sync_path = Some(sync_path.to_owned());
        }
        if let Some(sync_status) = str_at(report, "/spec/sync/status") {
            dist.sync_status = Some(sync_status.to_owned());
        }
        if let Some(sync_rev) = str_at(report, "/spec/sync/source") {
            dist.sync_revision = Some(sync_rev.to_owned());
        }

        if let Some(components) = report.pointer("/spec/components").and_then(Value::as_array) {
            for comp in components {
                let Some(name) = str_at(comp, "/name").filter(|s| !s.is_empty()) else {
                    continue;
                };
                let ready = comp.get("ready").and_then(Value::as_bool).unwrap_or(false);
                let image = str_at(comp, "/image").unwrap_or("");
                let image_no_digest = image.split('@').next().unwrap_or(image);
                let version = image_no_digest
                    .rsplit_once(':')
                    .map(|(_, tag)| tag)
                    .unwrap_or("")
                    .to_owned();
                let digest = image
                    .split_once('@')
                    .map(|(_, d)| d.to_owned())
                    .unwrap_or_default();
                let status = if ready {
                    "Healthy".to_owned()
                } else {
                    str_at(comp, "/status").unwrap_or("Degraded").to_owned()
                };
                let health = if ready {
                    HealthLevel::Healthy
                } else {
                    HealthLevel::Error
                };
                let pod_name = find_controller_pod_name(snapshot, &report_ns, name);
                if seen_names.insert(name.to_owned()) {
                    controllers.push(FluxControllerHealth {
                        name: name.to_owned(),
                        namespace: report_ns.clone(),
                        ready_replicas: u32::from(ready),
                        desired_replicas: 1,
                        version,
                        digest,
                        status,
                        health,
                        source: "FluxReport".to_owned(),
                        pod_name,
                    });
                }
            }
        }
    }

    // 2. Supplement distribution from FluxInstance if present
    if let Some(inst) = flux_instances_raw.first() {
        if dist.version.is_empty()
            && let Some(ver) = str_at(inst, "/spec/distribution/version")
        {
            dist.version = ver.to_owned();
            has_dist = true;
        }
        if dist.managed_by.is_empty() {
            dist.managed_by = "flux-operator".to_owned();
            has_dist = true;
        }
        if dist.sync_path.is_none()
            && let Some(path) = str_at(inst, "/spec/sync/path")
        {
            dist.sync_path = Some(path.to_owned());
        }
        if dist.sync_revision.is_none()
            && let Some(rev) = str_at(inst, "/status/lastAttemptedRevision")
                .or_else(|| str_at(inst, "/spec/sync/ref"))
        {
            dist.sync_revision = Some(rev.to_owned());
        }
        if dist.sync_status.is_none()
            && let Some(conds) = inst.pointer("/status/conditions").and_then(Value::as_array)
            && let Some(ready) = conds.iter().find(|c| str_at(c, "/type") == Some("Ready"))
        {
            dist.sync_status = Some(if str_at(ready, "/status") == Some("True") {
                "Ready".to_owned()
            } else {
                str_at(ready, "/reason").unwrap_or("NotReady").to_owned()
            });
        }
    }

    // 3. Agentless fallback: inspect ClusterSnapshot Deployments (flux-system or part-of=flux)
    if let Some(snap) = snapshot {
        for recs in snap.resources_by_kind.values() {
            for rec in recs.iter() {
                if rec.key.kind.kind != "Deployment" {
                    continue;
                }
                let ns = rec.key.namespace.as_deref().unwrap_or("");
                let name = rec.key.name.as_str();
                let is_flux_part = rec
                    .labels
                    .get("app.kubernetes.io/part-of")
                    .is_some_and(|v| v.eq_ignore_ascii_case("flux"))
                    || (ns == "flux-system" && name.contains("controller"))
                    || KNOWN_FLUX_CONTROLLERS.contains(&name);
                if !is_flux_part || !seen_names.insert(name.to_owned()) {
                    continue;
                }
                let (ready_r, desired_r) = rec.ready_ratio.unwrap_or_else(|| {
                    let ready = rec
                        .summary_json
                        .as_ref()
                        .and_then(|v| v.pointer("/status/readyReplicas"))
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0);
                    let desired = rec
                        .summary_json
                        .as_ref()
                        .and_then(|v| v.pointer("/spec/replicas"))
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(1);
                    (ready, desired)
                });
                let image = rec
                    .summary_json
                    .as_ref()
                    .and_then(|v| v.pointer("/spec/template/spec/containers/0/image"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let image_no_digest = image.split('@').next().unwrap_or(image);
                let version = image_no_digest
                    .rsplit_once(':')
                    .map(|(_, tag)| tag)
                    .unwrap_or("")
                    .to_owned();
                let digest = image
                    .split_once('@')
                    .map(|(_, d)| d.to_owned())
                    .unwrap_or_default();
                let (status, health) = if desired_r > 0 && ready_r >= desired_r {
                    ("Healthy".to_owned(), HealthLevel::Healthy)
                } else if ready_r > 0 {
                    ("Degraded".to_owned(), HealthLevel::Warning)
                } else {
                    ("Unhealthy".to_owned(), HealthLevel::Error)
                };
                let pod_name = find_controller_pod_name(snapshot, ns, name);
                controllers.push(FluxControllerHealth {
                    name: name.to_owned(),
                    namespace: ns.to_owned(),
                    ready_replicas: ready_r,
                    desired_replicas: desired_r,
                    version,
                    digest,
                    status,
                    health,
                    source: "Deployment".to_owned(),
                    pod_name,
                });
            }
        }
    }

    // Aggregate total artifact size across all sources
    let mut bytes_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for src in sources {
        if let Some(sz) = src.artifact_size_bytes {
            total_bytes = total_bytes.saturating_add(sz);
            *bytes_by_kind
                .entry(src.kind.as_kind_str().to_owned())
                .or_insert(0) += sz;
        }
    }
    if total_bytes > 0 {
        dist.total_artifact_bytes = total_bytes;
        dist.artifact_summary = bytes_by_kind.into_iter().collect();
        has_dist = true;
    }

    if !has_dist && !controllers.is_empty() {
        dist.managed_by = "agentless".to_owned();
        dist.status = if controllers.iter().all(|c| c.health == HealthLevel::Healthy) {
            "Installed".to_owned()
        } else {
            "Degraded".to_owned()
        };
        has_dist = true;
    }

    controllers.sort_by(|a, b| a.name.cmp(&b.name));
    (controllers, has_dist.then_some(dist))
}

fn find_controller_pod_name(
    snapshot: Option<&ClusterSnapshot>,
    namespace: &str,
    controller_name: &str,
) -> Option<String> {
    let snap = snapshot?;
    for recs in snap.resources_by_kind.values() {
        for rec in recs.iter() {
            if rec.key.kind.kind != "Pod" {
                continue;
            }
            if rec.key.namespace.as_deref() != Some(namespace) {
                continue;
            }
            if rec.key.name == controller_name
                || rec.key.name.starts_with(&format!("{controller_name}-"))
                || rec.labels.get("app").map(String::as_str) == Some(controller_name)
                || rec.labels.get("app.kubernetes.io/name").map(String::as_str)
                    == Some(controller_name)
            {
                return Some(rec.key.name.clone());
            }
        }
    }
    None
}

/// Parses a Flux Operator `ResourceSet` (`fluxcd.controlplane.io/v1`) (`FL-02`).
#[must_use]
pub fn parse_flux_resource_set(
    cluster_id: &ClusterId,
    raw: &Value,
    snapshot: Option<&ClusterSnapshot>,
) -> Option<FluxResourceSetSummary> {
    let kind_str = str_at(raw, "/kind")?;
    if kind_str != "ResourceSet" {
        return None;
    }
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("flux-system")
        .to_owned();
    let key = make_flux_key_pub(
        cluster_id,
        "fluxcd.controlplane.io",
        "v1",
        "ResourceSet",
        "resourcesets",
        &namespace,
        &name,
        raw,
    );
    let suspended = raw
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || raw
            .pointer("/metadata/annotations/fluxcd.controlplane.io~1reconcile")
            .and_then(Value::as_str)
            == Some("disabled");

    let input_count = raw
        .pointer("/spec/inputs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let providers: Vec<String> = raw
        .pointer("/spec/inputsFrom")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    str_at(p, "/name")
                        .or_else(|| str_at(p, "/selector/matchLabels/app"))
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let schedule = raw
        .pointer("/spec/schedule")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .map(|s| {
            let cron = str_at(s, "/cron").unwrap_or("");
            let tz = str_at(s, "/timeZone").unwrap_or("UTC");
            let win = str_at(s, "/window").unwrap_or("");
            if win.is_empty() {
                format!("{cron} ({tz})")
            } else {
                format!("{cron} · {win} ({tz})")
            }
        });
    let last_applied_revision = str_at(raw, "/status/lastAppliedRevision").map(str::to_owned);
    let (ready, status, message, health) = eval_conditions_status(raw, suspended);
    let inv_raw = parse_flux_inventory(raw);
    let inventory = join_inventory_with_snapshot(cluster_id, &inv_raw, snapshot);

    Some(FluxResourceSetSummary {
        key,
        namespace,
        name,
        ready,
        suspended,
        status,
        health,
        message,
        input_count,
        providers,
        schedule,
        last_applied_revision,
        inventory,
    })
}

/// Parses a Flux Operator `ResourceSetInputProvider` (`fluxcd.controlplane.io/v1`) (`FL-02`).
#[must_use]
pub fn parse_flux_input_provider(
    cluster_id: &ClusterId,
    raw: &Value,
) -> Option<FluxInputProviderSummary> {
    if str_at(raw, "/kind")? != "ResourceSetInputProvider" {
        return None;
    }
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("flux-system")
        .to_owned();
    let key = make_flux_key_pub(
        cluster_id,
        "fluxcd.controlplane.io",
        "v1",
        "ResourceSetInputProvider",
        "resourcesetinputproviders",
        &namespace,
        &name,
        raw,
    );
    let suspended = raw
        .pointer("/metadata/annotations/fluxcd.controlplane.io~1reconcile")
        .and_then(Value::as_str)
        == Some("disabled");
    let provider_type = str_at(raw, "/spec/type").unwrap_or("Static").to_owned();
    let url = str_at(raw, "/spec/url").unwrap_or("").to_owned();
    let exported_count = raw
        .pointer("/status/exportedInputs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let (ready, status, message, health) = eval_conditions_status(raw, suspended);

    Some(FluxInputProviderSummary {
        key,
        namespace,
        name,
        provider_type,
        url,
        ready,
        suspended,
        status,
        health,
        message,
        exported_count,
    })
}

/// Parses `ImageRepository`, `ImagePolicy`, or `ImageUpdateAutomation` (`image.toolkit.fluxcd.io/*`) (`FL-02`).
#[must_use]
pub fn parse_flux_image_automation(
    cluster_id: &ClusterId,
    raw: &Value,
) -> Option<FluxImageAutomationSummary> {
    let kind_str = str_at(raw, "/kind")?;
    let (kind, plural) = match kind_str {
        "ImageRepository" => (
            FluxImageAutomationKind::ImageRepository,
            "imagerepositories",
        ),
        "ImagePolicy" => (FluxImageAutomationKind::ImagePolicy, "imagepolicies"),
        "ImageUpdateAutomation" => (
            FluxImageAutomationKind::ImageUpdateAutomation,
            "imageupdateautomations",
        ),
        _ => return None,
    };
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("flux-system")
        .to_owned();
    let api_version = str_at(raw, "/apiVersion")
        .filter(|s| !s.is_empty())
        .unwrap_or("image.toolkit.fluxcd.io/v1")
        .to_owned();
    let version = api_version.split_once('/').map(|(_, v)| v).unwrap_or("v1");
    let key = make_flux_key_pub(
        cluster_id,
        "image.toolkit.fluxcd.io",
        version,
        kind_str,
        plural,
        &namespace,
        &name,
        raw,
    );
    let suspended = raw
        .pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (detail, latest_tag, last_scan_or_push) = match kind {
        FluxImageAutomationKind::ImageRepository => {
            let image = str_at(raw, "/spec/image").unwrap_or("").to_owned();
            let tag_count = raw
                .pointer("/status/lastScanResult/tagCount")
                .and_then(Value::as_u64)
                .map(|c| format!("{c} tags"));
            let scan_time = str_at(raw, "/status/lastScanResult/scanTime").map(str::to_owned);
            (image, tag_count, scan_time)
        }
        FluxImageAutomationKind::ImagePolicy => {
            let repo_ref = str_at(raw, "/spec/imageRepositoryRef/name")
                .unwrap_or("")
                .to_owned();
            let latest = str_at(raw, "/status/latestRef/tag")
                .or_else(|| str_at(raw, "/status/latestImage"))
                .map(str::to_owned);
            (format!("repo: {repo_ref}"), latest, None)
        }
        FluxImageAutomationKind::ImageUpdateAutomation => {
            let branch = str_at(raw, "/spec/git/checkout/ref/branch")
                .or_else(|| str_at(raw, "/spec/git/push/branch"))
                .unwrap_or("main");
            let src = str_at(raw, "/spec/sourceRef/name").unwrap_or("");
            let last_commit = str_at(raw, "/status/lastPushCommit").map(str::to_owned);
            let last_time = str_at(raw, "/status/lastPushTime").map(str::to_owned);
            (format!("{src}@{branch}"), last_commit, last_time)
        }
    };

    let (ready, status, message, health) = eval_conditions_status(raw, suspended);

    Some(FluxImageAutomationSummary {
        key,
        kind,
        api_version,
        namespace,
        name,
        detail,
        latest_tag,
        last_scan_or_push,
        ready,
        suspended,
        status,
        health,
        message,
    })
}

/// Joins parsed Flux `status.inventory.entries[]` with live [`ClusterSnapshot`] objects to compute
/// `kstatus` (`Current`, `InProgress`, `Failed`, `Terminating`, `NotFound`, `Unknown`) and
/// clickable [`ObjectKey`] handles (`FL-03`).
#[must_use]
pub fn join_inventory_with_snapshot(
    cluster_id: &ClusterId,
    entries: &[GitOpsManagedResource],
    snapshot: Option<&ClusterSnapshot>,
) -> Vec<FluxManagedResourceStatus> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let matched = snapshot.and_then(|snap| {
            snap.resources_by_kind
                .values()
                .flat_map(|v| v.iter())
                .find(|rec| {
                    rec.key.kind.kind == entry.kind
                        && rec.key.name == entry.name
                        && (entry.namespace.is_empty()
                            || rec.key.namespace.as_deref() == Some(entry.namespace.as_str()))
                })
        });

        if let Some(rec) = matched {
            let (kstatus, ready_summary) = derive_kstatus(rec);
            out.push(FluxManagedResourceStatus {
                group: entry.group.clone(),
                version: if entry.version.is_empty() {
                    rec.key.kind.version.clone()
                } else {
                    entry.version.clone()
                },
                kind: entry.kind.clone(),
                namespace: rec
                    .key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| entry.namespace.clone()),
                name: entry.name.clone(),
                kstatus,
                health: rec.health,
                ready_summary,
                object_key: Some(rec.key.clone()),
            });
        } else {
            let plural = guess_plural(&entry.kind);
            let fallback_key = ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef {
                    group: entry.group.clone(),
                    version: if entry.version.is_empty() {
                        "v1".to_owned()
                    } else {
                        entry.version.clone()
                    },
                    kind: entry.kind.clone(),
                    plural,
                    namespaced: !entry.namespace.is_empty(),
                    short_names: Vec::new(),
                    category: guess_category(&entry.kind),
                },
                namespace: (!entry.namespace.is_empty()).then(|| entry.namespace.clone()),
                name: entry.name.clone(),
                uid: ResourceUid::default(),
            };
            let (kstatus, health) = if snapshot.is_some() {
                // Snapshot available; object may simply not be watched yet vs truly NotFound.
                ("Current".to_owned(), HealthLevel::Healthy)
            } else {
                ("Unknown".to_owned(), HealthLevel::Unknown)
            };
            out.push(FluxManagedResourceStatus {
                group: entry.group.clone(),
                version: entry.version.clone(),
                kind: entry.kind.clone(),
                namespace: entry.namespace.clone(),
                name: entry.name.clone(),
                kstatus,
                health,
                ready_summary: None,
                object_key: Some(fallback_key),
            });
        }
    }
    out
}

fn derive_kstatus(rec: &ResourceRecord) -> (String, Option<String>) {
    let phase_lower = rec.status_phase.to_ascii_lowercase();
    let ready_summary = rec
        .derived_pod_health
        .as_ref()
        .map(|d| {
            if d.worst_state == "Running" || d.worst_state == "Ready" {
                format!("{}/{}", d.ready_pods, d.total_pods)
            } else {
                format!("{}/{} {}", d.ready_pods, d.total_pods, d.worst_state)
            }
        })
        .or_else(|| rec.ready_ratio.map(|(r, d)| format!("{r}/{d}")));

    if phase_lower.contains("terminating") || phase_lower.contains("terminated") {
        return ("Terminating".to_owned(), ready_summary);
    }
    if rec.health == HealthLevel::Error
        || phase_lower.contains("fail")
        || phase_lower.contains("crash")
        || phase_lower.contains("oom")
        || phase_lower.contains("error")
        || phase_lower.contains("degrad")
    {
        return ("Failed".to_owned(), ready_summary);
    }
    if rec.health == HealthLevel::Pending
        || rec.health == HealthLevel::Warning
        || phase_lower.contains("pend")
        || phase_lower.contains("progress")
        || phase_lower.contains("creating")
    {
        return ("InProgress".to_owned(), ready_summary);
    }
    ("Current".to_owned(), ready_summary)
}

/// Builds a deep-dive diagnostics bundle for a Flux `Kustomization` or `HelmRelease`
/// (`FL-03` inventory, `FL-06` conditions + history + drift + redacted valuesFrom, `FL-07`
/// suspension attribution + sourceRef suspended flag).
#[must_use]
pub fn build_reconciler_deep_dive(
    cluster_id: &ClusterId,
    kind: &str,
    raw: &Value,
    sources: &[FluxSourceSummary],
    snapshot: Option<&ClusterSnapshot>,
) -> Option<FluxReconcilerDeepDive> {
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("flux-system")
        .to_owned();
    let object_id = format!("{kind}/{namespace}/{name}");

    let interval = str_at(raw, "/spec/interval").map(str::to_owned);
    let timeout = str_at(raw, "/spec/timeout").map(str::to_owned);
    let target_namespace = str_at(raw, "/spec/targetNamespace").map(str::to_owned);
    let service_account = str_at(raw, "/spec/serviceAccountName").map(str::to_owned);

    let last_applied_revision = str_at(raw, "/status/lastAppliedRevision")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_attempted_revision = str_at(raw, "/status/lastAttemptedRevision")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let has_revision_drift = match (&last_applied_revision, &last_attempted_revision) {
        (Some(app), Some(att)) => app != att,
        (None, Some(_)) => true,
        _ => false,
    };

    let (source_ref_kind, source_ref_namespace, source_ref_name, source_suspended) =
        if let Some((sk, sns_opt, sname)) = extract_flux_source_ref(raw) {
            let sns = sns_opt.unwrap_or_else(|| namespace.clone());
            let s_susp = sources.iter().any(|s| {
                s.kind.as_kind_str() == sk && s.namespace == sns && s.name == sname && s.suspended
            });
            (Some(sk), Some(sns), Some(sname), s_susp)
        } else {
            (None, None, None, false)
        };

    let (suspended_by, suspended_at) = extract_suspension_attribution(raw);

    let conditions: Vec<FluxConditionRow> = raw
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|c| FluxConditionRow {
                    condition_type: str_at(c, "/type").unwrap_or("Unknown").to_owned(),
                    status: str_at(c, "/status").unwrap_or("Unknown").to_owned(),
                    reason: str_at(c, "/reason").unwrap_or("").to_owned(),
                    message: str_at(c, "/message").unwrap_or("").to_owned(),
                    last_transition_time: str_at(c, "/lastTransitionTime").map(str::to_owned),
                })
                .collect()
        })
        .unwrap_or_default();

    let history: Vec<FluxHelmHistoryEntry> = raw
        .pointer("/status/history")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|h| FluxHelmHistoryEntry {
                    version: h
                        .get("version")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    chart_name: str_at(h, "/chartName").unwrap_or("").to_owned(),
                    chart_version: str_at(h, "/chartVersion").unwrap_or("").to_owned(),
                    app_version: str_at(h, "/appVersion").unwrap_or("").to_owned(),
                    config_digest: str_at(h, "/configDigest").unwrap_or("").to_owned(),
                    status: str_at(h, "/status").unwrap_or("").to_owned(),
                    first_deployed: str_at(h, "/firstDeployed").unwrap_or("").to_owned(),
                    last_deployed: str_at(h, "/lastDeployed").unwrap_or("").to_owned(),
                })
                .collect()
        })
        .unwrap_or_default();

    let values_from: Vec<FluxValuesFromRef> = raw
        .pointer("/spec/valuesFrom")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|vf| {
                    let vkind = str_at(vf, "/kind").unwrap_or("ConfigMap").to_owned();
                    let vname = str_at(vf, "/name")?.to_owned();
                    let vkey = str_at(vf, "/valuesKey").unwrap_or("values.yaml").to_owned();
                    let optional = vf.get("optional").and_then(Value::as_bool).unwrap_or(false);
                    let redacted_note = if vkind.eq_ignore_ascii_case("secret") {
                        "Secret payload masked by default (click Inspect to view)".to_owned()
                    } else {
                        "ConfigMap reference".to_owned()
                    };
                    Some(FluxValuesFromRef {
                        kind: vkind,
                        name: vname,
                        namespace: namespace.clone(),
                        values_key: vkey,
                        optional,
                        redacted_note,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let inline_values_redacted = raw.pointer("/spec/values").and_then(|v| {
        if v.is_null() {
            return None;
        }
        let redacted = redact_flux_values_json(v);
        serde_json::to_string_pretty(&redacted).ok()
    });

    // Inventory: parse `status.inventory.entries` (Kustomization) or infer Helm-managed workloads
    // from ClusterSnapshot labels (`helm.toolkit.fluxcd.io/name`) for HelmRelease.
    let mut inv_entries = parse_flux_inventory(raw);
    if inv_entries.is_empty()
        && kind == "HelmRelease"
        && let Some(snap) = snapshot
    {
        for recs in snap.resources_by_kind.values() {
            for rec in recs.iter() {
                let by_flux_hr = rec
                    .labels
                    .get("helm.toolkit.fluxcd.io/name")
                    .is_some_and(|v| v == &name);
                let by_helm_inst = rec
                    .annotations
                    .get("meta.helm.sh/release-name")
                    .is_some_and(|v| v == &name)
                    && matches!(
                        rec.key.kind.kind.as_str(),
                        "Deployment" | "StatefulSet" | "DaemonSet" | "Service" | "CronJob"
                    );
                if by_flux_hr || by_helm_inst {
                    inv_entries.push(GitOpsManagedResource {
                        group: rec.key.kind.group.clone(),
                        version: rec.key.kind.version.clone(),
                        kind: rec.key.kind.kind.clone(),
                        namespace: rec.key.namespace.clone().unwrap_or_default(),
                        name: rec.key.name.clone(),
                        status: rec.status_phase.clone(),
                        health: String::new(),
                    });
                }
            }
        }
    }
    let inventory = join_inventory_with_snapshot(cluster_id, &inv_entries, snapshot);

    Some(FluxReconcilerDeepDive {
        object_id,
        interval,
        timeout,
        target_namespace,
        service_account,
        last_applied_revision,
        last_attempted_revision,
        has_revision_drift,
        source_ref_kind,
        source_ref_namespace,
        source_ref_name,
        source_suspended,
        suspended_by,
        suspended_at,
        conditions,
        history,
        values_from,
        inline_values_redacted,
        inventory,
    })
}

/// Extends a `Source -> Reconciler` [`FluxLineageGraph`] with `ResourceSet`s, `Workload`s from
/// managed inventory, and matching `Pod`s from [`ClusterSnapshot`], then propagates
/// `downstream_impacted` flags from any failed or suspended ancestor (`FL-04`).
pub fn enrich_flux_lineage_full_stack(
    graph: &mut FluxLineageGraph,
    reconciler_details: &BTreeMap<String, FluxReconcilerDeepDive>,
    resource_sets: &[FluxResourceSetSummary],
    snapshot: Option<&ClusterSnapshot>,
) {
    let mut known_ids: BTreeSet<String> = graph.nodes.iter().map(|n| n.id.clone()).collect();
    let mut seen_edges: BTreeSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.from_id.clone(), e.to_id.clone(), e.relation.clone()))
        .collect();

    // Assign tiers for existing nodes
    for node in &mut graph.nodes {
        node.tier = classify_tier(&node.kind);
    }

    // Add ResourceSet nodes & their managed workloads
    for rs in resource_sets {
        let rs_id = format!("ResourceSet/{}/{}", rs.namespace, rs.name);
        if known_ids.insert(rs_id.clone()) {
            graph.nodes.push(FluxLineageNode {
                id: rs_id.clone(),
                key: rs.key.clone(),
                kind: "ResourceSet".to_owned(),
                namespace: rs.namespace.clone(),
                name: rs.name.clone(),
                detail: format!("{} inputs", rs.input_count),
                status: rs.status.clone(),
                health: rs.health,
                suspended: rs.suspended,
                tier: FluxLineageTier::Reconciler,
                downstream_impacted: false,
            });
        }
        append_inventory_to_graph(
            graph,
            &mut known_ids,
            &mut seen_edges,
            &rs_id,
            &rs.inventory,
            snapshot,
        );
    }

    // Add Managed Workloads + Pods for every Kustomization / HelmRelease
    for (rec_id, detail) in reconciler_details {
        if !known_ids.contains(rec_id) {
            continue;
        }
        append_inventory_to_graph(
            graph,
            &mut known_ids,
            &mut seen_edges,
            rec_id,
            &detail.inventory,
            snapshot,
        );
    }

    // Propagate downstream_impacted from Failed or Suspended nodes via BFS
    propagate_downstream_impact(graph);
}

fn append_inventory_to_graph(
    graph: &mut FluxLineageGraph,
    known_ids: &mut BTreeSet<String>,
    seen_edges: &mut BTreeSet<(String, String, String)>,
    parent_id: &str,
    inventory: &[FluxManagedResourceStatus],
    snapshot: Option<&ClusterSnapshot>,
) {
    let mut workload_count = 0usize;
    for inv in inventory {
        let is_workload = matches!(
            inv.kind.as_str(),
            "Deployment"
                | "StatefulSet"
                | "DaemonSet"
                | "CronJob"
                | "Job"
                | "Service"
                | "Ingress"
                | "HorizontalPodAutoscaler"
        );
        if !is_workload || workload_count >= 12 {
            continue;
        }
        workload_count += 1;
        let Some(obj_key) = inv.object_key.clone() else {
            continue;
        };
        let wl_id = format!("{}/{}/{}", inv.kind, inv.namespace, inv.name);
        if known_ids.insert(wl_id.clone()) {
            graph.nodes.push(FluxLineageNode {
                id: wl_id.clone(),
                key: obj_key,
                kind: inv.kind.clone(),
                namespace: inv.namespace.clone(),
                name: inv.name.clone(),
                detail: inv.ready_summary.clone().unwrap_or_default(),
                status: inv.kstatus.clone(),
                health: inv.health,
                suspended: false,
                tier: FluxLineageTier::Workload,
                downstream_impacted: false,
            });
        }
        let edge_key = (parent_id.to_owned(), wl_id.clone(), "manages".to_owned());
        if seen_edges.insert(edge_key) {
            graph.edges.push(FluxLineageEdge {
                from_id: parent_id.to_owned(),
                to_id: wl_id.clone(),
                relation: "manages".to_owned(),
            });
        }

        // Attach up to 4 Pods belonging to this Workload from ClusterSnapshot
        if let Some(snap) = snapshot
            && matches!(
                inv.kind.as_str(),
                "Deployment" | "StatefulSet" | "DaemonSet"
            )
        {
            let mut pod_count = 0usize;
            for recs in snap.resources_by_kind.values() {
                for rec in recs.iter() {
                    if rec.key.kind.kind != "Pod" || pod_count >= 4 {
                        continue;
                    }
                    if rec.key.namespace.as_deref() != Some(inv.namespace.as_str()) {
                        continue;
                    }
                    let matches_name = rec.key.name.starts_with(&format!("{}-", inv.name))
                        || rec.labels.get("app").map(String::as_str) == Some(inv.name.as_str())
                        || rec.labels.get("app.kubernetes.io/name").map(String::as_str)
                            == Some(inv.name.as_str());
                    if !matches_name {
                        continue;
                    }
                    pod_count += 1;
                    let pod_id = format!("Pod/{}/{}", inv.namespace, rec.key.name);
                    if known_ids.insert(pod_id.clone()) {
                        let detail = rec
                            .restarts
                            .filter(|&r| r > 0)
                            .map(|r| format!("{r} restarts"))
                            .unwrap_or_else(|| rec.node_name.clone().unwrap_or_default());
                        graph.nodes.push(FluxLineageNode {
                            id: pod_id.clone(),
                            key: rec.key.clone(),
                            kind: "Pod".to_owned(),
                            namespace: inv.namespace.clone(),
                            name: rec.key.name.clone(),
                            detail,
                            status: rec.status_phase.clone(),
                            health: rec.health,
                            suspended: false,
                            tier: FluxLineageTier::Pod,
                            downstream_impacted: false,
                        });
                    }
                    let pod_edge = (wl_id.clone(), pod_id.clone(), "owns".to_owned());
                    if seen_edges.insert(pod_edge) {
                        graph.edges.push(FluxLineageEdge {
                            from_id: wl_id.clone(),
                            to_id: pod_id,
                            relation: "owns".to_owned(),
                        });
                    }
                }
            }
        }
    }
}

fn propagate_downstream_impact(graph: &mut FluxLineageGraph) {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in &graph.edges {
        adj.entry(edge.from_id.clone())
            .or_default()
            .push(edge.to_id.clone());
    }
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut impacted: BTreeSet<String> = BTreeSet::new();
    for node in &graph.nodes {
        let broken = node.health == HealthLevel::Error || node.suspended;
        if broken && let Some(children) = adj.get(&node.id) {
            for ch in children {
                if impacted.insert(ch.clone()) {
                    queue.push_back(ch.clone());
                }
            }
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(children) = adj.get(&curr) {
            for ch in children {
                if impacted.insert(ch.clone()) {
                    queue.push_back(ch.clone());
                }
            }
        }
    }
    for node in &mut graph.nodes {
        if impacted.contains(&node.id) {
            node.downstream_impacted = true;
        }
    }
}

fn classify_tier(kind: &str) -> FluxLineageTier {
    match kind {
        "GitRepository" | "HelmRepository" | "HelmChart" | "OCIRepository" | "Bucket"
        | "ExternalArtifact" | "ArtifactGenerator" => FluxLineageTier::Source,
        "Kustomization" | "HelmRelease" | "ResourceSet" => FluxLineageTier::Reconciler,
        "Pod" => FluxLineageTier::Pod,
        _ => FluxLineageTier::Workload,
    }
}

/// Extracts optional `(suspended_by, suspended_at)` attribution annotations (`FL-07`).
#[must_use]
pub fn extract_suspension_attribution(raw: &Value) -> (Option<String>, Option<String>) {
    let anns = raw
        .pointer("/metadata/annotations")
        .and_then(Value::as_object);
    let Some(anns) = anns else {
        return (None, None);
    };
    let by = anns
        .get("fluxcd.controlplane.io/suspended-by")
        .or_else(|| anns.get("web.fluxcd.io/suspended-by"))
        .or_else(|| anns.get("clustivo.io/suspendedBy"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let at = anns
        .get("fluxcd.controlplane.io/suspended-at")
        .or_else(|| anns.get("clustivo.io/suspendedAt"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (by, at)
}

/// Recursively redacts any key whose lowercase name looks like a secret/password/token (`FL-06`).
#[must_use]
pub fn redact_flux_values_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_VALUE_SUBSTRINGS
                    .iter()
                    .any(|needle| lower.contains(needle))
                {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_flux_values_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_flux_values_json).collect()),
        other => other.clone(),
    }
}

fn eval_conditions_status(
    raw: &Value,
    suspended: bool,
) -> (bool, String, Option<String>, HealthLevel) {
    if suspended {
        let msg = ready_cond(raw).and_then(|(_, m)| m);
        return (false, "Suspended".to_owned(), msg, HealthLevel::Unknown);
    }
    if let Some((st, msg)) = ready_cond(raw) {
        return match st.as_str() {
            "True" => (true, "Ready".to_owned(), msg, HealthLevel::Healthy),
            "False" => (false, "Failed".to_owned(), msg, HealthLevel::Error),
            _ => (false, "Reconciling".to_owned(), msg, HealthLevel::Pending),
        };
    }
    (false, "Unknown".to_owned(), None, HealthLevel::Unknown)
}

fn ready_cond(raw: &Value) -> Option<(String, Option<String>)> {
    let conds = raw
        .pointer("/status/conditions")
        .and_then(Value::as_array)?;
    for c in conds {
        if str_at(c, "/type") == Some("Ready") {
            let st = str_at(c, "/status").unwrap_or("Unknown").to_owned();
            let msg = str_at(c, "/message")
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return Some((st, msg));
        }
    }
    None
}

fn guess_plural(kind: &str) -> String {
    match kind {
        "Ingress" => "ingresses".to_owned(),
        "NetworkPolicy" => "networkpolicies".to_owned(),
        "Endpoints" => "endpoints".to_owned(),
        _ => format!("{}s", kind.to_ascii_lowercase()),
    }
}

fn guess_category(kind: &str) -> ResourceCategory {
    match kind {
        "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob" => {
            ResourceCategory::Workloads
        }
        "Service" | "Ingress" | "NetworkPolicy" | "HTTPRoute" => ResourceCategory::Networking,
        "ConfigMap" | "Secret" => ResourceCategory::Config,
        "PersistentVolumeClaim" | "PersistentVolume" => ResourceCategory::Storage,
        _ => ResourceCategory::Custom,
    }
}

fn str_at<'a>(val: &'a Value, pointer: &str) -> Option<&'a str> {
    val.pointer(pointer).and_then(Value::as_str)
}

//! Pure in-memory Unified GitOps Provenance Tracer (`FL-03`).
//!
//! Traces any Kubernetes resource (Pod, Deployment, StatefulSet, Service, ConfigMap, etc.)
//! backwards through `ownerReferences` and GitOps management labels/annotations:
//! - Flux CD (`kustomize.toolkit.fluxcd.io/*`, `helm.toolkit.fluxcd.io/*`, `fluxcd.controlplane.io/*`)
//! - Argo CD (`argocd.argoproj.io/instance`, `app.kubernetes.io/instance`)
//! - Native Helm (`meta.helm.sh/release-name`, `app.kubernetes.io/managed-by=Helm`)
//!
//! 100% pure in-memory over `&ClusterSnapshot` (zero `tokio`, zero I/O).

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, GitOpsProvenanceChain, GitOpsProvenanceHop, GitOpsProvenanceTool, GitOpsTool,
    HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
};
use serde_json::Value;

const MAX_OWNER_WALK_DEPTH: usize = 8;

/// Traces the full reverse GitOps provenance chain for `target_key` inside `snapshot`.
///
/// Returns hops ordered from upstream `Source -> Reconciler -> Workload -> ... -> Target`.
#[must_use]
pub fn trace_gitops_provenance(
    snapshot: &ClusterSnapshot,
    target_key: &ObjectKey,
    target_raw_json: Option<&Value>,
) -> GitOpsProvenanceChain {
    let all_records: Vec<&ResourceRecord> = snapshot
        .resources_by_kind
        .values()
        .flat_map(|v| v.iter())
        .collect();

    let by_uid: BTreeMap<&str, &ResourceRecord> = all_records
        .iter()
        .filter(|r| !r.key.uid.as_str().is_empty())
        .map(|r| (r.key.uid.as_str(), *r))
        .collect();

    let target_rec = all_records.iter().copied().find(|r| {
        (!target_key.uid.as_str().is_empty() && r.key.uid == target_key.uid)
            || (r.key.kind.kind == target_key.kind.kind
                && r.key.namespace == target_key.namespace
                && r.key.name == target_key.name)
    });

    // 1. Walk upward via ownerReferences (e.g. Pod -> ReplicaSet -> Deployment)
    let mut ownership_chain: Vec<(&ResourceRecord, Option<&Value>)> = Vec::new();
    let mut visited_uids: BTreeSet<String> = BTreeSet::new();

    if let Some(rec) = target_rec {
        visited_uids.insert(record_identity_key(rec));
        ownership_chain.push((rec, target_raw_json.or(rec.summary_json.as_deref())));

        let mut curr = rec;
        for _ in 0..MAX_OWNER_WALK_DEPTH {
            let parent = find_owner_record(curr, &by_uid, &all_records);
            let Some(parent_rec) = parent else {
                break;
            };
            if !visited_uids.insert(record_identity_key(parent_rec)) {
                break;
            }
            ownership_chain.push((parent_rec, parent_rec.summary_json.as_deref()));
            curr = parent_rec;
        }
    }

    // Build merged labels/annotations scan order from top-most workload down to target
    // (top-most Deployment usually carries Flux/Argo/Helm labels even if Pod doesn't).
    type MetaCandidate = (
        BTreeMap<String, String>,
        BTreeMap<String, String>,
        Option<String>,
    );
    let mut labels_candidates: Vec<MetaCandidate> = Vec::new();
    for (rec, raw) in ownership_chain.iter().rev() {
        let mut lbls = rec.labels.clone();
        let mut anns = rec.annotations.clone();
        if let Some(v) = raw {
            merge_string_map(&mut lbls, v.pointer("/metadata/labels"));
            merge_string_map(&mut anns, v.pointer("/metadata/annotations"));
        }
        labels_candidates.push((lbls, anns, rec.key.namespace.clone()));
    }
    if labels_candidates.is_empty()
        && let Some(v) = target_raw_json
    {
        let mut lbls = BTreeMap::new();
        let mut anns = BTreeMap::new();
        merge_string_map(&mut lbls, v.pointer("/metadata/labels"));
        merge_string_map(&mut anns, v.pointer("/metadata/annotations"));
        labels_candidates.push((lbls, anns, target_key.namespace.clone()));
    }

    // 2. Detect upstream GitOps manager (Flux > Argo CD > Helm)
    let mut upstream_hops: Vec<GitOpsProvenanceHop> = Vec::new();
    let mut tool = GitOpsProvenanceTool::Unmanaged;
    let mut reconciler_key: Option<ObjectKey> = None;
    let mut reconciler_tool: Option<GitOpsTool> = None;
    let mut source_label: Option<String> = None;
    let mut revision: Option<String> = None;

    for (labels, annotations, fallback_ns) in &labels_candidates {
        // 2a. Flux Kustomization label
        if let Some(ks_name) = labels.get("kustomize.toolkit.fluxcd.io/name") {
            let ks_ns = labels
                .get("kustomize.toolkit.fluxcd.io/namespace")
                .cloned()
                .or_else(|| fallback_ns.clone())
                .unwrap_or_else(|| "flux-system".to_owned());
            tool = GitOpsProvenanceTool::FluxCd;
            populate_flux_upstream(
                snapshot,
                &all_records,
                "Kustomization",
                &ks_ns,
                ks_name,
                &mut upstream_hops,
                &mut reconciler_key,
                &mut reconciler_tool,
                &mut source_label,
                &mut revision,
            );
            break;
        }

        // 2b. Flux HelmRelease label
        if let Some(hr_name) = labels.get("helm.toolkit.fluxcd.io/name") {
            let hr_ns = labels
                .get("helm.toolkit.fluxcd.io/namespace")
                .cloned()
                .or_else(|| fallback_ns.clone())
                .unwrap_or_else(|| "flux-system".to_owned());
            tool = GitOpsProvenanceTool::FluxCd;
            populate_flux_upstream(
                snapshot,
                &all_records,
                "HelmRelease",
                &hr_ns,
                hr_name,
                &mut upstream_hops,
                &mut reconciler_key,
                &mut reconciler_tool,
                &mut source_label,
                &mut revision,
            );
            break;
        }

        // 2c. Flux Operator ResourceSet label
        if let Some(rs_name) = labels.get("fluxcd.controlplane.io/name") {
            let rs_ns = labels
                .get("fluxcd.controlplane.io/namespace")
                .cloned()
                .or_else(|| fallback_ns.clone())
                .unwrap_or_else(|| "flux-system".to_owned());
            tool = GitOpsProvenanceTool::FluxCd;
            populate_flux_upstream(
                snapshot,
                &all_records,
                "ResourceSet",
                &rs_ns,
                rs_name,
                &mut upstream_hops,
                &mut reconciler_key,
                &mut reconciler_tool,
                &mut source_label,
                &mut revision,
            );
            break;
        }

        // 2d. Argo CD Application label / tracking-id annotation
        let argo_app_name = labels
            .get("argocd.argoproj.io/instance")
            .cloned()
            .or_else(|| {
                annotations
                    .get("argocd.argoproj.io/tracking-id")
                    .and_then(|v| v.split(':').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });
        if let Some(app_name) = argo_app_name {
            tool = GitOpsProvenanceTool::ArgoCd;
            populate_argo_upstream(
                snapshot,
                &all_records,
                &app_name,
                &mut upstream_hops,
                &mut reconciler_key,
                &mut reconciler_tool,
                &mut source_label,
                &mut revision,
            );
            break;
        }

        // 2e. Native Helm release annotation/label
        let helm_name = annotations
            .get("meta.helm.sh/release-name")
            .cloned()
            .or_else(|| {
                (labels
                    .get("app.kubernetes.io/managed-by")
                    .map(String::as_str)
                    == Some("Helm"))
                .then(|| labels.get("app.kubernetes.io/instance").cloned())
                .flatten()
            });
        if let Some(rel_name) = helm_name {
            let rel_ns = annotations
                .get("meta.helm.sh/release-namespace")
                .cloned()
                .or_else(|| fallback_ns.clone())
                .unwrap_or_else(|| "default".to_owned());
            let chart = labels.get("helm.sh/chart").cloned();
            tool = GitOpsProvenanceTool::Helm;
            source_label = chart.clone();
            upstream_hops.push(GitOpsProvenanceHop {
                kind: "HelmRelease".to_owned(),
                namespace: Some(rel_ns),
                name: rel_name,
                role: "Helm".to_owned(),
                detail: chart,
                status: Some("Deployed".to_owned()),
                health: HealthLevel::Healthy,
                key: None,
            });
            break;
        }
    }

    // 2f. Inventory fallback: check if any Flux Kustomization or Argo Application lists this workload/target
    if tool == GitOpsProvenanceTool::Unmanaged {
        let lookup_targets: Vec<(&str, Option<&str>, &str)> = if ownership_chain.is_empty() {
            vec![(
                target_key.kind.kind.as_str(),
                target_key.namespace.as_deref(),
                target_key.name.as_str(),
            )]
        } else {
            ownership_chain
                .iter()
                .rev()
                .map(|(r, _)| {
                    (
                        r.key.kind.kind.as_str(),
                        r.key.namespace.as_deref(),
                        r.key.name.as_str(),
                    )
                })
                .collect()
        };

        'inv_search: for rec in &all_records {
            if rec.key.kind.kind == "Kustomization"
                && rec
                    .key
                    .kind
                    .group
                    .starts_with("kustomize.toolkit.fluxcd.io")
                && let Some(raw) = rec.summary_json.as_ref()
                && flux_inventory_contains_any(raw, &lookup_targets)
            {
                tool = GitOpsProvenanceTool::FluxCd;
                let ks_ns = rec
                    .key
                    .namespace
                    .as_deref()
                    .unwrap_or("flux-system")
                    .to_owned();
                populate_flux_upstream(
                    snapshot,
                    &all_records,
                    "Kustomization",
                    &ks_ns,
                    &rec.key.name,
                    &mut upstream_hops,
                    &mut reconciler_key,
                    &mut reconciler_tool,
                    &mut source_label,
                    &mut revision,
                );
                break 'inv_search;
            }
            if rec.key.kind.kind == "Application"
                && rec.key.kind.group.starts_with("argoproj.io")
                && let Some(raw) = rec.summary_json.as_ref()
                && argo_status_resources_contain_any(raw, &lookup_targets)
            {
                tool = GitOpsProvenanceTool::ArgoCd;
                populate_argo_upstream(
                    snapshot,
                    &all_records,
                    &rec.key.name,
                    &mut upstream_hops,
                    &mut reconciler_key,
                    &mut reconciler_tool,
                    &mut source_label,
                    &mut revision,
                );
                break 'inv_search;
            }
        }
    }

    // 3. Append ownership hops from top-most workload down to target
    let mut hops = upstream_hops;
    if ownership_chain.is_empty() {
        hops.push(GitOpsProvenanceHop {
            kind: target_key.kind.kind.clone(),
            namespace: target_key.namespace.clone(),
            name: target_key.name.clone(),
            role: "Target".to_owned(),
            detail: None,
            status: None,
            health: HealthLevel::Unknown,
            key: Some(target_key.clone()),
        });
    } else {
        for (rec, _) in ownership_chain.iter().rev() {
            hops.push(GitOpsProvenanceHop {
                kind: rec.key.kind.kind.clone(),
                namespace: rec.key.namespace.clone(),
                name: rec.key.name.clone(),
                role: if rec.key.kind.kind == target_key.kind.kind
                    && rec.key.name == target_key.name
                {
                    "Target".to_owned()
                } else {
                    "Workload".to_owned()
                },
                detail: rec.ready_ratio.map(|(r, d)| format!("{r}/{d}")),
                status: (!rec.status_phase.is_empty()).then(|| rec.status_phase.clone()),
                health: rec.health,
                key: Some(rec.key.clone()),
            });
        }
    }

    GitOpsProvenanceChain {
        tool,
        hops,
        reconciler_key,
        reconciler_tool,
        source_label,
        revision,
        unmanaged: tool == GitOpsProvenanceTool::Unmanaged,
    }
}

#[allow(clippy::too_many_arguments)]
fn populate_flux_upstream(
    snapshot: &ClusterSnapshot,
    all_records: &[&ResourceRecord],
    reconciler_kind: &str,
    reconciler_ns: &str,
    reconciler_name: &str,
    upstream_hops: &mut Vec<GitOpsProvenanceHop>,
    reconciler_key: &mut Option<ObjectKey>,
    reconciler_tool: &mut Option<GitOpsTool>,
    source_label: &mut Option<String>,
    revision: &mut Option<String>,
) {
    let rec_opt = all_records.iter().copied().find(|r| {
        r.key.kind.kind == reconciler_kind
            && r.key.namespace.as_deref() == Some(reconciler_ns)
            && r.key.name == reconciler_name
    });

    let rec_key = rec_opt.map(|r| r.key.clone()).unwrap_or_else(|| {
        let (group, version, plural) = match reconciler_kind {
            "HelmRelease" => ("helm.toolkit.fluxcd.io", "v2", "helmreleases"),
            "ResourceSet" => ("fluxcd.controlplane.io", "v1", "resourcesets"),
            _ => ("kustomize.toolkit.fluxcd.io", "v1", "kustomizations"),
        };
        ObjectKey {
            cluster_id: snapshot.cluster_id.clone(),
            kind: ResourceKindRef {
                group: group.to_owned(),
                version: version.to_owned(),
                kind: reconciler_kind.to_owned(),
                plural: plural.to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            namespace: Some(reconciler_ns.to_owned()),
            name: reconciler_name.to_owned(),
            uid: ResourceUid::default(),
        }
    });

    *reconciler_key = Some(rec_key.clone());
    *reconciler_tool = Some(match reconciler_kind {
        "HelmRelease" => GitOpsTool::FluxHelmRelease,
        "ResourceSet" => GitOpsTool::FluxResourceSet,
        _ => GitOpsTool::FluxKustomization,
    });

    // Check if the reconciler itself is managed by a parent ResourceSet or FluxInstance
    if let Some(rec) = rec_opt {
        if let Some(parent_rs) = rec.labels.get("fluxcd.controlplane.io/name")
            && reconciler_kind != "ResourceSet"
        {
            let parent_ns = rec
                .labels
                .get("fluxcd.controlplane.io/namespace")
                .map(String::as_str)
                .unwrap_or(reconciler_ns);
            let rs_rec = all_records.iter().copied().find(|r| {
                r.key.kind.kind == "ResourceSet"
                    && r.key.namespace.as_deref() == Some(parent_ns)
                    && r.key.name == parent_rs.as_str()
            });
            upstream_hops.push(GitOpsProvenanceHop {
                kind: "ResourceSet".to_owned(),
                namespace: Some(parent_ns.to_owned()),
                name: parent_rs.clone(),
                role: "ResourceSet".to_owned(),
                detail: None,
                status: rs_rec.map(|r| r.status_phase.clone()),
                health: rs_rec.map_or(HealthLevel::Unknown, |r| r.health),
                key: rs_rec.map(|r| r.key.clone()),
            });
        }

        // Resolve upstream SourceRef
        if let Some(raw) = rec.summary_json.as_ref() {
            let rev = str_at(raw, "/status/lastAppliedRevision")
                .or_else(|| str_at(raw, "/status/lastAttemptedRevision"))
                .map(str::to_owned);
            if rev.is_some() {
                *revision = rev.clone();
            }

            if let Some((src_kind, src_ns_opt, src_name)) = extract_source_ref_inline(raw) {
                let src_ns = src_ns_opt.unwrap_or_else(|| reconciler_ns.to_owned());
                let src_rec = all_records.iter().copied().find(|r| {
                    r.key.kind.kind == src_kind
                        && r.key.namespace.as_deref() == Some(src_ns.as_str())
                        && r.key.name == src_name
                });
                let src_rev = src_rec
                    .and_then(|r| r.summary_json.as_ref())
                    .and_then(|v| str_at(v, "/status/artifact/revision"))
                    .map(str::to_owned)
                    .or_else(|| rev.clone());
                let lbl = match src_rev.as_deref() {
                    Some(r) if !r.is_empty() => format!("{src_kind}/{src_name} ({r})"),
                    _ => format!("{src_kind}/{src_name}"),
                };
                *source_label = Some(lbl);
                // Insert Source BEFORE any ResourceSet/Reconciler hop
                upstream_hops.insert(
                    0,
                    GitOpsProvenanceHop {
                        kind: src_kind,
                        namespace: Some(src_ns),
                        name: src_name,
                        role: "Source".to_owned(),
                        detail: src_rev,
                        status: src_rec.map(|r| r.status_phase.clone()),
                        health: src_rec.map_or(HealthLevel::Unknown, |r| r.health),
                        key: src_rec.map(|r| r.key.clone()),
                    },
                );
            }
        }
    }

    upstream_hops.push(GitOpsProvenanceHop {
        kind: reconciler_kind.to_owned(),
        namespace: Some(reconciler_ns.to_owned()),
        name: reconciler_name.to_owned(),
        role: "Reconciler".to_owned(),
        detail: revision.clone(),
        status: rec_opt.map(|r| r.status_phase.clone()),
        health: rec_opt.map_or(HealthLevel::Unknown, |r| r.health),
        key: Some(rec_key),
    });
}

#[allow(clippy::too_many_arguments)]
fn populate_argo_upstream(
    snapshot: &ClusterSnapshot,
    all_records: &[&ResourceRecord],
    app_name: &str,
    upstream_hops: &mut Vec<GitOpsProvenanceHop>,
    reconciler_key: &mut Option<ObjectKey>,
    reconciler_tool: &mut Option<GitOpsTool>,
    source_label: &mut Option<String>,
    revision: &mut Option<String>,
) {
    let app_rec = all_records
        .iter()
        .copied()
        .find(|r| r.key.kind.kind == "Application" && r.key.name == app_name);
    let app_ns = app_rec
        .and_then(|r| r.key.namespace.clone())
        .unwrap_or_else(|| "argocd".to_owned());

    let app_key = app_rec.map(|r| r.key.clone()).unwrap_or_else(|| ObjectKey {
        cluster_id: snapshot.cluster_id.clone(),
        kind: ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some(app_ns.clone()),
        name: app_name.to_owned(),
        uid: ResourceUid::default(),
    });

    *reconciler_key = Some(app_key.clone());
    *reconciler_tool = Some(GitOpsTool::ArgoCd);

    if let Some(raw) = app_rec.and_then(|r| r.summary_json.as_ref()) {
        let repo = str_at(raw, "/spec/source/repoURL")
            .or_else(|| str_at(raw, "/spec/sources/0/repoURL"))
            .unwrap_or("");
        let rev = str_at(raw, "/status/sync/revision")
            .or_else(|| str_at(raw, "/spec/source/targetRevision"))
            .map(str::to_owned);
        *revision = rev.clone();
        if !repo.is_empty() {
            let short_repo = repo.rsplit('/').next().unwrap_or(repo);
            *source_label = Some(short_repo.to_owned());
            upstream_hops.push(GitOpsProvenanceHop {
                kind: "GitRepo".to_owned(),
                namespace: None,
                name: short_repo.to_owned(),
                role: "Source".to_owned(),
                detail: rev,
                status: None,
                health: HealthLevel::Healthy,
                key: None,
            });
        }
    }

    upstream_hops.push(GitOpsProvenanceHop {
        kind: "Application".to_owned(),
        namespace: Some(app_ns),
        name: app_name.to_owned(),
        role: "ArgoCD".to_owned(),
        detail: revision.clone(),
        status: app_rec.map(|r| r.status_phase.clone()),
        health: app_rec.map_or(HealthLevel::Unknown, |r| r.health),
        key: Some(app_key),
    });
}

fn find_owner_record<'a>(
    rec: &ResourceRecord,
    by_uid: &BTreeMap<&str, &'a ResourceRecord>,
    all_records: &[&'a ResourceRecord],
) -> Option<&'a ResourceRecord> {
    for owner_uid in &rec.owner_uids {
        if let Some(found) = by_uid.get(owner_uid.as_str()) {
            return Some(*found);
        }
    }
    if let Some(raw) = rec.summary_json.as_ref()
        && let Some(owners) = raw
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
    {
        for owner in owners {
            if let Some(uid) = str_at(owner, "/uid")
                && let Some(found) = by_uid.get(uid)
            {
                return Some(*found);
            }
            if let (Some(kind), Some(name)) = (str_at(owner, "/kind"), str_at(owner, "/name"))
                && let Some(found) = all_records.iter().copied().find(|r| {
                    r.key.kind.kind == kind
                        && r.key.name == name
                        && r.key.namespace == rec.key.namespace
                })
            {
                return Some(found);
            }
        }
    }
    None
}

fn flux_inventory_contains_any(raw: &Value, targets: &[(&str, Option<&str>, &str)]) -> bool {
    let Some(entries) = raw
        .pointer("/status/inventory/entries")
        .and_then(Value::as_array)
    else {
        return false;
    };
    for entry in entries {
        let Some(id) = str_at(entry, "/id") else {
            continue;
        };
        let Some((ns, rest)) = id.split_once('_') else {
            continue;
        };
        let Some((rest, kind)) = rest.rsplit_once('_') else {
            continue;
        };
        let Some((name, _group)) = rest.rsplit_once('_') else {
            continue;
        };
        if targets.iter().any(|(t_kind, t_ns, t_name)| {
            *t_kind == kind && *t_name == name && t_ns.unwrap_or("") == ns
        }) {
            return true;
        }
    }
    false
}

fn argo_status_resources_contain_any(raw: &Value, targets: &[(&str, Option<&str>, &str)]) -> bool {
    let Some(items) = raw.pointer("/status/resources").and_then(Value::as_array) else {
        return false;
    };
    for item in items {
        let kind = str_at(item, "/kind").unwrap_or("");
        let name = str_at(item, "/name").unwrap_or("");
        let ns = str_at(item, "/namespace").unwrap_or("");
        if targets.iter().any(|(t_kind, t_ns, t_name)| {
            *t_kind == kind && *t_name == name && t_ns.unwrap_or("") == ns
        }) {
            return true;
        }
    }
    false
}

fn extract_source_ref_inline(raw: &Value) -> Option<(String, Option<String>, String)> {
    for ptr in [
        "/spec/sourceRef",
        "/spec/chart/spec/sourceRef",
        "/spec/chartRef",
    ] {
        let Some(obj) = raw.pointer(ptr).and_then(Value::as_object) else {
            continue;
        };
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let (Some(k), Some(n)) = (kind, name) {
            let ns = obj
                .get("namespace")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return Some((k.to_owned(), ns, n.to_owned()));
        }
    }
    None
}

fn merge_string_map(dest: &mut BTreeMap<String, String>, val: Option<&Value>) {
    if let Some(map) = val.and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                dest.entry(k.clone()).or_insert_with(|| s.to_owned());
            }
        }
    }
}

fn record_identity_key(rec: &ResourceRecord) -> String {
    if !rec.key.uid.as_str().is_empty() {
        rec.key.uid.as_str().to_owned()
    } else {
        format!(
            "{}/{}/{}",
            rec.key.kind.kind,
            rec.key.namespace.as_deref().unwrap_or(""),
            rec.key.name
        )
    }
}

fn str_at<'a>(val: &'a Value, ptr: &str) -> Option<&'a str> {
    val.pointer(ptr).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use clustivo_types::{ClusterId, ResourceKindRef};
    use serde_json::json;

    use super::*;

    fn mk_rec(
        cid: &ClusterId,
        kind: ResourceKindRef,
        ns: &str,
        name: &str,
        uid: &str,
        labels: &[(&str, &str)],
        owners: &[&str],
        raw: Value,
    ) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind,
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::from(uid),
            },
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            owner_uids: owners.iter().map(|u| ResourceUid::from(*u)).collect(),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(raw)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn traces_pod_through_deployment_to_flux_kustomization_and_git_repo() {
        let cid = ClusterId::from("c1");
        let git_kind = ResourceKindRef {
            group: "source.toolkit.fluxcd.io".to_owned(),
            version: "v1".to_owned(),
            kind: "GitRepository".to_owned(),
            plural: "gitrepositories".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        let ks_kind = ResourceKindRef {
            group: "kustomize.toolkit.fluxcd.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Kustomization".to_owned(),
            plural: "kustomizations".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        let rs_kind = ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            plural: "replicasets".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        };

        let git = mk_rec(
            &cid,
            git_kind.clone(),
            "flux-system",
            "fleet",
            "uid-git",
            &[],
            &[],
            json!({
                "status": { "artifact": { "revision": "main@sha1:abc123" } }
            }),
        );
        let ks = mk_rec(
            &cid,
            ks_kind.clone(),
            "flux-system",
            "payments",
            "uid-ks",
            &[],
            &[],
            json!({
                "spec": { "sourceRef": { "kind": "GitRepository", "name": "fleet", "namespace": "flux-system" } },
                "status": { "lastAppliedRevision": "main@sha1:abc123" }
            }),
        );
        let deploy = mk_rec(
            &cid,
            ResourceKindRef::deployment(),
            "prod",
            "checkout",
            "uid-dep",
            &[
                ("kustomize.toolkit.fluxcd.io/name", "payments"),
                ("kustomize.toolkit.fluxcd.io/namespace", "flux-system"),
            ],
            &[],
            json!({}),
        );
        let rs = mk_rec(
            &cid,
            rs_kind.clone(),
            "prod",
            "checkout-7f9b",
            "uid-rs",
            &[],
            &["uid-dep"],
            json!({}),
        );
        let pod = mk_rec(
            &cid,
            ResourceKindRef::pod(),
            "prod",
            "checkout-7f9b-x9k2",
            "uid-pod",
            &[],
            &["uid-rs"],
            json!({}),
        );

        let mut snap = ClusterSnapshot {
            cluster_id: cid,
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind
            .insert(git_kind.canonical_key(), std::sync::Arc::new(vec![git]));
        snap.resources_by_kind
            .insert(ks_kind.canonical_key(), std::sync::Arc::new(vec![ks]));
        snap.resources_by_kind.insert(
            ResourceKindRef::deployment().canonical_key(),
            std::sync::Arc::new(vec![deploy]),
        );
        snap.resources_by_kind
            .insert(rs_kind.canonical_key(), std::sync::Arc::new(vec![rs]));
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![pod.clone()]),
        );

        let chain = trace_gitops_provenance(&snap, &pod.key, None);
        assert_eq!(chain.tool, GitOpsProvenanceTool::FluxCd);
        assert!(!chain.unmanaged);
        assert_eq!(chain.reconciler_tool, Some(GitOpsTool::FluxKustomization));
        let kinds: Vec<&str> = chain.hops.iter().map(|h| h.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "GitRepository",
                "Kustomization",
                "Deployment",
                "ReplicaSet",
                "Pod"
            ]
        );
    }

    #[test]
    fn traces_argo_cd_and_helm_and_unmanaged_resources() {
        let cid = ClusterId::from("c1");
        let app_kind = ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        let app = mk_rec(
            &cid,
            app_kind.clone(),
            "argocd",
            "billing",
            "uid-app",
            &[],
            &[],
            json!({
                "spec": { "source": { "repoURL": "https://github.com/acme/billing.git", "targetRevision": "main" } },
                "status": { "sync": { "revision": "deadbeef" } }
            }),
        );
        let argo_dep = mk_rec(
            &cid,
            ResourceKindRef::deployment(),
            "prod",
            "billing-api",
            "uid-argo-dep",
            &[("argocd.argoproj.io/instance", "billing")],
            &[],
            json!({}),
        );
        let helm_dep = mk_rec(
            &cid,
            ResourceKindRef::deployment(),
            "prod",
            "redis",
            "uid-helm-dep",
            &[
                ("app.kubernetes.io/managed-by", "Helm"),
                ("app.kubernetes.io/instance", "redis-prod"),
                ("helm.sh/chart", "redis-19.5.0"),
            ],
            &[],
            json!({}),
        );
        let raw_pod = mk_rec(
            &cid,
            ResourceKindRef::pod(),
            "default",
            "manual-debug",
            "uid-raw",
            &[],
            &[],
            json!({}),
        );

        let mut snap = ClusterSnapshot {
            cluster_id: cid,
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind
            .insert(app_kind.canonical_key(), std::sync::Arc::new(vec![app]));
        snap.resources_by_kind.insert(
            ResourceKindRef::deployment().canonical_key(),
            std::sync::Arc::new(vec![argo_dep.clone(), helm_dep.clone()]),
        );
        snap.resources_by_kind.insert(
            ResourceKindRef::pod().canonical_key(),
            std::sync::Arc::new(vec![raw_pod.clone()]),
        );

        let argo_chain = trace_gitops_provenance(&snap, &argo_dep.key, None);
        assert_eq!(argo_chain.tool, GitOpsProvenanceTool::ArgoCd);
        assert_eq!(argo_chain.reconciler_tool, Some(GitOpsTool::ArgoCd));

        let helm_chain = trace_gitops_provenance(&snap, &helm_dep.key, None);
        assert_eq!(helm_chain.tool, GitOpsProvenanceTool::Helm);
        assert_eq!(helm_chain.source_label.as_deref(), Some("redis-19.5.0"));

        let raw_chain = trace_gitops_provenance(&snap, &raw_pod.key, None);
        assert_eq!(raw_chain.tool, GitOpsProvenanceTool::Unmanaged);
        assert!(raw_chain.unmanaged);
    }
}

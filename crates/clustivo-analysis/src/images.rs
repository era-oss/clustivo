//! Pure-Rust Container Image & Helm Chart Inventory Engine (`F-21.1`).
//!
//! Zero I/O, zero `tokio`. Extracts every container, initContainer, ephemeralContainer, and
//! native sidecar image across Pods and workload controllers in a [`ClusterSnapshot`], detects
//! mutable tags, missing SHA-256 digests, and cross-cluster tag skew, and correlates installed
//! [`HelmReleaseSummary`] rows.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, HelmChartInventoryRow, HelmReleaseSummary, ImageInventoryReport,
    ImageInventoryRow, ImageUsageRole, ObjectKey, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_at, json_str};

/// Builds a deterministic [`ImageInventoryReport`] from a [`ClusterSnapshot`] and installed
/// Helm releases, optionally scoped to a single `namespace`.
#[must_use]
pub fn build_image_inventory(
    snapshot: &ClusterSnapshot,
    helm_releases: &[HelmReleaseSummary],
    namespace: Option<&str>,
) -> ImageInventoryReport {
    #[derive(Default)]
    struct Acc {
        registry: String,
        repository: String,
        tag: Option<String>,
        digest: Option<String>,
        is_mutable_tag: bool,
        missing_digest: bool,
        pull_policies: BTreeSet<String>,
        namespaces: BTreeSet<String>,
        workloads: BTreeMap<String, ObjectKey>,
        pod_refs: usize,
        roles: BTreeSet<u8>,
        role_vec: Vec<ImageUsageRole>,
    }

    let mut by_image: BTreeMap<String, Acc> = BTreeMap::new();
    let mut repo_tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut missing_pull_secret_workloads: BTreeSet<String> = BTreeSet::new();
    let mut total_pod_refs = 0usize;

    for rec in all_resources(snapshot) {
        if let Some(ns_filter) = namespace
            && rec.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }
        let Some(pod_spec) = extract_pod_spec(rec) else {
            continue;
        };
        let is_pod = rec.key.kind.kind.eq_ignore_ascii_case("Pod");
        let ns = rec.key.namespace.clone().unwrap_or_default();

        for (field, base_role) in [
            ("containers", ImageUsageRole::Container),
            ("initContainers", ImageUsageRole::InitContainer),
            ("ephemeralContainers", ImageUsageRole::EphemeralContainer),
        ] {
            let Some(list) = pod_spec.get(field).and_then(Value::as_array) else {
                continue;
            };
            for container in list {
                let Some(image_raw) = container
                    .get("image")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let role = if base_role == ImageUsageRole::InitContainer
                    && container
                        .get("restartPolicy")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p.eq_ignore_ascii_case("Always"))
                {
                    ImageUsageRole::Sidecar
                } else {
                    base_role
                };

                let parsed = parse_image_ref(image_raw);
                let has_pull_secrets = pod_spec
                    .get("imagePullSecrets")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !has_pull_secrets && looks_private_registry(&parsed.registry) {
                    missing_pull_secret_workloads.insert(format!(
                        "{}/{}/{}",
                        rec.key.kind.kind,
                        rec.key.namespace.as_deref().unwrap_or("_cluster"),
                        rec.key.name
                    ));
                }
                let pull_policy = container
                    .get("imagePullPolicy")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| default_pull_policy(parsed.tag.as_deref()));

                let entry = by_image.entry(image_raw.to_owned()).or_insert_with(|| Acc {
                    registry: parsed.registry.clone(),
                    repository: parsed.repository.clone(),
                    tag: parsed.tag.clone(),
                    digest: parsed.digest.clone(),
                    is_mutable_tag: parsed.is_mutable_tag,
                    missing_digest: parsed.digest.is_none(),
                    ..Acc::default()
                });

                entry.pull_policies.insert(pull_policy.to_owned());
                if !ns.is_empty() {
                    entry.namespaces.insert(ns.clone());
                }
                let wk_key = format!(
                    "{}/{}/{}",
                    rec.key.kind.kind,
                    rec.key.namespace.as_deref().unwrap_or(""),
                    rec.key.name
                );
                entry
                    .workloads
                    .entry(wk_key)
                    .or_insert_with(|| rec.key.clone());

                if is_pod {
                    entry.pod_refs += 1;
                    total_pod_refs += 1;
                }

                let role_rank = role_order(role);
                if entry.roles.insert(role_rank) {
                    entry.role_vec.push(role);
                }

                let full_repo = format!("{}/{}", parsed.registry, parsed.repository);
                let tag_label = parsed
                    .tag
                    .clone()
                    .or_else(|| parsed.digest.as_deref().map(|d| d.to_owned()))
                    .unwrap_or_else(|| "latest".to_owned());
                repo_tags.entry(full_repo).or_default().insert(tag_label);
            }
        }
    }

    let skewed_repositories: BTreeMap<String, Vec<String>> = repo_tags
        .into_iter()
        .filter(|(_, tags)| tags.len() > 1)
        .map(|(repo, tags)| (repo, tags.into_iter().collect()))
        .collect();

    let mut mutable_tag_count = 0usize;
    let mut missing_digest_count = 0usize;
    let mut images = Vec::with_capacity(by_image.len());
    let mut notices = Vec::new();
    if !missing_pull_secret_workloads.is_empty() {
        notices.push(format!(
            "{} workload(s) reference private-looking registries without imagePullSecrets: {}",
            missing_pull_secret_workloads.len(),
            missing_pull_secret_workloads
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    for (image_raw, acc) in by_image {
        let full_repo = format!("{}/{}", acc.registry, acc.repository);
        let has_tag_skew = skewed_repositories.contains_key(&full_repo);
        if acc.is_mutable_tag {
            mutable_tag_count += 1;
        }
        if acc.missing_digest {
            missing_digest_count += 1;
        }
        images.push(ImageInventoryRow {
            image_raw,
            registry: acc.registry,
            repository: acc.repository,
            tag: acc.tag,
            digest: acc.digest,
            is_mutable_tag: acc.is_mutable_tag,
            missing_digest: acc.missing_digest,
            pull_policies: acc.pull_policies.into_iter().collect(),
            namespaces: acc.namespaces.into_iter().collect(),
            workloads: acc.workloads.into_values().collect(),
            pod_count: acc.pod_refs,
            roles: acc.role_vec,
            has_tag_skew,
            latest_tag: None,
            freshness_status: None,
            freshness_note: None,
        });
    }

    let mut charts: Vec<HelmChartInventoryRow> = helm_releases
        .iter()
        .filter(|rel| {
            namespace.is_none_or(|ns_filter| rel.namespace.eq_ignore_ascii_case(ns_filter))
        })
        .map(|rel| HelmChartInventoryRow {
            release_name: rel.name.clone(),
            namespace: rel.namespace.clone(),
            chart_name: rel.chart_name.clone(),
            installed_version: rel.chart_version.clone(),
            app_version: (!rel.app_version.is_empty()).then(|| rel.app_version.clone()),
            latest_version: None,
            freshness_status: None,
            repo_name: None,
        })
        .collect();
    charts.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.release_name.cmp(&b.release_name))
    });

    if images.is_empty() && charts.is_empty() {
        notices.push("No container images or Helm releases found in snapshot.".to_owned());
    }
    if !skewed_repositories.is_empty() {
        notices.push(format!(
            "{} repository(ies) exhibit tag/digest skew across workloads.",
            skewed_repositories.len()
        ));
    }

    ImageInventoryReport {
        cluster_id: snapshot.cluster_id.clone(),
        unique_images: images.len(),
        total_pod_refs,
        mutable_tag_count,
        missing_digest_count,
        skewed_repo_count: skewed_repositories.len(),
        outdated_count: 0,
        online_check_performed: false,
        images,
        skewed_repositories,
        charts,
        notices,
    }
}

struct ParsedImageRef {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
    is_mutable_tag: bool,
}

fn parse_image_ref(raw: &str) -> ParsedImageRef {
    let (without_digest, digest) = match raw.split_once('@') {
        Some((prefix, d)) if !d.is_empty() => (prefix, Some(d.to_owned())),
        _ => (raw, None),
    };

    let (name_part, tag) = match without_digest.rsplit_once(':') {
        Some((prefix, t)) if !t.contains('/') && !t.is_empty() => (prefix, Some(t.to_owned())),
        _ => (without_digest, None),
    };

    let (registry, repository) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_owned(), rest.to_owned())
        }
        Some(_) => ("docker.io".to_owned(), name_part.to_owned()),
        None => ("docker.io".to_owned(), format!("library/{name_part}")),
    };

    let is_mutable_tag = digest.is_none()
        && match tag.as_deref() {
            None => true,
            Some(t) => matches!(
                t.to_ascii_lowercase().as_str(),
                "latest" | "dev" | "main" | "master" | "edge" | "nightly" | "canary" | "snapshot"
            ),
        };

    ParsedImageRef {
        registry,
        repository,
        tag,
        digest,
        is_mutable_tag,
    }
}

fn default_pull_policy(tag: Option<&str>) -> &'static str {
    match tag {
        None | Some("latest") => "Always",
        _ => "IfNotPresent",
    }
}

fn role_order(role: ImageUsageRole) -> u8 {
    match role {
        ImageUsageRole::Container => 0,
        ImageUsageRole::InitContainer => 1,
        ImageUsageRole::Sidecar => 2,
        ImageUsageRole::EphemeralContainer => 3,
    }
}

fn extract_pod_spec(rec: &ResourceRecord) -> Option<&Value> {
    let json = rec.summary_json.as_ref()?;
    match rec.key.kind.kind.as_str() {
        "Pod" => json.get("spec"),
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
            json_at(json, &["spec", "template", "spec"])
        }
        "CronJob" => json_at(json, &["spec", "jobTemplate", "spec", "template", "spec"]),
        _ => None,
    }
}

/// Helper exposed for sibling modules checking mutable tags (`latest`, untagged, etc.).
pub(crate) fn is_mutable_image_ref(raw: &str) -> bool {
    parse_image_ref(raw).is_mutable_tag
}

/// Helper exposed for sibling modules checking container image pull policy strings.
pub(crate) fn effective_pull_policy<'a>(container: &'a Value, image: &str) -> &'a str {
    container
        .get("imagePullPolicy")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            let parsed = parse_image_ref(image);
            default_pull_policy(parsed.tag.as_deref())
        })
}

/// Returns `true` if `json` is a Pod/workload record with a pod spec, returning the namespace.
#[allow(dead_code)]
pub(crate) fn pod_spec_node_name(rec: &ResourceRecord) -> Option<&str> {
    let json = rec.summary_json.as_ref()?;
    json_str(json, &["spec", "nodeName"])
}

fn looks_private_registry(registry: &str) -> bool {
    let r = registry.to_ascii_lowercase();
    r.contains(".dkr.ecr.")
        || r.ends_with(".azurecr.io")
        || r.ends_with(".pkg.dev")
        || r.contains("harbor")
        || r.contains("artifactory")
        || r.contains("nexus")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn image_inventory_flags_missing_pull_secrets_and_tag_skew() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let mk_dep = |name: &str, image: &str| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "apps".to_owned(),
                    version: "v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    plural: "deployments".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("prod".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("dep-{name}")),
            },
            summary_json: Some(Arc::new(json!({
                "spec": { "template": { "spec": {
                    "containers": [{ "name": "app", "image": image }]
                } } }
            }))),
            ..ResourceRecord::default()
        };
        let d1 = mk_dep("a", "mycorp.azurecr.io/api:v1");
        let d2 = mk_dep("b", "mycorp.azurecr.io/api:v2");
        let k = d1.key.kind.canonical_key();
        snap.kind_records_mut(k).extend([d1, d2]);

        let report = build_image_inventory(&snap, &[], None);
        assert_eq!(report.skewed_repo_count, 1);
        assert!(
            report
                .notices
                .iter()
                .any(|n| n.contains("imagePullSecrets"))
        );
        assert!(report.notices.iter().any(|n| n.contains("skew")));
    }
}

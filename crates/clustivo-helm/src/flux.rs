//! Pure-Rust multi-version Flux CD parsers (`v1`/`v1beta2`/`v2`/`v2beta2`/`v2beta1`/`v1beta3`),
//! Source -> Reconciler -> Dependent lineage graph builder, dashboard report aggregator, and
//! force-reconcile patch builder.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterId, ClusterSnapshot, FluxDashboardReport, FluxEventRow, FluxKpis, FluxLineageEdge,
    FluxLineageGraph, FluxLineageNode, FluxLineageTier, FluxNotificationKind,
    FluxNotificationSummary, FluxReconcilerDeepDive, FluxSourceKind, FluxSourceSummary,
    GitOpsAppSummary, HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use serde_json::{Value, json};

use crate::decoder::parse_rfc3339_epoch_ms;
use crate::flux_ext::{
    build_reconciler_deep_dive, enrich_flux_lineage_full_stack,
    extract_flux_controllers_and_distribution, extract_suspension_attribution,
    parse_flux_image_automation, parse_flux_input_provider, parse_flux_resource_set,
};
use crate::gitops::{parse_flux_helm_release, parse_flux_kustomization};

const MAX_FLUX_EVENTS: usize = 100;

const FLUX_KINDS: &[&str] = &[
    "GitRepository",
    "HelmRepository",
    "HelmChart",
    "OCIRepository",
    "Bucket",
    "ExternalArtifact",
    "ArtifactGenerator",
    "Kustomization",
    "HelmRelease",
    "Alert",
    "Provider",
    "Receiver",
    "FluxInstance",
    "FluxReport",
    "ResourceSet",
    "ResourceSetInputProvider",
    "ImageRepository",
    "ImagePolicy",
    "ImageUpdateAutomation",
];

const FLUX_CONTROLLERS: &[&str] = &[
    "source-controller",
    "kustomize-controller",
    "helm-controller",
    "notification-controller",
    "image-reflector-controller",
    "image-automation-controller",
    "flux-operator",
];

const FLUX_REASONS: &[&str] = &[
    "ReconciliationSucceeded",
    "ReconciliationFailed",
    "ArtifactFailed",
    "DependencyNotReady",
    "Progressing",
    "BuildFailed",
    "HealthCheckFailed",
    "InstallSucceeded",
    "InstallFailed",
    "UpgradeSucceeded",
    "UpgradeFailed",
    "RollbackSucceeded",
    "UninstallSucceeded",
    "WebAction",
];

/// Parses any Flux CD Source object (`source.toolkit.fluxcd.io/*` & `source.extensions.fluxcd.io/*`:
/// `GitRepository`, `HelmRepository`, `HelmChart`, `OCIRepository`, `Bucket`, `ExternalArtifact`,
/// `ArtifactGenerator`) across `v1`/`v1beta2`/`v1beta1`.
#[must_use]
pub fn parse_flux_source(cluster_id: &ClusterId, raw: &Value) -> Option<FluxSourceSummary> {
    let api_version = str_at(raw, "/apiVersion").unwrap_or("");
    if !api_version.is_empty()
        && !api_version.starts_with("source.toolkit.fluxcd.io/")
        && !api_version.starts_with("source.extensions.fluxcd.io/")
    {
        return None;
    }
    let kind_str = str_at(raw, "/kind")?;
    let (kind, plural, default_group, default_ver) = match kind_str {
        "GitRepository" => (
            FluxSourceKind::GitRepository,
            "gitrepositories",
            "source.toolkit.fluxcd.io",
            "v1",
        ),
        "HelmRepository" => (
            FluxSourceKind::HelmRepository,
            "helmrepositories",
            "source.toolkit.fluxcd.io",
            "v1",
        ),
        "HelmChart" => (
            FluxSourceKind::HelmChart,
            "helmcharts",
            "source.toolkit.fluxcd.io",
            "v1",
        ),
        "OCIRepository" => (
            FluxSourceKind::OciRepository,
            "ocirepositories",
            "source.toolkit.fluxcd.io",
            "v1",
        ),
        "Bucket" => (
            FluxSourceKind::Bucket,
            "buckets",
            "source.toolkit.fluxcd.io",
            "v1",
        ),
        "ExternalArtifact" => (
            FluxSourceKind::ExternalArtifact,
            "externalartifacts",
            "source.extensions.fluxcd.io",
            "v1beta1",
        ),
        "ArtifactGenerator" => (
            FluxSourceKind::ArtifactGenerator,
            "artifactgenerators",
            "source.extensions.fluxcd.io",
            "v1beta1",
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
    let version = api_version_suffix(api_version, default_ver);
    let effective_api_version = if api_version.is_empty() {
        format!("{default_group}/{version}")
    } else {
        api_version.to_owned()
    };

    let key = make_flux_key(
        cluster_id,
        default_group,
        &version,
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

    let (url, reference) = match kind {
        FluxSourceKind::GitRepository => {
            let url = str_at(raw, "/spec/url").unwrap_or("").to_owned();
            let reference = str_at(raw, "/spec/ref/branch")
                .or_else(|| str_at(raw, "/spec/ref/tag"))
                .or_else(|| str_at(raw, "/spec/ref/semver"))
                .or_else(|| str_at(raw, "/spec/ref/commit"))
                .unwrap_or("")
                .to_owned();
            (url, reference)
        }
        FluxSourceKind::HelmRepository => {
            let url = str_at(raw, "/spec/url").unwrap_or("").to_owned();
            let reference = str_at(raw, "/spec/type").unwrap_or("default").to_owned();
            (url, reference)
        }
        FluxSourceKind::HelmChart => {
            let src_kind = str_at(raw, "/spec/sourceRef/kind").unwrap_or("");
            let src_name = str_at(raw, "/spec/sourceRef/name").unwrap_or("");
            let url = if src_kind.is_empty() && src_name.is_empty() {
                String::new()
            } else {
                format!("{src_kind}/{src_name}")
            };
            let chart = str_at(raw, "/spec/chart").unwrap_or("");
            let ver = str_at(raw, "/spec/version").unwrap_or("");
            let reference = if ver.is_empty() {
                chart.to_owned()
            } else {
                format!("{chart}@{ver}")
            };
            (url, reference)
        }
        FluxSourceKind::OciRepository => {
            let url = str_at(raw, "/spec/url").unwrap_or("").to_owned();
            let reference = str_at(raw, "/spec/ref/tag")
                .or_else(|| str_at(raw, "/spec/ref/semver"))
                .or_else(|| str_at(raw, "/spec/ref/semverFilter"))
                .or_else(|| str_at(raw, "/spec/ref/digest"))
                .unwrap_or("")
                .to_owned();
            (url, reference)
        }
        FluxSourceKind::Bucket => {
            let endpoint = str_at(raw, "/spec/endpoint").unwrap_or("");
            let bucket = str_at(raw, "/spec/bucketName").unwrap_or("");
            let url = if endpoint.is_empty() {
                bucket.to_owned()
            } else if bucket.is_empty() {
                endpoint.to_owned()
            } else {
                format!("{endpoint}/{bucket}")
            };
            let reference = str_at(raw, "/spec/provider")
                .unwrap_or("generic")
                .to_owned();
            (url, reference)
        }
        FluxSourceKind::ExternalArtifact => {
            let src_kind = str_at(raw, "/spec/sourceRef/kind").unwrap_or("");
            let src_name = str_at(raw, "/spec/sourceRef/name").unwrap_or("");
            let url = if src_kind.is_empty() && src_name.is_empty() {
                str_at(raw, "/status/artifact/url").unwrap_or("").to_owned()
            } else {
                format!("{src_kind}/{src_name}")
            };
            let reference = str_at(raw, "/status/artifact/revision")
                .unwrap_or("external")
                .to_owned();
            (url, reference)
        }
        FluxSourceKind::ArtifactGenerator => {
            let src_count = raw
                .pointer("/spec/sources")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let out_count = raw
                .pointer("/spec/outputArtifacts")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            (
                format!("{src_count} source(s) -> {out_count} artifact(s)"),
                "generator".to_owned(),
            )
        }
    };

    let revision = str_at(raw, "/status/artifact/revision")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let artifact_size_bytes = raw.pointer("/status/artifact/size").and_then(Value::as_u64);
    let artifact_digest = str_at(raw, "/status/artifact/digest")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_updated = str_at(raw, "/status/artifact/lastUpdateTime")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let (suspended_by, suspended_at) = extract_suspension_attribution(raw);

    let (ready, status, message, health) = evaluate_flux_status(raw, suspended, false);

    Some(FluxSourceSummary {
        key,
        kind,
        api_version: effective_api_version,
        namespace,
        name,
        url,
        reference,
        revision,
        ready,
        suspended,
        status,
        message,
        health,
        artifact_size_bytes,
        artifact_digest,
        last_updated,
        suspended_by,
        suspended_at,
    })
}

/// Parses any Flux CD Notification object (`notification.toolkit.fluxcd.io/*`: `Alert`,
/// `Provider`, `Receiver`) across `v1beta3`/`v1beta2`/`v1`.
#[must_use]
pub fn parse_flux_notification(
    cluster_id: &ClusterId,
    raw: &Value,
) -> Option<FluxNotificationSummary> {
    let api_version = str_at(raw, "/apiVersion").unwrap_or("");
    if !api_version.is_empty() && !api_version.starts_with("notification.toolkit.fluxcd.io/") {
        return None;
    }
    let kind_str = str_at(raw, "/kind")?;
    let (kind, plural) = match kind_str {
        "Alert" => (FluxNotificationKind::Alert, "alerts"),
        "Provider" => (FluxNotificationKind::Provider, "providers"),
        "Receiver" => (FluxNotificationKind::Receiver, "receivers"),
        _ => return None,
    };
    let name = str_at(raw, "/metadata/name")
        .filter(|s| !s.is_empty())?
        .to_owned();
    let namespace = str_at(raw, "/metadata/namespace")
        .filter(|s| !s.is_empty())
        .unwrap_or("flux-system")
        .to_owned();
    let version = api_version_suffix(api_version, "v1beta3");
    let effective_api_version = if api_version.is_empty() {
        format!("notification.toolkit.fluxcd.io/{version}")
    } else {
        api_version.to_owned()
    };

    let key = make_flux_key(
        cluster_id,
        "notification.toolkit.fluxcd.io",
        &version,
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

    let detail = match kind {
        FluxNotificationKind::Alert => {
            let provider = str_at(raw, "/spec/providerRef/name").unwrap_or("");
            let severity = str_at(raw, "/spec/eventSeverity").unwrap_or("");
            match (provider.is_empty(), severity.is_empty()) {
                (false, false) => format!("{provider} ({severity})"),
                (false, true) => provider.to_owned(),
                (true, false) => severity.to_owned(),
                (true, true) => String::new(),
            }
        }
        FluxNotificationKind::Provider => {
            let provider_type = str_at(raw, "/spec/type").unwrap_or("");
            let channel = str_at(raw, "/spec/channel").unwrap_or("");
            if channel.is_empty() {
                provider_type.to_owned()
            } else {
                format!("{provider_type} {channel}")
            }
        }
        FluxNotificationKind::Receiver => {
            let receiver_type = str_at(raw, "/spec/type").unwrap_or("");
            let resource_count = raw
                .pointer("/spec/resources")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if receiver_type.is_empty() {
                format!("{resource_count} resource(s)")
            } else {
                format!("{receiver_type} ({resource_count} resource(s))")
            }
        }
    };

    let default_configured = matches!(kind, FluxNotificationKind::Provider);
    let (ready, status, message, health) = evaluate_flux_status(raw, suspended, default_configured);

    Some(FluxNotificationSummary {
        key,
        kind,
        api_version: effective_api_version,
        namespace,
        name,
        detail,
        ready,
        suspended,
        status,
        message,
        health,
    })
}

/// Extracts `(kind, optional_namespace, name)` from a Flux reconciler or chart object's
/// `spec.sourceRef`, `spec.chart.spec.sourceRef`, or `spec.chartRef`.
///
/// Used by `clustivo-core` to trigger cross-namespace Source reconciliation before Force-Sync.
#[must_use]
pub fn extract_flux_source_ref(raw: &Value) -> Option<(String, Option<String>, String)> {
    const POINTERS: &[&str] = &[
        "/spec/sourceRef",
        "/spec/chart/spec/sourceRef",
        "/spec/chartRef",
    ];
    for ptr in POINTERS {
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

/// Correlates Flux Sources, `Kustomization`s, and `HelmRelease`s into a directed
/// Source -> Reconciler -> Dependent lineage graph (respecting cross-namespace refs and
/// `spec.dependsOn`).
#[must_use]
pub fn build_flux_lineage_graph(
    cluster_id: &ClusterId,
    sources: &[FluxSourceSummary],
    kustomizations_raw: &[Value],
    helm_releases_raw: &[Value],
) -> FluxLineageGraph {
    let mut nodes = Vec::new();
    let mut known_node_ids = BTreeSet::new();
    let mut edges = Vec::new();
    let mut seen_edges = BTreeSet::new();

    for src in sources {
        let kind_str = src.kind.as_kind_str();
        let id = lineage_node_id(kind_str, &src.namespace, &src.name);
        if known_node_ids.insert(id.clone()) {
            let detail = src
                .revision
                .clone()
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| src.reference.clone());
            nodes.push(FluxLineageNode {
                id,
                key: src.key.clone(),
                kind: kind_str.to_owned(),
                namespace: src.namespace.clone(),
                name: src.name.clone(),
                detail,
                status: src.status.clone(),
                health: src.health,
                suspended: src.suspended,
                tier: FluxLineageTier::Source,
                downstream_impacted: false,
            });
        }
    }

    let mut pending_edges: Vec<(String, Option<String>, String, String, String)> = Vec::new();

    for raw in kustomizations_raw {
        let Ok(detail) = parse_flux_kustomization(cluster_id, raw) else {
            continue;
        };
        let ns = detail.summary.namespace.clone();
        let name = detail.summary.name.clone();
        let id = lineage_node_id("Kustomization", &ns, &name);
        let api_version = str_at(raw, "/apiVersion").unwrap_or("kustomize.toolkit.fluxcd.io/v1");
        let version = api_version_suffix(api_version, "v1");
        let key = make_flux_key(
            cluster_id,
            "kustomize.toolkit.fluxcd.io",
            &version,
            "Kustomization",
            "kustomizations",
            &ns,
            &name,
            raw,
        );
        let path_detail = str_at(raw, "/spec/path")
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| detail.summary.revision.clone());

        if known_node_ids.insert(id.clone()) {
            nodes.push(FluxLineageNode {
                id: id.clone(),
                key,
                kind: "Kustomization".to_owned(),
                namespace: ns.clone(),
                name,
                detail: path_detail,
                status: detail.summary.sync_status.clone(),
                health: gitops_health_to_level(
                    &detail.summary.health_status,
                    detail.summary.suspended,
                ),
                suspended: detail.summary.suspended,
                tier: FluxLineageTier::Reconciler,
                downstream_impacted: false,
            });
        }

        if let Some((src_kind, src_ns, src_name)) = extract_flux_source_ref(raw) {
            let resolved_ns = src_ns.unwrap_or_else(|| ns.clone());
            pending_edges.push((
                src_kind,
                Some(resolved_ns),
                src_name,
                id.clone(),
                "source".to_owned(),
            ));
        }

        if let Some(deps) = raw.pointer("/spec/dependsOn").and_then(Value::as_array) {
            for dep in deps {
                if let Some(dep_name) = str_at(dep, "/name").filter(|s| !s.is_empty()) {
                    let dep_ns = str_at(dep, "/namespace")
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&ns)
                        .to_owned();
                    pending_edges.push((
                        "Kustomization".to_owned(),
                        Some(dep_ns),
                        dep_name.to_owned(),
                        id.clone(),
                        "depends_on".to_owned(),
                    ));
                }
            }
        }
    }

    for raw in helm_releases_raw {
        let Ok(detail) = parse_flux_helm_release(cluster_id, raw) else {
            continue;
        };
        let ns = detail.summary.namespace.clone();
        let name = detail.summary.name.clone();
        let id = lineage_node_id("HelmRelease", &ns, &name);
        let api_version = str_at(raw, "/apiVersion").unwrap_or("helm.toolkit.fluxcd.io/v2");
        let version = api_version_suffix(api_version, "v2");
        let key = make_flux_key(
            cluster_id,
            "helm.toolkit.fluxcd.io",
            &version,
            "HelmRelease",
            "helmreleases",
            &ns,
            &name,
            raw,
        );

        if known_node_ids.insert(id.clone()) {
            nodes.push(FluxLineageNode {
                id: id.clone(),
                key,
                kind: "HelmRelease".to_owned(),
                namespace: ns.clone(),
                name,
                detail: detail.summary.revision.clone(),
                status: detail.summary.sync_status.clone(),
                health: gitops_health_to_level(
                    &detail.summary.health_status,
                    detail.summary.suspended,
                ),
                suspended: detail.summary.suspended,
                tier: FluxLineageTier::Reconciler,
                downstream_impacted: false,
            });
        }

        if let Some((src_kind, src_ns, src_name)) = extract_flux_source_ref(raw) {
            let resolved_ns = src_ns.unwrap_or_else(|| ns.clone());
            pending_edges.push((
                src_kind,
                Some(resolved_ns),
                src_name,
                id.clone(),
                "source".to_owned(),
            ));
        }

        if let Some(deps) = raw.pointer("/spec/dependsOn").and_then(Value::as_array) {
            for dep in deps {
                if let Some(dep_name) = str_at(dep, "/name").filter(|s| !s.is_empty()) {
                    let dep_ns = str_at(dep, "/namespace")
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&ns)
                        .to_owned();
                    pending_edges.push((
                        "HelmRelease".to_owned(),
                        Some(dep_ns),
                        dep_name.to_owned(),
                        id.clone(),
                        "depends_on".to_owned(),
                    ));
                }
            }
        }
    }

    for (from_kind, from_ns, from_name, to_id, relation) in pending_edges {
        let ns = from_ns.unwrap_or_else(|| "flux-system".to_owned());
        let from_id = lineage_node_id(&from_kind, &ns, &from_name);
        if known_node_ids.insert(from_id.clone()) {
            let (group, plural, default_ver) = flux_kind_coords(&from_kind);
            let key = ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef {
                    group: group.to_owned(),
                    version: default_ver.to_owned(),
                    kind: from_kind.clone(),
                    plural: plural.to_owned(),
                    namespaced: true,
                    short_names: Vec::new(),
                    category: ResourceCategory::Custom,
                },
                namespace: Some(ns.clone()),
                name: from_name.clone(),
                uid: ResourceUid::new(format!(
                    "{group}/{default_ver}/{from_kind}/{ns}/{from_name}"
                )),
            };
            let tier = match from_kind.as_str() {
                "GitRepository" | "HelmRepository" | "HelmChart" | "OCIRepository" | "Bucket"
                | "ExternalArtifact" | "ArtifactGenerator" => FluxLineageTier::Source,
                _ => FluxLineageTier::Reconciler,
            };
            nodes.push(FluxLineageNode {
                id: from_id.clone(),
                key,
                kind: from_kind,
                namespace: ns,
                name: from_name,
                detail: String::new(),
                status: "Unknown".to_owned(),
                health: HealthLevel::Unknown,
                suspended: false,
                tier,
                downstream_impacted: false,
            });
        }
        let edge_key = (from_id.clone(), to_id.clone(), relation.clone());
        if seen_edges.insert(edge_key) {
            edges.push(FluxLineageEdge {
                from_id,
                to_id,
                relation,
            });
        }
    }

    FluxLineageGraph { nodes, edges }
}

/// Extended Flux Operator, Image Automation, and live-snapshot inputs for
/// [`build_flux_dashboard_report_full`] (`FL-01`, `FL-02`, `FL-03`, `FL-04`, `FL-06`).
#[derive(Clone, Debug, Default)]
pub struct FluxExtendedInputs<'a> {
    pub flux_instances_raw: &'a [Value],
    pub flux_reports_raw: &'a [Value],
    pub resource_sets_raw: &'a [Value],
    pub input_providers_raw: &'a [Value],
    pub image_automations_raw: &'a [Value],
    pub snapshot: Option<&'a ClusterSnapshot>,
}

/// Aggregates raw multi-version Flux CD objects and Kubernetes Events into a complete
/// [`FluxDashboardReport`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_flux_dashboard_report(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    sources_raw: &[Value],
    kustomizations_raw: &[Value],
    helm_releases_raw: &[Value],
    notifications_raw: &[Value],
    events_raw: &[Value],
) -> FluxDashboardReport {
    build_flux_dashboard_report_full(
        cluster_id,
        namespace,
        sources_raw,
        kustomizations_raw,
        helm_releases_raw,
        notifications_raw,
        events_raw,
        FluxExtendedInputs::default(),
    )
}

/// Aggregates classic toolkit CRDs plus Flux Operator (`FluxReport`, `FluxInstance`, `ResourceSet`,
/// `ResourceSetInputProvider`), `image.toolkit.fluxcd.io/*`, live `ClusterSnapshot` inventory join
/// (`FL-03`), controller health (`FL-01`), deep-dive conditions/history/values (`FL-06`), and
/// full-stack `Source -> Reconciler -> Workload -> Pod` lineage (`FL-04`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_flux_dashboard_report_full(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    sources_raw: &[Value],
    kustomizations_raw: &[Value],
    helm_releases_raw: &[Value],
    notifications_raw: &[Value],
    events_raw: &[Value],
    ext: FluxExtendedInputs<'_>,
) -> FluxDashboardReport {
    let sources: Vec<FluxSourceSummary> = sources_raw
        .iter()
        .filter_map(|s| parse_flux_source(cluster_id, s))
        .collect();
    let notifications: Vec<FluxNotificationSummary> = notifications_raw
        .iter()
        .filter_map(|n| parse_flux_notification(cluster_id, n))
        .collect();
    let resource_sets = ext
        .resource_sets_raw
        .iter()
        .filter_map(|rs| parse_flux_resource_set(cluster_id, rs, ext.snapshot))
        .collect::<Vec<_>>();
    let input_providers = ext
        .input_providers_raw
        .iter()
        .filter_map(|ip| parse_flux_input_provider(cluster_id, ip))
        .collect::<Vec<_>>();
    let image_automations = ext
        .image_automations_raw
        .iter()
        .filter_map(|ia| parse_flux_image_automation(cluster_id, ia))
        .collect::<Vec<_>>();

    let (controllers, distribution) = extract_flux_controllers_and_distribution(
        ext.snapshot,
        ext.flux_reports_raw,
        ext.flux_instances_raw,
        &sources,
    );

    let mut kustomizations: Vec<GitOpsAppSummary> = Vec::with_capacity(kustomizations_raw.len());
    let mut reconciler_details: BTreeMap<String, FluxReconcilerDeepDive> = BTreeMap::new();
    let mut kpis = FluxKpis {
        sources_total: sources.len(),
        notifications_total: notifications.len(),
        resource_sets_total: resource_sets.len(),
        resource_sets_ready: resource_sets.iter().filter(|r| r.ready).count(),
        resource_sets_failed: resource_sets
            .iter()
            .filter(|r| !r.suspended && r.health == HealthLevel::Error)
            .count(),
        image_automations_total: image_automations.len(),
        image_automations_ready: image_automations.iter().filter(|i| i.ready).count(),
        controllers_total: controllers.len(),
        controllers_healthy: controllers
            .iter()
            .filter(|c| c.health == HealthLevel::Healthy)
            .count(),
        ..FluxKpis::default()
    };

    for src in &sources {
        if src.suspended {
            kpis.sources_suspended += 1;
        } else if src.ready {
            kpis.sources_ready += 1;
        } else if src.status == "Failed" {
            kpis.sources_failed += 1;
        }
    }

    for raw in kustomizations_raw {
        let Ok(detail) = parse_flux_kustomization(cluster_id, raw) else {
            continue;
        };
        let app = detail.summary;
        kpis.kustomizations_total += 1;
        if app.suspended {
            kpis.kustomizations_suspended += 1;
        } else if app.sync_status == "Synced" {
            kpis.kustomizations_ready += 1;
        } else if has_condition_true(raw, "Reconciling") {
            kpis.kustomizations_reconciling += 1;
        } else if app.sync_status == "OutOfSync" || app.health_status == "Degraded" {
            kpis.kustomizations_failed += 1;
        }
        if let Some(deep) =
            build_reconciler_deep_dive(cluster_id, "Kustomization", raw, &sources, ext.snapshot)
        {
            reconciler_details.insert(deep.object_id.clone(), deep);
        }
        kustomizations.push(app);
    }

    let mut helm_releases: Vec<GitOpsAppSummary> = Vec::with_capacity(helm_releases_raw.len());
    for raw in helm_releases_raw {
        let Ok(detail) = parse_flux_helm_release(cluster_id, raw) else {
            continue;
        };
        let app = detail.summary;
        kpis.helm_releases_total += 1;
        if app.suspended {
            kpis.helm_releases_suspended += 1;
        } else if app.sync_status == "Synced" {
            kpis.helm_releases_ready += 1;
        } else if app.sync_status == "Failed" || app.health_status == "Degraded" {
            kpis.helm_releases_failed += 1;
        }
        if let Some(deep) =
            build_reconciler_deep_dive(cluster_id, "HelmRelease", raw, &sources, ext.snapshot)
        {
            reconciler_details.insert(deep.object_id.clone(), deep);
        }
        helm_releases.push(app);
    }

    let mut lineage =
        build_flux_lineage_graph(cluster_id, &sources, kustomizations_raw, helm_releases_raw);
    enrich_flux_lineage_full_stack(
        &mut lineage,
        &reconciler_details,
        &resource_sets,
        ext.snapshot,
    );

    let mut recent_events: Vec<FluxEventRow> =
        events_raw.iter().filter_map(parse_flux_event).collect();
    recent_events.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));
    recent_events.truncate(MAX_FLUX_EVENTS);

    FluxDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        kpis,
        controllers,
        distribution,
        helm_releases,
        kustomizations,
        resource_sets,
        input_providers,
        image_automations,
        sources,
        notifications,
        lineage,
        recent_events,
        reconciler_details,
    }
}

/// Builds a merge-patch setting both `reconcile.fluxcd.io/requestedAt` and
/// `reconcile.fluxcd.io/forceAt` annotations for forced Flux reconciliation (e.g. `HelmRelease` v2).
#[must_use]
pub fn flux_force_at_patch(now_rfc3339: &str) -> Value {
    json!({
        "metadata": {
            "annotations": {
                "reconcile.fluxcd.io/requestedAt": now_rfc3339,
                "reconcile.fluxcd.io/forceAt": now_rfc3339
            }
        }
    })
}

fn evaluate_flux_status(
    raw: &Value,
    suspended: bool,
    default_configured: bool,
) -> (bool, String, Option<String>, HealthLevel) {
    if suspended {
        let msg = ready_condition(raw).and_then(|(_, m)| m);
        return (false, "Suspended".to_owned(), msg, HealthLevel::Unknown);
    }
    if let Some((ready_str, message)) = ready_condition(raw) {
        return match ready_str.as_str() {
            "True" => (true, "Ready".to_owned(), message, HealthLevel::Healthy),
            "False" => (false, "Failed".to_owned(), message, HealthLevel::Error),
            _ => {
                if has_condition_true(raw, "Reconciling") {
                    (
                        false,
                        "Reconciling".to_owned(),
                        message,
                        HealthLevel::Pending,
                    )
                } else {
                    (false, "Unknown".to_owned(), message, HealthLevel::Unknown)
                }
            }
        };
    }
    if has_condition_true(raw, "Reconciling") {
        return (false, "Reconciling".to_owned(), None, HealthLevel::Pending);
    }
    if default_configured {
        return (true, "Configured".to_owned(), None, HealthLevel::Healthy);
    }
    (false, "Unknown".to_owned(), None, HealthLevel::Unknown)
}

fn ready_condition(raw: &Value) -> Option<(String, Option<String>)> {
    let conditions = raw
        .pointer("/status/conditions")
        .and_then(Value::as_array)?;
    for cond in conditions {
        if str_at(cond, "/type") == Some("Ready") {
            let status = str_at(cond, "/status").unwrap_or("Unknown").to_owned();
            let message = str_at(cond, "/message")
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return Some((status, message));
        }
    }
    None
}

fn has_condition_true(raw: &Value, cond_type: &str) -> bool {
    raw.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                str_at(c, "/type") == Some(cond_type) && str_at(c, "/status") == Some("True")
            })
        })
}

fn parse_flux_event(raw: &Value) -> Option<FluxEventRow> {
    let involved_kind = str_at(raw, "/involvedObject/kind")
        .or_else(|| str_at(raw, "/regarding/kind"))
        .unwrap_or("");
    let reason = str_at(raw, "/reason").unwrap_or("");
    let component = str_at(raw, "/source/component")
        .or_else(|| str_at(raw, "/reportingComponent"))
        .or_else(|| str_at(raw, "/reportingController"))
        .unwrap_or("");

    let is_flux = FLUX_KINDS.contains(&involved_kind)
        || FLUX_REASONS.contains(&reason)
        || FLUX_CONTROLLERS.iter().any(|c| component.contains(c));
    if !is_flux {
        return None;
    }

    let ts_str = str_at(raw, "/lastTimestamp")
        .or_else(|| str_at(raw, "/eventTime"))
        .or_else(|| str_at(raw, "/firstTimestamp"))
        .or_else(|| str_at(raw, "/metadata/creationTimestamp"))
        .unwrap_or("");
    let timestamp_epoch_ms = parse_rfc3339_epoch_ms(ts_str).unwrap_or(0);

    let event_type = str_at(raw, "/type").unwrap_or("Normal").to_owned();
    let involved_name = str_at(raw, "/involvedObject/name")
        .or_else(|| str_at(raw, "/regarding/name"))
        .unwrap_or("")
        .to_owned();
    let involved_namespace = str_at(raw, "/involvedObject/namespace")
        .or_else(|| str_at(raw, "/regarding/namespace"))
        .or_else(|| str_at(raw, "/metadata/namespace"))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let message = str_at(raw, "/message")
        .or_else(|| str_at(raw, "/note"))
        .unwrap_or("")
        .to_owned();
    let count = raw
        .get("count")
        .or_else(|| raw.pointer("/series/count"))
        .and_then(Value::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(1);
    let actor = raw
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
        .and_then(|anns| {
            anns.get("event.toolkit.fluxcd.io/username")
                .or_else(|| anns.get("web.fluxcd.io/username"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    Some(FluxEventRow {
        timestamp_epoch_ms,
        event_type,
        reason: reason.to_owned(),
        involved_kind: involved_kind.to_owned(),
        involved_name,
        involved_namespace,
        message,
        count,
        actor,
    })
}

fn lineage_node_id(kind: &str, namespace: &str, name: &str) -> String {
    format!("{kind}/{namespace}/{name}")
}

fn gitops_health_to_level(health: &str, suspended: bool) -> HealthLevel {
    if suspended {
        return HealthLevel::Unknown;
    }
    match health {
        "Healthy" => HealthLevel::Healthy,
        "Degraded" => HealthLevel::Error,
        "Progressing" => HealthLevel::Pending,
        _ => HealthLevel::Unknown,
    }
}

fn flux_kind_coords(kind: &str) -> (&'static str, &'static str, &'static str) {
    match kind {
        "GitRepository" => ("source.toolkit.fluxcd.io", "gitrepositories", "v1"),
        "HelmRepository" => ("source.toolkit.fluxcd.io", "helmrepositories", "v1"),
        "HelmChart" => ("source.toolkit.fluxcd.io", "helmcharts", "v1"),
        "OCIRepository" => ("source.toolkit.fluxcd.io", "ocirepositories", "v1"),
        "Bucket" => ("source.toolkit.fluxcd.io", "buckets", "v1"),
        "ExternalArtifact" => (
            "source.extensions.fluxcd.io",
            "externalartifacts",
            "v1beta1",
        ),
        "ArtifactGenerator" => (
            "source.extensions.fluxcd.io",
            "artifactgenerators",
            "v1beta1",
        ),
        "Kustomization" => ("kustomize.toolkit.fluxcd.io", "kustomizations", "v1"),
        "HelmRelease" => ("helm.toolkit.fluxcd.io", "helmreleases", "v2"),
        "ResourceSet" => ("fluxcd.controlplane.io", "resourcesets", "v1"),
        _ => ("toolkit.fluxcd.io", "resources", "v1"),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_flux_key_pub(
    cluster_id: &ClusterId,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespace: &str,
    name: &str,
    raw: &Value,
) -> ObjectKey {
    make_flux_key(
        cluster_id, group, version, kind, plural, namespace, name, raw,
    )
}

#[allow(clippy::too_many_arguments)]
fn make_flux_key(
    cluster_id: &ClusterId,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespace: &str,
    name: &str,
    raw: &Value,
) -> ObjectKey {
    let uid = str_at(raw, "/metadata/uid")
        .filter(|s| !s.is_empty())
        .map(ResourceUid::from)
        .unwrap_or_else(|| {
            ResourceUid::new(format!("{group}/{version}/{kind}/{namespace}/{name}"))
        });
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some(namespace.to_owned()),
        name: name.to_owned(),
        uid,
    }
}

fn api_version_suffix(api_version: &str, default_ver: &str) -> String {
    api_version
        .split_once('/')
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
        .unwrap_or(default_ver)
        .to_owned()
}

/// Reconciliation lag and revision-skew summary derived from a Flux resource's status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FluxReconcileLagNote {
    pub last_handled_reconcile_at: Option<String>,
    pub last_attempted_revision: Option<String>,
    pub last_applied_revision: Option<String>,
    pub reconcile_lag_secs: Option<i64>,
    pub revision_behind: bool,
    pub note: Option<String>,
}

/// Extracts `status.lastHandledReconcileAt` lag (against `now_epoch_ms`) and compares
/// `status.lastAttemptedRevision` against `status.lastAppliedRevision`.
#[must_use]
pub fn extract_flux_reconcile_lag_note(raw: &Value, now_epoch_ms: i64) -> FluxReconcileLagNote {
    let last_handled_reconcile_at = str_at(raw, "/status/lastHandledReconcileAt")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_attempted_revision = str_at(raw, "/status/lastAttemptedRevision")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_applied_revision = str_at(raw, "/status/lastAppliedRevision")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let reconcile_lag_secs = last_handled_reconcile_at
        .as_deref()
        .and_then(parse_rfc3339_epoch_ms)
        .map(|ts| (now_epoch_ms.saturating_sub(ts)).max(0) / 1000);

    let revision_behind = match (&last_attempted_revision, &last_applied_revision) {
        (Some(attempted), Some(applied)) => attempted != applied,
        _ => false,
    };

    let mut parts = Vec::new();
    if let Some(lag) = reconcile_lag_secs {
        parts.push(format!("last reconcile {lag}s ago"));
    }
    if revision_behind
        && let (Some(att), Some(app)) = (&last_attempted_revision, &last_applied_revision)
    {
        parts.push(format!("attempted {att} != applied {app}"));
    }
    let note = (!parts.is_empty()).then(|| parts.join("; "));

    FluxReconcileLagNote {
        last_handled_reconcile_at,
        last_attempted_revision,
        last_applied_revision,
        reconcile_lag_secs,
        revision_behind,
        note,
    }
}

fn str_at<'a>(val: &'a Value, pointer: &str) -> Option<&'a str> {
    val.pointer(pointer).and_then(Value::as_str)
}

#[cfg(test)]
mod lag_tests {
    use super::*;

    #[test]
    fn extract_flux_reconcile_lag_note_reports_elapsed_seconds_and_revision_skew() {
        let now_ms = parse_rfc3339_epoch_ms("2026-12-25T10:05:00Z").unwrap();
        let raw = json!({
            "status": {
                "lastHandledReconcileAt": "2026-12-25T10:02:00Z",
                "lastAttemptedRevision": "main@sha1:bbbb",
                "lastAppliedRevision": "main@sha1:aaaa"
            }
        });
        let info = extract_flux_reconcile_lag_note(&raw, now_ms);
        assert_eq!(info.reconcile_lag_secs, Some(180));
        assert!(info.revision_behind);
        let note = info.note.expect("note");
        assert!(note.contains("180s ago"));
        assert!(note.contains("attempted main@sha1:bbbb != applied main@sha1:aaaa"));

        let clean = json!({
            "status": {
                "lastHandledReconcileAt": "2026-12-25T10:04:50Z",
                "lastAttemptedRevision": "main@sha1:aaaa",
                "lastAppliedRevision": "main@sha1:aaaa"
            }
        });
        let clean_info = extract_flux_reconcile_lag_note(&clean, now_ms);
        assert_eq!(clean_info.reconcile_lag_secs, Some(10));
        assert!(!clean_info.revision_behind);
    }
}

//! Admission Webhook, `ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`, and
//! `wgpolicyk8s.io` (`v1beta1` / `v1alpha2`) Policy Report / Gatekeeper Constraint fetchers
//! (`F-05.8`, `F-20.3`).
//!
//! Fetches `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`,
//! `ValidatingAdmissionPolicy`, `ValidatingAdmissionPolicyBinding`, `MutatingAdmissionPolicy`,
//! `MutatingAdmissionPolicyBinding`, `PolicyReport`, `ClusterPolicyReport`, and optional
//! discovered Gatekeeper constraints while gracefully tolerating `403`/`404` on older clusters
//! or restricted RBAC roles.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use clustivo_types::{
    AppError, WebhookAuditContext, WebhookObjectProbeStatus, WebhookResourceMeta,
    WebhookResourceObjectCount,
};
use futures_util::future::join_all;
use k8s_openapi::api::core::v1::Namespace;
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::{ApiResource, verbs};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::discovery::DiscoveryCache;
use crate::error::{is_sign_in_error, map_kube_error};

/// Snapshot of admission control configurations fetched from a live Kubernetes cluster
/// (`F-05.8`, `F-20.3`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdmissionWebhookSnapshot {
    pub mutating_webhooks: Vec<Value>,
    pub validating_webhooks: Vec<Value>,
    pub validating_admission_policies: Vec<Value>,
    pub validating_admission_policy_bindings: Vec<Value>,
    pub mutating_admission_policies: Vec<Value>,
    pub mutating_admission_policy_bindings: Vec<Value>,
    /// `true` when `ValidatingAdmissionPolicy` returned `403` or `404` (e.g. Kubernetes < 1.30
    /// or RBAC without policy read permission).
    pub vap_unavailable: bool,
    /// `true` when `MutatingAdmissionPolicy` returned `403` or `404` (e.g. Kubernetes < 1.32
    /// or beta/alpha feature gate disabled).
    pub map_unavailable: bool,
    /// Non-fatal warnings recorded when individual admission APIs returned `403`/`404`.
    pub warnings: Vec<String>,
}

/// Snapshot of raw policy reports (`wgpolicyk8s.io/v1alpha2` `PolicyReport`,
/// `ClusterPolicyReport`) and optional Gatekeeper `constraints.gatekeeper.sh/*` objects fetched
/// from a live Kubernetes cluster (`F-20.3`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PolicyReportFetchSnapshot {
    pub policy_reports: Vec<Value>,
    pub cluster_policy_reports: Vec<Value>,
    pub gatekeeper_constraints: Vec<Value>,
    /// `true` when both `PolicyReport` and `ClusterPolicyReport` returned `403`/`404`.
    pub policy_reports_unavailable: bool,
    /// Non-fatal warnings recorded when individual policy report APIs returned `403`/`404`.
    pub warnings: Vec<String>,
}

impl PolicyReportFetchSnapshot {
    /// Returns all fetched policy report and Gatekeeper constraint JSON objects concatenated in
    /// deterministic order (`policy_reports`, `cluster_policy_reports`, `gatekeeper_constraints`).
    #[must_use]
    pub fn all_raw_reports(&self) -> Vec<Value> {
        let mut out = Vec::with_capacity(
            self.policy_reports.len()
                + self.cluster_policy_reports.len()
                + self.gatekeeper_constraints.len(),
        );
        out.extend(self.policy_reports.iter().cloned());
        out.extend(self.cluster_policy_reports.iter().cloned());
        out.extend(self.gatekeeper_constraints.iter().cloned());
        out
    }
}

/// Fetches all cluster-scoped `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`,
/// and `ValidatingAdmissionPolicy` resources from `admissionregistration.k8s.io` (`F-05.8`).
///
/// Older Kubernetes clusters (or RBAC-restricted identities) that return `403`/`404` for
/// `ValidatingAdmissionPolicy` are handled gracefully: `v1` falls back to `v1beta1` on `404`,
/// and if both are unavailable/forbidden, `vap_unavailable` is set to `true` without failing
/// the overall snapshot. Authentication (`401`) and transport errors always propagate.
pub async fn fetch_admission_webhooks(
    client: &Client,
) -> Result<AdmissionWebhookSnapshot, AppError> {
    let mut snapshot = AdmissionWebhookSnapshot::default();
    let deadline = tokio::time::Instant::now() + ADMISSION_FETCH_DEADLINE;

    let (mutating, mutating_warn) = list_admission_resource(
        client,
        "v1",
        "MutatingWebhookConfiguration",
        "mutatingwebhookconfigurations",
        deadline,
    )
    .await?;
    snapshot.mutating_webhooks = mutating;
    if let Some(w) = mutating_warn {
        snapshot.warnings.push(w);
    }

    let (validating, validating_warn) = list_admission_resource(
        client,
        "v1",
        "ValidatingWebhookConfiguration",
        "validatingwebhookconfigurations",
        deadline,
    )
    .await?;
    snapshot.validating_webhooks = validating;
    if let Some(w) = validating_warn {
        snapshot.warnings.push(w);
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1"],
        "ValidatingAdmissionPolicy",
        "validatingadmissionpolicies",
        deadline,
    )
    .await
    {
        Ok(ResourceListOutcome::Items(items)) => {
            snapshot.validating_admission_policies = items;
        }
        Ok(ResourceListOutcome::Forbidden(msg)) => {
            snapshot.vap_unavailable = true;
            snapshot.warnings.push(msg);
        }
        Ok(ResourceListOutcome::NotFound) => {
            snapshot.vap_unavailable = true;
            snapshot.warnings.push(
                "ValidatingAdmissionPolicy API (admissionregistration.k8s.io/v1, v1beta1) is not served by this cluster"
                    .to_owned(),
            );
        }
        Err(err) if is_sign_in_error(&err) => return Err(err),
        Err(err) => {
            snapshot.vap_unavailable = true;
            snapshot.warnings.push(format!(
                "ValidatingAdmissionPolicy unavailable due to transient/API error: {}",
                err.message
            ));
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1"],
        "ValidatingAdmissionPolicyBinding",
        "validatingadmissionpolicybindings",
        deadline,
    )
    .await
    {
        Ok(ResourceListOutcome::Items(items)) => {
            snapshot.validating_admission_policy_bindings = items;
        }
        Ok(ResourceListOutcome::Forbidden(msg)) => {
            snapshot.warnings.push(msg);
        }
        Ok(ResourceListOutcome::NotFound) => {
            snapshot.warnings.push(
                "ValidatingAdmissionPolicyBinding API (admissionregistration.k8s.io/v1, v1beta1) is not served by this cluster"
                    .to_owned(),
            );
        }
        Err(err) if is_sign_in_error(&err) => return Err(err),
        Err(err) => {
            snapshot.warnings.push(format!(
                "ValidatingAdmissionPolicyBinding unavailable due to transient/API error: {}",
                err.message
            ));
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1", "v1alpha1"],
        "MutatingAdmissionPolicy",
        "mutatingadmissionpolicies",
        deadline,
    )
    .await
    {
        Ok(ResourceListOutcome::Items(items)) => {
            snapshot.mutating_admission_policies = items;
        }
        Ok(ResourceListOutcome::Forbidden(msg)) => {
            snapshot.map_unavailable = true;
            snapshot.warnings.push(msg);
        }
        Ok(ResourceListOutcome::NotFound) => {
            snapshot.map_unavailable = true;
            snapshot.warnings.push(
                "MutatingAdmissionPolicy API (admissionregistration.k8s.io/v1, v1beta1, v1alpha1) is not served by this cluster"
                    .to_owned(),
            );
        }
        Err(err) if is_sign_in_error(&err) => return Err(err),
        Err(err) => {
            snapshot.map_unavailable = true;
            snapshot.warnings.push(format!(
                "MutatingAdmissionPolicy unavailable due to transient/API error: {}",
                err.message
            ));
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1", "v1alpha1"],
        "MutatingAdmissionPolicyBinding",
        "mutatingadmissionpolicybindings",
        deadline,
    )
    .await
    {
        Ok(ResourceListOutcome::Items(items)) => {
            snapshot.mutating_admission_policy_bindings = items;
        }
        Ok(ResourceListOutcome::Forbidden(msg)) => {
            snapshot.warnings.push(msg);
        }
        Ok(ResourceListOutcome::NotFound) => {
            snapshot.warnings.push(
                "MutatingAdmissionPolicyBinding API (admissionregistration.k8s.io/v1, v1beta1, v1alpha1) is not served by this cluster"
                    .to_owned(),
            );
        }
        Err(err) if is_sign_in_error(&err) => return Err(err),
        Err(err) => {
            snapshot.warnings.push(format!(
                "MutatingAdmissionPolicyBinding unavailable due to transient/API error: {}",
                err.message
            ));
        }
    }

    Ok(snapshot)
}

/// Lists `wgpolicyk8s.io` (`v1beta1`, falling back to `v1alpha2`) `PolicyReport` (optionally
/// scoped to `namespace`), `ClusterPolicyReport`, and optional discovered
/// `constraints.gatekeeper.sh/*` objects (`F-20.3`).
///
/// When `namespace` is `Some(ns)`, cluster-scoped `ClusterPolicyReport` findings and Gatekeeper
/// constraint violations are filtered to those targeting `ns`.
///
/// Degrades gracefully on `403`/`404` by recording non-fatal warnings without failing the fetch,
/// while propagating authentication (`401`) and transport errors.
pub async fn fetch_policy_reports(
    client: &Client,
    discovery: Option<&DiscoveryCache>,
    namespace: Option<&str>,
) -> Result<PolicyReportFetchSnapshot, AppError> {
    let mut snapshot = PolicyReportFetchSnapshot::default();
    let ns_scope = namespace.map(str::trim).filter(|s| !s.is_empty());

    let mut namespaced_unavailable = false;
    match list_dynamic_resource_with_fallback(
        client,
        "wgpolicyk8s.io",
        &["v1beta1", "v1alpha2"],
        "PolicyReport",
        "policyreports",
        ns_scope,
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.policy_reports = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            namespaced_unavailable = true;
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            namespaced_unavailable = true;
            snapshot.warnings.push(
                "PolicyReport API (wgpolicyk8s.io/v1beta1, v1alpha2) is not installed on this cluster"
                    .to_owned(),
            );
        }
    }

    let mut cluster_unavailable = false;
    match list_dynamic_resource_with_fallback(
        client,
        "wgpolicyk8s.io",
        &["v1beta1", "v1alpha2"],
        "ClusterPolicyReport",
        "clusterpolicyreports",
        None,
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.cluster_policy_reports = match ns_scope {
                Some(ns) => items
                    .into_iter()
                    .filter_map(|report| filter_cluster_policy_report_for_namespace(report, ns))
                    .collect(),
                None => items,
            };
        }
        ResourceListOutcome::Forbidden(msg) => {
            cluster_unavailable = true;
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            cluster_unavailable = true;
            snapshot.warnings.push(
                "ClusterPolicyReport API (wgpolicyk8s.io/v1beta1, v1alpha2) is not installed on this cluster"
                    .to_owned(),
            );
        }
    }

    snapshot.policy_reports_unavailable = namespaced_unavailable && cluster_unavailable;

    if let Some(disc) = discovery {
        let gatekeeper_kinds: Vec<_> = disc
            .list_discovered_resources()
            .into_iter()
            .filter(|res| {
                res.kind_ref.group == "constraints.gatekeeper.sh"
                    && res.capabilities.supports_operation(verbs::LIST)
            })
            .collect();

        for res in gatekeeper_kinds {
            match list_dynamic_resource(
                client,
                &res.kind_ref.group,
                &res.kind_ref.version,
                &res.kind_ref.kind,
                &res.kind_ref.plural,
                None,
            )
            .await?
            {
                ResourceListOutcome::Items(items) => {
                    let filtered: Vec<Value> = match ns_scope {
                        Some(ns) => items
                            .into_iter()
                            .filter_map(|c| filter_gatekeeper_constraint_for_namespace(c, ns))
                            .collect(),
                        None => items,
                    };
                    snapshot.gatekeeper_constraints.extend(filtered);
                }
                ResourceListOutcome::Forbidden(msg) => {
                    snapshot.warnings.push(msg);
                }
                ResourceListOutcome::NotFound => {}
            }
        }
    }

    Ok(snapshot)
}

async fn list_dynamic_resource_with_fallback(
    client: &Client,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<ResourceListOutcome, AppError> {
    let mut last_forbidden: Option<String> = None;
    for version in versions {
        match list_dynamic_resource(client, group, version, kind, plural, namespace).await? {
            ResourceListOutcome::Items(items) => return Ok(ResourceListOutcome::Items(items)),
            ResourceListOutcome::Forbidden(msg) => {
                last_forbidden = Some(msg);
            }
            ResourceListOutcome::NotFound => continue,
        }
    }
    if let Some(msg) = last_forbidden {
        Ok(ResourceListOutcome::Forbidden(msg))
    } else {
        Ok(ResourceListOutcome::NotFound)
    }
}

fn filter_cluster_policy_report_for_namespace(mut report: Value, namespace: &str) -> Option<Value> {
    let scope_ns = report
        .pointer("/scope/namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref sns) = scope_ns
        && sns != namespace
    {
        return None;
    }

    let results = report.get_mut("results").and_then(Value::as_array_mut)?;
    let mut filtered_results = Vec::new();
    for mut res in std::mem::take(results) {
        if let Some(resources) = res.get_mut("resources").and_then(Value::as_array_mut)
            && !resources.is_empty()
        {
            resources.retain(|target| {
                target
                    .get("namespace")
                    .and_then(Value::as_str)
                    .is_some_and(|t_ns| t_ns == namespace)
                    || (target.get("kind").and_then(Value::as_str) == Some("Namespace")
                        && target.get("name").and_then(Value::as_str) == Some(namespace))
            });
            if !resources.is_empty() {
                filtered_results.push(res);
            }
            continue;
        }
        let result_ns = res
            .get("namespace")
            .and_then(Value::as_str)
            .or(scope_ns.as_deref());
        if result_ns == Some(namespace) {
            filtered_results.push(res);
        }
    }

    if filtered_results.is_empty() {
        return None;
    }
    *results = filtered_results;
    Some(report)
}

fn filter_gatekeeper_constraint_for_namespace(
    mut constraint: Value,
    namespace: &str,
) -> Option<Value> {
    let violations = constraint
        .pointer_mut("/status/violations")
        .and_then(Value::as_array_mut)?;
    violations.retain(|v| {
        v.get("namespace")
            .and_then(Value::as_str)
            .is_some_and(|v_ns| v_ns == namespace)
            || (v.get("kind").and_then(Value::as_str) == Some("Namespace")
                && v.get("name").and_then(Value::as_str) == Some(namespace))
    });
    if violations.is_empty() {
        None
    } else {
        Some(constraint)
    }
}

async fn list_admission_resource_with_fallback(
    client: &Client,
    versions: &[&str],
    kind: &str,
    plural: &str,
    deadline: tokio::time::Instant,
) -> Result<ResourceListOutcome, AppError> {
    let mut last_forbidden: Option<String> = None;
    for version in versions {
        match list_admission_resource_strict_404(client, version, kind, plural, deadline).await? {
            ResourceListOutcome::Items(items) => return Ok(ResourceListOutcome::Items(items)),
            ResourceListOutcome::Forbidden(msg) => {
                last_forbidden = Some(msg);
            }
            ResourceListOutcome::NotFound => continue,
        }
    }
    if let Some(msg) = last_forbidden {
        Ok(ResourceListOutcome::Forbidden(msg))
    } else {
        Ok(ResourceListOutcome::NotFound)
    }
}

async fn list_dynamic_resource(
    client: &Client,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<ResourceListOutcome, AppError> {
    let gvk = GroupVersionKind::gvk(group, version, kind);
    let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
    let api: Api<DynamicObject> = match namespace {
        Some(ns) => Api::namespaced_with(client.clone(), ns, &ar),
        None => Api::all_with(client.clone(), &ar),
    };

    match api.list(&ListParams::default()).await {
        Ok(list) => {
            let api_version = if group.is_empty() {
                version.to_owned()
            } else {
                format!("{group}/{version}")
            };
            let mut items = Vec::with_capacity(list.items.len());
            for obj in list.items {
                let mut val = serde_json::to_value(&obj)?;
                if let Some(map) = val.as_object_mut() {
                    map.entry("apiVersion")
                        .or_insert_with(|| Value::String(api_version.clone()));
                    map.entry("kind")
                        .or_insert_with(|| Value::String(kind.to_owned()));
                }
                items.push(val);
            }
            Ok(ResourceListOutcome::Items(items))
        }
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(ResourceListOutcome::NotFound),
        Err(kube::Error::Api(status)) if status.code == 403 => {
            Ok(ResourceListOutcome::Forbidden(format!(
                "RBAC denied listing {kind} ({group}/{version}): {}",
                status.message
            )))
        }
        Err(err) => Err(map_kube_error(
            &format!("list {kind} ({group}/{version})"),
            &err,
        )),
    }
}

enum ResourceListOutcome {
    Items(Vec<Value>),
    NotFound,
    Forbidden(String),
}

async fn list_admission_resource(
    client: &Client,
    version: &str,
    kind: &str,
    plural: &str,
    deadline: tokio::time::Instant,
) -> Result<(Vec<Value>, Option<String>), AppError> {
    match list_admission_resource_strict_404(client, version, kind, plural, deadline).await? {
        ResourceListOutcome::Items(items) => Ok((items, None)),
        ResourceListOutcome::Forbidden(msg) => Ok((Vec::new(), Some(msg))),
        ResourceListOutcome::NotFound => Ok((
            Vec::new(),
            Some(format!(
                "{kind} (admissionregistration.k8s.io/{version}) is not available on this cluster"
            )),
        )),
    }
}

const ADMISSION_LIST_RETRY_DELAYS_MS: [u64; 2] = [250, 750];
const ADMISSION_FETCH_DEADLINE: Duration = Duration::from_secs(12);
const MAX_ADMISSION_RETRY_AFTER_MS: u64 = 2_000;

fn is_transient_admission_list_error(err: &kube::Error) -> bool {
    matches!(
        err,
        kube::Error::Api(status) if matches!(status.code, 429 | 500 | 502 | 503 | 504)
    )
}

fn admission_retry_delay_ms(err: &kube::Error, default_ms: u64) -> u64 {
    if let kube::Error::Api(status) = err
        && status.code == 429
        && let Some(secs) = status
            .details
            .as_ref()
            .map(|d| d.retry_after_seconds)
            .filter(|&s| s > 0)
    {
        return u64::from(secs)
            .saturating_mul(1_000)
            .min(MAX_ADMISSION_RETRY_AFTER_MS);
    }
    default_ms
}

async fn list_admission_resource_strict_404(
    client: &Client,
    version: &str,
    kind: &str,
    plural: &str,
    deadline: tokio::time::Instant,
) -> Result<ResourceListOutcome, AppError> {
    let gvk = GroupVersionKind::gvk("admissionregistration.k8s.io", version, kind);
    let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);

    let mut attempt = 0usize;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(AppError::new(
                clustivo_types::ErrorKind::Network,
                format!(
                    "timed out listing {kind} (admissionregistration.k8s.io/{version}): shared admission fetch deadline exceeded"
                ),
            ));
        }
        let result = match tokio::time::timeout_at(deadline, api.list(&ListParams::default())).await
        {
            Ok(res) => res,
            Err(_) => {
                return Err(AppError::new(
                    clustivo_types::ErrorKind::Network,
                    format!(
                        "timed out listing {kind} (admissionregistration.k8s.io/{version}): shared admission fetch deadline exceeded"
                    ),
                ));
            }
        };
        match result {
            Ok(list) => {
                let api_version = format!("admissionregistration.k8s.io/{version}");
                let mut items = Vec::with_capacity(list.items.len());
                for obj in list.items {
                    let mut val = serde_json::to_value(&obj)?;
                    if let Some(map) = val.as_object_mut() {
                        map.entry("apiVersion")
                            .or_insert_with(|| Value::String(api_version.clone()));
                        map.entry("kind")
                            .or_insert_with(|| Value::String(kind.to_owned()));
                    }
                    items.push(val);
                }
                return Ok(ResourceListOutcome::Items(items));
            }
            Err(kube::Error::Api(status)) if status.code == 404 => {
                return Ok(ResourceListOutcome::NotFound);
            }
            Err(kube::Error::Api(status)) if status.code == 403 => {
                return Ok(ResourceListOutcome::Forbidden(format!(
                    "RBAC denied listing {kind} (admissionregistration.k8s.io/{version}): {}",
                    status.message
                )));
            }
            Err(err)
                if attempt < ADMISSION_LIST_RETRY_DELAYS_MS.len()
                    && is_transient_admission_list_error(&err) =>
            {
                let delay_ms =
                    admission_retry_delay_ms(&err, ADMISSION_LIST_RETRY_DELAYS_MS[attempt]);
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let sleep_dur = Duration::from_millis(delay_ms);
                if remaining <= sleep_dur {
                    return Err(map_kube_error(
                        &format!("list {kind} (admissionregistration.k8s.io/{version})"),
                        &err,
                    ));
                }
                tracing::debug!(
                    target: "clustivo_k8s::webhooks",
                    kind,
                    version,
                    attempt = attempt + 1,
                    delay_ms,
                    error = %err,
                    "retrying transient admission webhook list error"
                );
                attempt += 1;
                tokio::time::sleep(sleep_dur).await;
            }
            Err(err) => {
                return Err(map_kube_error(
                    &format!("list {kind} (admissionregistration.k8s.io/{version})"),
                    &err,
                ));
            }
        }
    }
}

const WEBHOOK_PROBE_CONCURRENCY: usize = 8;
const WEBHOOK_PROBE_LIST_LIMIT: u32 = 50;

/// Built-in Kubernetes API groups that should not be probed as CRDs during webhook auditing.
fn is_builtin_k8s_group(group: &str) -> bool {
    matches!(
        group,
        "" | "admissionregistration.k8s.io"
            | "apiextensions.k8s.io"
            | "apiregistration.k8s.io"
            | "apps"
            | "authentication.k8s.io"
            | "authorization.k8s.io"
            | "autoscaling"
            | "batch"
            | "certificates.k8s.io"
            | "coordination.k8s.io"
            | "discovery.k8s.io"
            | "events.k8s.io"
            | "flowcontrol.apiserver.k8s.io"
            | "internal.apiserver.k8s.io"
            | "networking.k8s.io"
            | "node.k8s.io"
            | "policy"
            | "rbac.authorization.k8s.io"
            | "resource.k8s.io"
            | "scheduling.k8s.io"
            | "storage.k8s.io"
    )
}

/// Trims, drops empties, and deduplicates extra critical namespaces preserving first-seen order.
pub(crate) fn normalize_critical_namespaces(extra: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for ns in extra {
        let trimmed = ns.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Returns the default critical namespaces (`kube-system`, `kube-node-lease`) followed by any
/// unique non-empty trimmed entries from `extra`.
fn effective_critical_namespaces(extra: &[String]) -> Vec<String> {
    let mut out = vec!["kube-system".to_owned(), "kube-node-lease".to_owned()];
    for ns in extra {
        if !out.iter().any(|existing| existing == ns) {
            out.push(ns.clone());
        }
    }
    out
}

/// Collects unique non-core, non-builtin, non-wildcard `(group, base_plural)` pairs referenced by
/// `webhooks[].rules[]`, VAP/MAP `spec.matchConstraints.resourceRules[]`, and VAPB/MAPB
/// `spec.matchResources.resourceRules[]`.
fn collect_webhook_crd_targets(webhook_configs: &[Value]) -> BTreeSet<(String, String)> {
    let mut targets = BTreeSet::new();
    for cfg in webhook_configs {
        if let Some(webhooks) = cfg.get("webhooks").and_then(Value::as_array) {
            for wh in webhooks {
                if let Some(rules) = wh.get("rules").and_then(Value::as_array) {
                    collect_rule_crd_targets(rules, &mut targets);
                }
            }
        }
        if let Some(rules) = cfg
            .pointer("/spec/matchConstraints/resourceRules")
            .and_then(Value::as_array)
        {
            collect_rule_crd_targets(rules, &mut targets);
        }
        if let Some(rules) = cfg
            .pointer("/spec/matchResources/resourceRules")
            .and_then(Value::as_array)
        {
            collect_rule_crd_targets(rules, &mut targets);
        }
    }
    targets
}

fn collect_rule_crd_targets(rules: &[Value], targets: &mut BTreeSet<(String, String)>) {
    for rule in rules {
        let Some(groups) = rule.get("apiGroups").and_then(Value::as_array) else {
            continue;
        };
        let Some(resources) = rule.get("resources").and_then(Value::as_array) else {
            continue;
        };
        for group_val in groups {
            let Some(group) = group_val.as_str().map(str::trim) else {
                continue;
            };
            if group.is_empty() || group.contains('*') || is_builtin_k8s_group(group) {
                continue;
            }
            for res_val in resources {
                let Some(res) = res_val.as_str().map(str::trim) else {
                    continue;
                };
                let base_plural = res.split('/').next().unwrap_or(res).trim();
                if base_plural.is_empty() || base_plural.contains('*') {
                    continue;
                }
                targets.insert((group.to_owned(), base_plural.to_owned()));
            }
        }
    }
}

/// Parses a `CustomResourceDefinition` JSON object into [`WebhookResourceMeta`].
fn parse_crd_resource_meta(group: &str, plural: &str, crd: &Value) -> Option<WebhookResourceMeta> {
    let namespaced = match crd.pointer("/spec/scope").and_then(Value::as_str)? {
        "Namespaced" => true,
        "Cluster" => false,
        _ => return None,
    };
    let kind = crd
        .pointer("/spec/names/kind")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(plural)
        .to_owned();
    let versions = crd.pointer("/spec/versions").and_then(Value::as_array);
    let version = versions
        .and_then(|vs| {
            vs.iter()
                .find(|v| {
                    v.get("storage").and_then(Value::as_bool) == Some(true)
                        && v.get("served").and_then(Value::as_bool) == Some(true)
                })
                .or_else(|| {
                    vs.iter()
                        .find(|v| v.get("served").and_then(Value::as_bool) == Some(true))
                })
                .or_else(|| vs.first())
                .and_then(|v| v.get("name").and_then(Value::as_str))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned();

    Some(WebhookResourceMeta {
        group: group.to_owned(),
        version,
        plural: plural.to_owned(),
        kind,
        namespaced,
    })
}

/// Probes cluster metadata needed for accurate admission webhook `kube-system` / critical
/// namespace exclusion auditing:
///
/// 1. Resource scope metadata (`resource_scopes`, keyed `"{group}/{plural}"`) populated from
///    `discovery` first, falling back to `GET customresourcedefinitions/{plural}.{group}` for
///    missing CRD targets.
/// 2. Actual Kubernetes `Namespace` labels (`namespace_labels`) for `kube-system`,
///    `kube-node-lease`, and any user-supplied `critical_namespaces`.
/// 3. Live namespaced CRD object counts (`existing_objects`, keyed `"{ns}|{group}/{plural}"`) in
///    `kube-system` (and any extra critical namespaces excluding `kube-node-lease`), using
///    bounded concurrency and `limit=50`.
///
/// Degrades gracefully on RBAC `403`, missing `404`, and transport errors without failing or
/// panicking; individual object-count outcomes are recorded in [`WebhookObjectProbeStatus`].
pub async fn probe_webhook_audit_context(
    client: &Client,
    discovery: &DiscoveryCache,
    webhook_configs: &[Value],
    critical_namespaces: &[String],
) -> WebhookAuditContext {
    let extra_critical = normalize_critical_namespaces(critical_namespaces);
    let effective_ns = effective_critical_namespaces(&extra_critical);

    let mut context = WebhookAuditContext {
        critical_namespaces: extra_critical.clone(),
        ..WebhookAuditContext::default()
    };

    // 1a. Populate resource scopes from cached discovery.
    for res in discovery.list_discovered_resources() {
        let key = format!("{}/{}", res.kind_ref.group, res.kind_ref.plural);
        context.resource_scopes.insert(
            key,
            WebhookResourceMeta {
                group: res.kind_ref.group,
                version: res.kind_ref.version,
                plural: res.kind_ref.plural,
                kind: res.kind_ref.kind,
                namespaced: res.kind_ref.namespaced,
            },
        );
    }

    // 1b. Collect CRD targets referenced by webhooks and fetch missing CRD definitions.
    let crd_targets = collect_webhook_crd_targets(webhook_configs);
    let missing_crds: Vec<(String, String)> = crd_targets
        .iter()
        .filter(|(group, plural)| {
            !context
                .resource_scopes
                .contains_key(&format!("{group}/{plural}"))
        })
        .cloned()
        .collect();

    let semaphore = Arc::new(Semaphore::new(WEBHOOK_PROBE_CONCURRENCY));

    let crd_gvk = GroupVersionKind::gvk("apiextensions.k8s.io", "v1", "CustomResourceDefinition");
    let crd_ar = ApiResource::from_gvk_with_plural(&crd_gvk, "customresourcedefinitions");
    let crd_api: Api<DynamicObject> = Api::all_with(client.clone(), &crd_ar);

    let crd_futs = missing_crds.into_iter().map(|(group, plural)| {
        let api = crd_api.clone();
        let sem = Arc::clone(&semaphore);
        async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return Err((
                    group,
                    plural,
                    WebhookObjectProbeStatus::UnableToVerify,
                    "CRD probe cancelled".to_owned(),
                ));
            };
            let crd_name = format!("{plural}.{group}");
            match api.get(&crd_name).await {
                Ok(obj) => match serde_json::to_value(&obj)
                    .ok()
                    .and_then(|val| parse_crd_resource_meta(&group, &plural, &val))
                {
                    Some(meta) => Ok((format!("{group}/{plural}"), meta)),
                    None => Err((
                        group,
                        plural,
                        WebhookObjectProbeStatus::UnableToVerify,
                        format!("failed parsing CRD metadata for {crd_name}"),
                    )),
                },
                Err(kube::Error::Api(err)) if err.code == 403 => Err((
                    group,
                    plural,
                    WebhookObjectProbeStatus::SkippedNoPermission,
                    format!("CRD lookup forbidden for {crd_name}: {}", err.message),
                )),
                Err(kube::Error::Api(err)) if err.code == 404 => Err((
                    group,
                    plural,
                    WebhookObjectProbeStatus::UnableToVerify,
                    format!("CRD lookup not found for {crd_name}: {}", err.message),
                )),
                Err(err) => Err((
                    group,
                    plural,
                    WebhookObjectProbeStatus::UnableToVerify,
                    format!("CRD lookup failed for {crd_name}: {err}"),
                )),
            }
        }
    });

    // 2. Fetch Namespace metadata labels for effective critical namespaces.
    let ns_api: Api<Namespace> = Api::all(client.clone());
    let ns_futs = effective_ns.into_iter().map(|ns| {
        let api = ns_api.clone();
        let sem = Arc::clone(&semaphore);
        async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            let obj = api.get(&ns).await.ok()?;
            let mut labels = obj.metadata.labels.unwrap_or_default();
            labels
                .entry("kubernetes.io/metadata.name".to_owned())
                .or_insert_with(|| ns.clone());
            Some((ns, labels))
        }
    });

    let mut probe_namespaces = vec!["kube-system".to_owned()];
    for ns in &extra_critical {
        if ns != "kube-node-lease" && !probe_namespaces.iter().any(|existing| existing == ns) {
            probe_namespaces.push(ns.clone());
        }
    }

    let (crd_results, ns_results) = tokio::join!(join_all(crd_futs), join_all(ns_futs));
    for res in crd_results {
        match res {
            Ok((key, meta)) => {
                context.resource_scopes.insert(key, meta);
            }
            Err((group, plural, status, detail)) => {
                for ns in &probe_namespaces {
                    let key = format!("{ns}|{group}/{plural}");
                    context.existing_objects.insert(
                        key,
                        WebhookResourceObjectCount {
                            kind: plural.clone(),
                            status,
                            count: 0,
                            detail: Some(detail.clone()),
                        },
                    );
                }
            }
        }
    }
    for (ns, labels) in ns_results.into_iter().flatten() {
        context.namespace_labels.insert(ns, labels);
    }

    // 3. Probe live existing object counts for resolved Namespaced CRDs in kube-system
    //    and any user-configured extra critical namespaces (excluding kube-node-lease).

    let namespaced_crds: Vec<WebhookResourceMeta> = crd_targets
        .into_iter()
        .filter_map(|(group, plural)| {
            let meta = context.resource_scopes.get(&format!("{group}/{plural}"))?;
            if meta.namespaced && !meta.version.is_empty() {
                Some(meta.clone())
            } else {
                None
            }
        })
        .collect();

    let mut count_futs = Vec::with_capacity(probe_namespaces.len() * namespaced_crds.len());
    for ns in &probe_namespaces {
        for meta in &namespaced_crds {
            let client_cloned = client.clone();
            let ns_cloned = ns.clone();
            let meta_cloned = meta.clone();
            let sem = Arc::clone(&semaphore);
            count_futs.push(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                let key = format!("{ns_cloned}|{}/{}", meta_cloned.group, meta_cloned.plural);
                let gvk = GroupVersionKind::gvk(
                    &meta_cloned.group,
                    &meta_cloned.version,
                    &meta_cloned.kind,
                );
                let ar = ApiResource::from_gvk_with_plural(&gvk, &meta_cloned.plural);
                let api: Api<DynamicObject> = Api::namespaced_with(client_cloned, &ns_cloned, &ar);
                let params = ListParams::default().limit(WEBHOOK_PROBE_LIST_LIMIT);
                let outcome = match api.list(&params).await {
                    Ok(list) => {
                        let remaining = list
                            .metadata
                            .remaining_item_count
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(0);
                        WebhookResourceObjectCount {
                            kind: meta_cloned.kind,
                            status: WebhookObjectProbeStatus::Counted,
                            count: list.items.len().saturating_add(remaining),
                            detail: None,
                        }
                    }
                    Err(kube::Error::Api(err)) if err.code == 403 => WebhookResourceObjectCount {
                        kind: meta_cloned.kind,
                        status: WebhookObjectProbeStatus::SkippedNoPermission,
                        count: 0,
                        detail: Some(err.message),
                    },
                    Err(kube::Error::Api(err)) if err.code == 404 => WebhookResourceObjectCount {
                        kind: meta_cloned.kind,
                        status: WebhookObjectProbeStatus::UnableToVerify,
                        count: 0,
                        detail: Some(err.message),
                    },
                    Err(err) => WebhookResourceObjectCount {
                        kind: meta_cloned.kind,
                        status: WebhookObjectProbeStatus::UnableToVerify,
                        count: 0,
                        detail: Some(err.to_string()),
                    },
                };
                Some((key, outcome))
            });
        }
    }

    for (key, outcome) in join_all(count_futs).await.into_iter().flatten() {
        context.existing_objects.insert(key, outcome);
    }

    context
}

/// Risk summary extracted from a single admission webhook entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookRiskSummary {
    pub config_name: String,
    pub webhook_name: String,
    pub kind: String,
    pub failure_policy: String,
    pub timeout_seconds: Option<i64>,
    pub reinvocation_policy: Option<String>,
    pub side_effects: Option<String>,
    pub high_blast_radius: bool,
    pub risk_notes: Vec<String>,
}

/// Extracts `timeoutSeconds`, `reinvocationPolicy`, `sideEffects`, and `failurePolicy: Fail`
/// blast-radius risk notes from all mutating and validating webhooks in `snapshot`.
#[must_use]
pub fn summarize_webhook_risks(snapshot: &AdmissionWebhookSnapshot) -> Vec<WebhookRiskSummary> {
    let mut out = Vec::new();
    collect_webhook_risks(
        &snapshot.mutating_webhooks,
        "MutatingWebhookConfiguration",
        &mut out,
    );
    collect_webhook_risks(
        &snapshot.validating_webhooks,
        "ValidatingWebhookConfiguration",
        &mut out,
    );
    out
}

fn collect_webhook_risks(configs: &[Value], kind: &str, out: &mut Vec<WebhookRiskSummary>) {
    for cfg in configs {
        let config_name = cfg
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let Some(webhooks) = cfg.get("webhooks").and_then(Value::as_array) else {
            continue;
        };
        for wh in webhooks {
            let webhook_name = wh
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unnamed")
                .to_owned();
            let failure_policy = wh
                .get("failurePolicy")
                .and_then(Value::as_str)
                .unwrap_or("Fail")
                .to_owned();
            let timeout_seconds = wh.get("timeoutSeconds").and_then(Value::as_i64);
            let reinvocation_policy = wh
                .get("reinvocationPolicy")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let side_effects = wh
                .get("sideEffects")
                .and_then(Value::as_str)
                .map(str::to_owned);

            let empty_ns_selector = match wh.get("namespaceSelector") {
                None | Some(Value::Null) => true,
                Some(Value::Object(map)) => {
                    let no_labels = map
                        .get("matchLabels")
                        .and_then(Value::as_object)
                        .is_none_or(serde_json::Map::is_empty);
                    let no_exprs = map
                        .get("matchExpressions")
                        .and_then(Value::as_array)
                        .is_none_or(Vec::is_empty);
                    no_labels && no_exprs
                }
                _ => false,
            };
            let matches_wildcard_rule =
                wh.get("rules")
                    .and_then(Value::as_array)
                    .is_some_and(|rules| {
                        rules.iter().any(|r| {
                            r.get("resources")
                                .and_then(Value::as_array)
                                .is_some_and(|res| res.iter().any(|v| v.as_str() == Some("*")))
                        })
                    });
            let is_fail_closed = failure_policy.eq_ignore_ascii_case("Fail");
            let high_blast_radius = is_fail_closed && (empty_ns_selector || matches_wildcard_rule);

            let mut risk_notes = Vec::new();
            if is_fail_closed {
                if high_blast_radius {
                    risk_notes.push(
                        "failurePolicy: Fail with broad namespace/resource scope (high blast radius)"
                            .to_owned(),
                    );
                } else {
                    risk_notes.push(
                        "failurePolicy: Fail blocks writes when webhook is unavailable".to_owned(),
                    );
                }
            }
            if let Some(t) = timeout_seconds {
                if t >= 10 {
                    risk_notes.push(format!(
                        "timeoutSeconds={t}s may add significant API write latency"
                    ));
                }
            } else {
                risk_notes.push("timeoutSeconds unset (defaults to 10s)".to_owned());
            }
            if reinvocation_policy.as_deref() == Some("IfNeeded") {
                risk_notes.push(
                    "reinvocationPolicy: IfNeeded can re-invoke mutator per request".to_owned(),
                );
            }
            if let Some(se) = side_effects.as_deref()
                && !matches!(se, "None" | "NoneOnDryRun")
            {
                risk_notes.push(format!("sideEffects: {se} is unsafe for dry-run admission"));
            }

            out.push(WebhookRiskSummary {
                config_name: config_name.clone(),
                webhook_name,
                kind: kind.to_owned(),
                failure_policy,
                timeout_seconds,
                reinvocation_policy,
                side_effects,
                high_blast_radius,
                risk_notes,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_webhook_risks_flags_fail_closed_broad_scope_timeout_and_reinvocation() {
        let snapshot = AdmissionWebhookSnapshot {
            mutating_webhooks: vec![serde_json::json!({
                "metadata": { "name": "broad-mutator" },
                "webhooks": [{
                    "name": "inject.example.io",
                    "failurePolicy": "Fail",
                    "timeoutSeconds": 15,
                    "reinvocationPolicy": "IfNeeded",
                    "sideEffects": "Some",
                    "namespaceSelector": {},
                    "rules": [{ "resources": ["*"] }]
                }]
            })],
            validating_webhooks: vec![serde_json::json!({
                "metadata": { "name": "scoped-validator" },
                "webhooks": [{
                    "name": "check.example.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 3,
                    "sideEffects": "None",
                    "namespaceSelector": { "matchLabels": { "env": "prod" } },
                    "rules": [{ "resources": ["pods"] }]
                }]
            })],
            ..Default::default()
        };

        let risks = summarize_webhook_risks(&snapshot);
        assert_eq!(risks.len(), 2);
        assert!(risks[0].high_blast_radius);
        assert_eq!(risks[0].timeout_seconds, Some(15));
        assert_eq!(risks[0].reinvocation_policy.as_deref(), Some("IfNeeded"));
        assert_eq!(risks[0].side_effects.as_deref(), Some("Some"));
        assert!(risks[0].risk_notes.len() >= 4);

        assert!(!risks[1].high_blast_radius);
        assert!(risks[1].risk_notes.is_empty());
    }

    #[test]
    fn collect_webhook_crd_targets_scans_vap_map_and_bindings() {
        let configs = vec![
            serde_json::json!({
                "kind": "ValidatingAdmissionPolicy",
                "spec": {
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": ["cert-manager.io"],
                            "resources": ["certificates/status"]
                        }]
                    }
                }
            }),
            serde_json::json!({
                "kind": "MutatingAdmissionPolicy",
                "spec": {
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": ["keda.sh"],
                            "resources": ["scaledobjects"]
                        }]
                    }
                }
            }),
            serde_json::json!({
                "kind": "MutatingAdmissionPolicyBinding",
                "spec": {
                    "matchResources": {
                        "resourceRules": [{
                            "apiGroups": ["serving.knative.dev", "apps"],
                            "resources": ["services", "deployments"]
                        }]
                    }
                }
            }),
        ];

        let targets = collect_webhook_crd_targets(&configs);
        assert!(targets.contains(&("cert-manager.io".to_owned(), "certificates".to_owned())));
        assert!(targets.contains(&("keda.sh".to_owned(), "scaledobjects".to_owned())));
        assert!(targets.contains(&("serving.knative.dev".to_owned(), "services".to_owned())));
        assert!(!targets.iter().any(|(g, _)| g == "apps"));
    }

    #[test]
    fn is_transient_admission_list_error_only_matches_retryable_http_codes() {
        let api_err = |code: u16| {
            kube::Error::Api(
                kube::core::Status::failure("transient", "InternalError")
                    .with_code(code)
                    .boxed(),
            )
        };
        for code in [429, 500, 502, 503, 504] {
            assert!(
                is_transient_admission_list_error(&api_err(code)),
                "expected HTTP {code} to be retryable"
            );
        }
        for code in [400, 401, 403, 404, 422] {
            assert!(
                !is_transient_admission_list_error(&api_err(code)),
                "expected HTTP {code} NOT to be retryable"
            );
        }
    }

    #[test]
    fn admission_retry_delay_caps_retry_after_seconds_on_429() {
        let make_429 = |retry_after: u32| {
            kube::Error::Api(
                kube::core::Status::failure("rate limited", "TooManyRequests")
                    .with_code(429)
                    .with_details(kube::core::response::StatusDetails {
                        name: String::new(),
                        group: String::new(),
                        kind: String::new(),
                        uid: String::new(),
                        causes: Vec::new(),
                        retry_after_seconds: retry_after,
                    })
                    .boxed(),
            )
        };
        assert_eq!(admission_retry_delay_ms(&make_429(1), 250), 1_000);
        assert_eq!(admission_retry_delay_ms(&make_429(30), 250), 2_000);
        assert_eq!(admission_retry_delay_ms(&make_429(0), 250), 250);
    }
}

//! Admission Webhook, `ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`, and
//! `wgpolicyk8s.io` (`v1beta1` / `v1alpha2`) Policy Report / Gatekeeper Constraint fetchers
//! (`F-05.8`, `F-20.3`).
//!
//! Fetches `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`,
//! `ValidatingAdmissionPolicy`, `ValidatingAdmissionPolicyBinding`, `MutatingAdmissionPolicy`,
//! `MutatingAdmissionPolicyBinding`, `PolicyReport`, `ClusterPolicyReport`, and optional
//! discovered Gatekeeper constraints while gracefully tolerating `403`/`404` on older clusters
//! or restricted RBAC roles.

use clustivo_types::AppError;
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::{ApiResource, verbs};
use serde_json::Value;

use crate::discovery::DiscoveryCache;
use crate::error::map_kube_error;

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

    let (mutating, mutating_warn) = list_admission_resource(
        client,
        "v1",
        "MutatingWebhookConfiguration",
        "mutatingwebhookconfigurations",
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
    )
    .await?;
    snapshot.validating_webhooks = validating;
    if let Some(w) = validating_warn {
        snapshot.warnings.push(w);
    }

    match list_admission_resource_strict_404(
        client,
        "v1",
        "ValidatingAdmissionPolicy",
        "validatingadmissionpolicies",
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.validating_admission_policies = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            snapshot.vap_unavailable = true;
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            // Fall back to `v1beta1` for Kubernetes 1.28–1.29 clusters.
            match list_admission_resource_strict_404(
                client,
                "v1beta1",
                "ValidatingAdmissionPolicy",
                "validatingadmissionpolicies",
            )
            .await?
            {
                ResourceListOutcome::Items(items) => {
                    snapshot.validating_admission_policies = items;
                }
                ResourceListOutcome::Forbidden(msg) => {
                    snapshot.vap_unavailable = true;
                    snapshot.warnings.push(msg);
                }
                ResourceListOutcome::NotFound => {
                    snapshot.vap_unavailable = true;
                    snapshot.warnings.push(
                        "ValidatingAdmissionPolicy API (admissionregistration.k8s.io/v1, v1beta1) is not served by this cluster"
                            .to_owned(),
                    );
                }
            }
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1"],
        "ValidatingAdmissionPolicyBinding",
        "validatingadmissionpolicybindings",
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.validating_admission_policy_bindings = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            snapshot.warnings.push(
                "ValidatingAdmissionPolicyBinding API (admissionregistration.k8s.io/v1, v1beta1) is not served by this cluster"
                    .to_owned(),
            );
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1", "v1alpha1"],
        "MutatingAdmissionPolicy",
        "mutatingadmissionpolicies",
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.mutating_admission_policies = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            snapshot.map_unavailable = true;
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            snapshot.map_unavailable = true;
            snapshot.warnings.push(
                "MutatingAdmissionPolicy API (admissionregistration.k8s.io/v1, v1beta1, v1alpha1) is not served by this cluster"
                    .to_owned(),
            );
        }
    }

    match list_admission_resource_with_fallback(
        client,
        &["v1", "v1beta1", "v1alpha1"],
        "MutatingAdmissionPolicyBinding",
        "mutatingadmissionpolicybindings",
    )
    .await?
    {
        ResourceListOutcome::Items(items) => {
            snapshot.mutating_admission_policy_bindings = items;
        }
        ResourceListOutcome::Forbidden(msg) => {
            snapshot.warnings.push(msg);
        }
        ResourceListOutcome::NotFound => {
            snapshot.warnings.push(
                "MutatingAdmissionPolicyBinding API (admissionregistration.k8s.io/v1, v1beta1, v1alpha1) is not served by this cluster"
                    .to_owned(),
            );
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
) -> Result<ResourceListOutcome, AppError> {
    let mut last_forbidden: Option<String> = None;
    for version in versions {
        match list_admission_resource_strict_404(client, version, kind, plural).await? {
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
) -> Result<(Vec<Value>, Option<String>), AppError> {
    match list_admission_resource_strict_404(client, version, kind, plural).await? {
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

async fn list_admission_resource_strict_404(
    client: &Client,
    version: &str,
    kind: &str,
    plural: &str,
) -> Result<ResourceListOutcome, AppError> {
    let gvk = GroupVersionKind::gvk("admissionregistration.k8s.io", version, kind);
    let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);

    match api.list(&ListParams::default()).await {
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
            Ok(ResourceListOutcome::Items(items))
        }
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(ResourceListOutcome::NotFound),
        Err(kube::Error::Api(status)) if status.code == 403 => {
            Ok(ResourceListOutcome::Forbidden(format!(
                "RBAC denied listing {kind} (admissionregistration.k8s.io/{version}): {}",
                status.message
            )))
        }
        Err(err) => Err(map_kube_error(
            &format!("list {kind} (admissionregistration.k8s.io/{version})"),
            &err,
        )),
    }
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
}

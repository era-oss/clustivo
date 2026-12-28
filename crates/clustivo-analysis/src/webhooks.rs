//! Pure-Rust Admission Webhooks, `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy`
//! Inspector (`F-05.8`, `F-20.3`).
//!
//! Analyzes `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`,
//! `ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`, and `MutatingAdmissionPolicyBinding`
//! objects alongside cluster `Service`, `EndpointSlice`, and `Endpoints` records to highlight
//! cluster-bricking risks such as:
//! - `failurePolicy: Fail` backed by a missing `Service` or a `Service` with 0 ready endpoints
//! - Wildcard `*/*` interception rules
//! - Interception of `kube-system` without an explicit `namespaceSelector` exclusion
//! - Webhook `timeoutSeconds` exceeding the recommended 10-second limit
//! - CEL mutation/matchCondition expressions, `reinvocationPolicy`, and dangling policy bindings

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use clustivo_types::{
    ClusterId, ClusterSnapshot, WebhookAuditContext, WebhookAuditEntry, WebhookAuditReport,
    WebhookKind, WebhookNamespaceObjectProbe, WebhookObjectProbeStatus, WebhookResourceMeta,
    WebhookRiskLevel, WebhookRuleSummary, WebhookScopeClass,
};
use serde_json::Value;

use crate::helpers::{LabelSelectorSpec, json_at, json_i64, json_str, resources_of_kind};

/// Recommended maximum admission webhook timeout in seconds before warning.
pub const DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS: i32 = 10;

/// Core system namespaces always audited for admission webhook exclusions.
pub const DEFAULT_CRITICAL_NAMESPACES: &[&str] = &["kube-system", "kube-node-lease"];

/// Core/control-plane Kubernetes base resource names (plural, lowercase, without subresource).
const CRITICAL_CORE_RESOURCES: &[&str] = &[
    "pods",
    "nodes",
    "secrets",
    "configmaps",
    "services",
    "endpoints",
    "endpointslices",
    "leases",
    "events",
    "namespaces",
    "serviceaccounts",
    "tokenreviews",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
    "deployments",
    "daemonsets",
    "statefulsets",
    "replicasets",
];

/// Operator/controller namespaces that commonly create CRs to be validated and must not be
/// suggested as blind `namespaceSelector` exclusions for CRD-only webhooks.
const PROTECTED_OPERATOR_NAMESPACES: &[&str] = &[
    "operators",
    "openshift-operators",
    "olm",
    "medik8s",
    "node-ops",
];

const NAMESPACE_OBJECT_SCOPED_NOTE: &str = "On kind: Namespace, namespaceSelector evaluates against the Namespace object's own labels; excluding kube-system/kube-node-lease would bypass UPDATE handling on those system namespaces' labels.";
const NAMESPACE_OBJECT_REMEDIATION: &str = "Do NOT blindly add namespaceSelector NotIn [\"kube-system\", \"kube-node-lease\"]: it would skip UPDATE handling of those namespaces' own labels.";

struct WebhookObjRef<'a> {
    json: &'a Value,
    kind: &'a str,
    fallback_name: &'a str,
    record_labels: Option<&'a BTreeMap<String, String>>,
    record_annotations: Option<&'a BTreeMap<String, String>>,
}

#[derive(Clone, Debug)]
struct ResolvedRuleResource {
    group: String,
    plural: String,
    kind_display: Option<String>,
    namespaced: bool,
    is_core_or_wildcard: bool,
}

#[derive(Clone, Debug)]
struct ScopeClassification {
    scope_class: WebhookScopeClass,
    scope_summary: String,
    matched_resources: Vec<ResolvedRuleResource>,
    requires_node_lease_exclusion: bool,
    all_cluster_scoped_non_namespace: bool,
    cluster_scoped_note: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct ServiceEndpointInfo {
    exists: bool,
    is_external_name: bool,
    ready_endpoints: u32,
    has_endpoint_slice: bool,
}

/// Audits all admission webhook configurations and `ValidatingAdmissionPolicy` objects inside
/// a [`ClusterSnapshot`] (`F-05.8`), auto-populating [`WebhookAuditContext`] from cached
/// discovery metadata, `Namespace` records, and any cached resource records.
#[must_use]
pub fn analyze_webhooks(snapshot: &ClusterSnapshot, now_epoch_ms: i64) -> WebhookAuditReport {
    let context = build_context_from_snapshot(snapshot);
    analyze_webhooks_with_context(snapshot, &context, now_epoch_ms)
}

/// Audits all admission webhook configurations and admission policies inside a [`ClusterSnapshot`]
/// using explicit cluster metadata from `context`.
#[must_use]
pub fn analyze_webhooks_with_context(
    snapshot: &ClusterSnapshot,
    context: &WebhookAuditContext,
    now_epoch_ms: i64,
) -> WebhookAuditReport {
    let mut webhook_objs: Vec<WebhookObjRef<'_>> = Vec::new();
    for kind in [
        "MutatingWebhookConfiguration",
        "ValidatingWebhookConfiguration",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "MutatingAdmissionPolicy",
        "MutatingAdmissionPolicyBinding",
    ] {
        for rec in resources_of_kind(snapshot, kind) {
            if let Some(json) = rec.summary_json.as_deref() {
                webhook_objs.push(WebhookObjRef {
                    json,
                    kind: rec.key.kind.kind.as_str(),
                    fallback_name: rec.key.name.as_str(),
                    record_labels: Some(&rec.labels),
                    record_annotations: Some(&rec.annotations),
                });
            }
        }
    }

    let empty_obj = Value::Object(Default::default());
    let mut services: Vec<(&Value, &str, Option<&str>)> = Vec::new();
    for rec in resources_of_kind(snapshot, "Service") {
        let obj = rec.summary_json.as_deref().unwrap_or(&empty_obj);
        services.push((obj, rec.key.name.as_str(), rec.key.namespace.as_deref()));
    }

    let mut endpoint_slices: Vec<(&Value, &str, Option<&str>, Option<&str>)> = Vec::new();
    for rec in resources_of_kind(snapshot, "EndpointSlice") {
        if let Some(json) = rec.summary_json.as_deref() {
            endpoint_slices.push((
                json,
                rec.key.name.as_str(),
                rec.key.namespace.as_deref(),
                rec.labels
                    .get("kubernetes.io/service-name")
                    .map(String::as_str),
            ));
        }
    }

    let mut endpoints: Vec<(&Value, &str, Option<&str>)> = Vec::new();
    for rec in resources_of_kind(snapshot, "Endpoints") {
        if let Some(json) = rec.summary_json.as_deref() {
            endpoints.push((json, rec.key.name.as_str(), rec.key.namespace.as_deref()));
        }
    }

    analyze_webhook_refs(
        &snapshot.cluster_id,
        &webhook_objs,
        &services,
        &endpoint_slices,
        &endpoints,
        context,
        now_epoch_ms,
    )
}

/// Builds a best-effort [`WebhookAuditContext`] purely from cached snapshot metadata.
fn build_context_from_snapshot(snapshot: &ClusterSnapshot) -> WebhookAuditContext {
    let mut ctx = WebhookAuditContext::default();

    for k in &snapshot.discovered_kinds {
        if k.plural.is_empty() {
            continue;
        }
        let key = format!(
            "{}/{}",
            k.group.to_ascii_lowercase(),
            k.plural.to_ascii_lowercase()
        );
        ctx.resource_scopes.insert(
            key,
            WebhookResourceMeta {
                group: k.group.clone(),
                version: k.version.clone(),
                plural: k.plural.clone(),
                kind: k.kind.clone(),
                namespaced: k.namespaced,
            },
        );
    }

    for rec in resources_of_kind(snapshot, "Namespace") {
        ctx.namespace_labels
            .insert(rec.key.name.clone(), rec.labels.clone());
    }

    let critical_namespaces = resolve_effective_critical_namespaces(&ctx.critical_namespaces);
    for records in snapshot.resources_by_kind.values() {
        let Some(first) = records.first() else {
            continue;
        };
        let k = &first.key.kind;
        if k.plural.is_empty() {
            continue;
        }
        let group_lower = k.group.to_ascii_lowercase();
        let plural_lower = k.plural.to_ascii_lowercase();
        let scope_key = format!("{group_lower}/{plural_lower}");
        ctx.resource_scopes
            .entry(scope_key.clone())
            .or_insert_with(|| WebhookResourceMeta {
                group: k.group.clone(),
                version: k.version.clone(),
                plural: k.plural.clone(),
                kind: k.kind.clone(),
                namespaced: k.namespaced,
            });
        if !k.namespaced {
            continue;
        }
        for ns in &critical_namespaces {
            let count = records
                .iter()
                .filter(|r| r.key.namespace.as_deref() == Some(ns.as_str()))
                .count();
            ctx.existing_objects.insert(
                format!("{ns}|{scope_key}"),
                clustivo_types::WebhookResourceObjectCount {
                    kind: k.kind.clone(),
                    status: WebhookObjectProbeStatus::Counted,
                    count,
                    detail: None,
                },
            );
        }
    }

    ctx
}

/// Resolves effective critical namespaces by always starting with [`DEFAULT_CRITICAL_NAMESPACES`]
/// and merging unique trimmed non-empty user-supplied entries.
#[must_use]
pub fn resolve_effective_critical_namespaces(extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(DEFAULT_CRITICAL_NAMESPACES.len() + extra.len());
    let mut seen = BTreeSet::new();
    for ns in DEFAULT_CRITICAL_NAMESPACES {
        let owned = (*ns).to_owned();
        if seen.insert(owned.clone()) {
            out.push(owned);
        }
    }
    for ns in extra {
        let trimmed = ns.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Audits raw Kubernetes admission webhook JSON objects against raw `Service`, `EndpointSlice`,
/// and `Endpoints` objects (`F-05.8`).
#[must_use]
pub fn analyze_webhook_objects(
    cluster_id: &ClusterId,
    webhook_configs: &[Value],
    services: &[Value],
    endpoint_slices: &[Value],
    endpoints: &[Value],
    now_epoch_ms: i64,
) -> WebhookAuditReport {
    let default_ctx = WebhookAuditContext::default();
    analyze_webhook_objects_with_context(
        cluster_id,
        webhook_configs,
        services,
        endpoint_slices,
        endpoints,
        &default_ctx,
        now_epoch_ms,
    )
}

/// Audits raw Kubernetes admission webhook JSON objects against raw `Service`, `EndpointSlice`,
/// and `Endpoints` objects using explicit cluster metadata from `context`.
#[must_use]
pub fn analyze_webhook_objects_with_context(
    cluster_id: &ClusterId,
    webhook_configs: &[Value],
    services: &[Value],
    endpoint_slices: &[Value],
    endpoints: &[Value],
    context: &WebhookAuditContext,
    now_epoch_ms: i64,
) -> WebhookAuditReport {
    let wh_refs: Vec<WebhookObjRef<'_>> = webhook_configs
        .iter()
        .map(|obj| WebhookObjRef {
            json: obj,
            kind: json_str(obj, &["kind"]).unwrap_or(""),
            fallback_name: json_str(obj, &["metadata", "name"]).unwrap_or("<unnamed>"),
            record_labels: None,
            record_annotations: None,
        })
        .collect();
    let svc_refs: Vec<(&Value, &str, Option<&str>)> = services
        .iter()
        .filter_map(|obj| {
            let name = json_str(obj, &["metadata", "name"])?;
            Some((obj, name, json_str(obj, &["metadata", "namespace"])))
        })
        .collect();
    let slice_refs: Vec<(&Value, &str, Option<&str>, Option<&str>)> = endpoint_slices
        .iter()
        .map(|obj| {
            (
                obj,
                json_str(obj, &["metadata", "name"]).unwrap_or(""),
                json_str(obj, &["metadata", "namespace"]),
                json_str(obj, &["metadata", "labels", "kubernetes.io/service-name"]),
            )
        })
        .collect();
    let ep_refs: Vec<(&Value, &str, Option<&str>)> = endpoints
        .iter()
        .filter_map(|obj| {
            let name = json_str(obj, &["metadata", "name"])?;
            Some((obj, name, json_str(obj, &["metadata", "namespace"])))
        })
        .collect();

    analyze_webhook_refs(
        cluster_id,
        &wh_refs,
        &svc_refs,
        &slice_refs,
        &ep_refs,
        context,
        now_epoch_ms,
    )
}

fn analyze_webhook_refs(
    cluster_id: &ClusterId,
    webhook_configs: &[WebhookObjRef<'_>],
    services: &[(&Value, &str, Option<&str>)],
    endpoint_slices: &[(&Value, &str, Option<&str>, Option<&str>)],
    endpoints: &[(&Value, &str, Option<&str>)],
    context: &WebhookAuditContext,
    now_epoch_ms: i64,
) -> WebhookAuditReport {
    let svc_index = build_service_index(services, endpoint_slices, endpoints);
    let effective_critical_ns = resolve_effective_critical_namespaces(&context.critical_namespaces);
    let mut mutating_policies_by_name: HashMap<&str, &Value> = HashMap::new();
    let mut vap_bindings_by_policy: HashMap<&str, Vec<&Value>> = HashMap::new();
    let mut map_bindings_by_policy: HashMap<&str, Vec<&Value>> = HashMap::new();
    for wh in webhook_configs {
        match wh.kind {
            "MutatingAdmissionPolicy" => {
                mutating_policies_by_name.insert(wh.fallback_name, wh.json);
            }
            "ValidatingAdmissionPolicyBinding" => {
                if let Some(policy_name) =
                    json_str(wh.json, &["spec", "policyName"]).filter(|s| !s.is_empty())
                {
                    vap_bindings_by_policy
                        .entry(policy_name)
                        .or_default()
                        .push(wh.json);
                }
            }
            "MutatingAdmissionPolicyBinding" => {
                if let Some(policy_name) =
                    json_str(wh.json, &["spec", "policyName"]).filter(|s| !s.is_empty())
                {
                    map_bindings_by_policy
                        .entry(policy_name)
                        .or_default()
                        .push(wh.json);
                }
            }
            _ => {}
        }
    }
    let mut entries = Vec::new();

    for wh in webhook_configs {
        let kind = match wh.kind {
            "MutatingWebhookConfiguration" => WebhookKind::MutatingWebhookConfiguration,
            "ValidatingWebhookConfiguration" => WebhookKind::ValidatingWebhookConfiguration,
            "ValidatingAdmissionPolicy" => WebhookKind::ValidatingAdmissionPolicy,
            "MutatingAdmissionPolicy" => WebhookKind::MutatingAdmissionPolicy,
            "MutatingAdmissionPolicyBinding" => WebhookKind::MutatingAdmissionPolicyBinding,
            _ => continue,
        };

        match kind {
            WebhookKind::MutatingWebhookConfiguration
            | WebhookKind::ValidatingWebhookConfiguration => {
                audit_webhook_config(
                    wh,
                    kind,
                    &svc_index,
                    context,
                    &effective_critical_ns,
                    now_epoch_ms,
                    &mut entries,
                );
            }
            WebhookKind::ValidatingAdmissionPolicy => {
                let name = json_str(wh.json, &["metadata", "name"]).unwrap_or(wh.fallback_name);
                let bindings = vap_bindings_by_policy
                    .get(name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                audit_validating_admission_policy(
                    wh,
                    bindings,
                    context,
                    &effective_critical_ns,
                    &mut entries,
                );
            }
            WebhookKind::MutatingAdmissionPolicy => {
                let name = json_str(wh.json, &["metadata", "name"]).unwrap_or(wh.fallback_name);
                let bindings = map_bindings_by_policy
                    .get(name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                audit_mutating_admission_policy(
                    wh,
                    bindings,
                    context,
                    &effective_critical_ns,
                    &mut entries,
                );
            }
            WebhookKind::MutatingAdmissionPolicyBinding => {
                audit_mutating_admission_policy_binding(
                    wh,
                    &mutating_policies_by_name,
                    context,
                    &effective_critical_ns,
                    &mut entries,
                );
            }
        }
    }

    entries.sort_by(|a, b| {
        b.risk
            .cmp(&a.risk)
            .then_with(|| a.config_name.cmp(&b.config_name))
            .then_with(|| a.webhook_name.cmp(&b.webhook_name))
    });

    let critical_count = entries
        .iter()
        .filter(|e| e.risk == WebhookRiskLevel::Critical)
        .count();
    let warning_count = entries
        .iter()
        .filter(|e| e.risk == WebhookRiskLevel::Warning)
        .count();
    let info_count = entries
        .iter()
        .filter(|e| e.risk == WebhookRiskLevel::Info)
        .count();
    let healthy_count = entries
        .iter()
        .filter(|e| e.risk == WebhookRiskLevel::Healthy)
        .count();
    let webhook_fail_count = entries
        .iter()
        .filter(|e| !e.kind.is_in_process_policy() && e.failure_policy.eq_ignore_ascii_case("Fail"))
        .count();
    let policy_fail_count = entries
        .iter()
        .filter(|e| e.kind.is_in_process_policy() && e.failure_policy.eq_ignore_ascii_case("Fail"))
        .count();
    let fail_policy_count = webhook_fail_count + policy_fail_count;
    let ignore_policy_count = entries
        .iter()
        .filter(|e| e.failure_policy.eq_ignore_ascii_case("Ignore"))
        .count();

    WebhookAuditReport {
        cluster_id: cluster_id.clone(),
        entries,
        critical_count,
        warning_count,
        info_count,
        healthy_count,
        fail_policy_count,
        webhook_fail_count,
        policy_fail_count,
        ignore_policy_count,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

fn build_service_index(
    services: &[(&Value, &str, Option<&str>)],
    endpoint_slices: &[(&Value, &str, Option<&str>, Option<&str>)],
    endpoints: &[(&Value, &str, Option<&str>)],
) -> HashMap<(String, String), ServiceEndpointInfo> {
    let mut index: HashMap<(String, String), ServiceEndpointInfo> = HashMap::new();

    for &(svc, name, ns_opt) in services {
        let ns = ns_opt.unwrap_or("default").to_owned();
        let is_external_name = json_str(svc, &["spec", "type"])
            .is_some_and(|t| t.eq_ignore_ascii_case("ExternalName"));
        index.insert(
            (ns, name.to_owned()),
            ServiceEndpointInfo {
                exists: true,
                is_external_name,
                ready_endpoints: 0,
                has_endpoint_slice: false,
            },
        );
    }

    // Track deduplicated ready endpoint addresses per service across EndpointSlices.
    let mut slice_seen: HashMap<(String, String), HashSet<String>> = HashMap::new();
    let mut slice_anon_ready: HashMap<(String, String), u32> = HashMap::new();
    let mut services_with_slices: HashSet<(String, String)> = HashSet::new();

    for &(slice, _, ns_opt, label_svc_name) in endpoint_slices {
        let ns = ns_opt.unwrap_or("default").to_owned();
        let Some(svc_name) = label_svc_name
            .filter(|s| !s.is_empty())
            .or_else(|| json_str(slice, &["metadata", "labels", "kubernetes.io/service-name"]))
        else {
            continue;
        };
        let key = (ns, svc_name.to_owned());
        services_with_slices.insert(key.clone());

        if let Some(eps) = slice.get("endpoints").and_then(Value::as_array) {
            for ep in eps {
                // Per Kubernetes EndpointSlice API, omitted `conditions.ready` defaults to `true`.
                let ready = json_at(ep, &["conditions", "ready"])
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if !ready {
                    continue;
                }
                if let Some(addrs) = ep.get("addresses").and_then(Value::as_array)
                    && !addrs.is_empty()
                {
                    let seen = slice_seen.entry(key.clone()).or_default();
                    for addr in addrs.iter().filter_map(Value::as_str) {
                        seen.insert(addr.to_owned());
                    }
                } else {
                    *slice_anon_ready.entry(key.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    for key in &services_with_slices {
        let unique_addrs = slice_seen
            .get(key)
            .map_or(0u32, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
        let anon = slice_anon_ready.get(key).copied().unwrap_or(0);
        let entry = index.entry(key.clone()).or_default();
        entry.has_endpoint_slice = true;
        entry.ready_endpoints = unique_addrs.saturating_add(anon);
    }

    // Legacy Endpoints fallback when no EndpointSlice exists for the service.
    for &(ep, name, ns_opt) in endpoints {
        let ns = ns_opt.unwrap_or("default").to_owned();
        let key = (ns, name.to_owned());
        if services_with_slices.contains(&key) {
            continue;
        }
        let mut ready_count = 0u32;
        if let Some(subsets) = ep.get("subsets").and_then(Value::as_array) {
            for subset in subsets {
                if let Some(addrs) = subset.get("addresses").and_then(Value::as_array) {
                    let count = u32::try_from(addrs.len()).unwrap_or(u32::MAX);
                    ready_count = ready_count.saturating_add(count);
                }
            }
        }
        let entry = index.entry(key).or_default();
        if !entry.has_endpoint_slice {
            entry.ready_endpoints = ready_count;
        }
    }

    index
}

fn audit_webhook_config(
    wh_ref: &WebhookObjRef<'_>,
    kind: WebhookKind,
    svc_index: &HashMap<(String, String), ServiceEndpointInfo>,
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
    now_epoch_ms: i64,
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let obj = wh_ref.json;
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or(wh_ref.fallback_name)
        .to_owned();
    let managed_by_hint =
        detect_managed_by_hint(obj, wh_ref.record_labels, wh_ref.record_annotations);
    let Some(webhooks) = obj.get("webhooks").and_then(Value::as_array) else {
        return;
    };

    for wh in webhooks {
        let webhook_name = wh
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>")
            .to_owned();
        // Per admissionregistration.k8s.io/v1, omitted failurePolicy defaults to "Fail".
        let failure_policy = wh
            .get("failurePolicy")
            .and_then(Value::as_str)
            .unwrap_or("Fail")
            .to_owned();
        let timeout_seconds = json_i64(wh, &["timeoutSeconds"]).and_then(|t| i32::try_from(t).ok());
        let is_fail_policy = failure_policy.eq_ignore_ascii_case("Fail");

        let service_namespace =
            json_str(wh, &["clientConfig", "service", "namespace"]).map(str::to_owned);
        let service_name = json_str(wh, &["clientConfig", "service", "name"]).map(str::to_owned);
        let service_port =
            json_i64(wh, &["clientConfig", "service", "port"]).and_then(|p| i32::try_from(p).ok());

        let (service_exists, ready_endpoints, is_external_name) =
            match (&service_namespace, &service_name) {
                (Some(ns), Some(name)) => svc_index
                    .get(&(ns.clone(), name.clone()))
                    .map_or((false, 0, false), |info| {
                        (info.exists, info.ready_endpoints, info.is_external_name)
                    }),
                _ => (false, 0, false),
            };

        let rules = parse_webhook_rules(wh.get("rules").and_then(Value::as_array));
        let scope_info = classify_rules_scope(&rules, context);
        let ns_only_rules = is_namespace_object_only_rules(&rules);
        let ns_selector = wh.get("namespaceSelector");
        let namespace_selector_summary = format_label_selector(ns_selector);
        let object_selector_summary = format_label_selector(wh.get("objectSelector"));
        let existing_objects_in_kube_system = if ns_only_rules {
            None
        } else {
            probe_existing_objects_in_namespace("kube-system", &scope_info, context)
        };
        let cluster_scoped_note = if ns_only_rules {
            Some(NAMESPACE_OBJECT_SCOPED_NOTE.to_owned())
        } else {
            scope_info.cluster_scoped_note.clone()
        };
        let scope_summary = if ns_only_rules {
            format_explicit_rules_scope(&rules)
        } else {
            scope_info.scope_summary.clone()
        };

        let missing_critical_ns = find_missing_critical_namespaces(
            ns_selector,
            &rules,
            &scope_info,
            context,
            effective_critical_ns,
        );

        let mut risk = WebhookRiskLevel::Healthy;
        let mut findings = Vec::new();
        let mut remediations = Vec::new();

        // 1. Backing Service & ready endpoints check (cluster-bricking risk when failurePolicy: Fail).
        if let (Some(ns), Some(name)) = (&service_namespace, &service_name) {
            if !service_exists {
                if is_fail_policy {
                    escalate(&mut risk, WebhookRiskLevel::Critical);
                    findings.push(format!(
                        "failurePolicy: Fail backed by missing Service {ns}/{name} (risks blocking matching API writes)"
                    ));
                    remediations.push(format!(
                        "Restore Service {ns}/{name} or temporarily switch failurePolicy to Ignore"
                    ));
                } else {
                    escalate(&mut risk, WebhookRiskLevel::Warning);
                    findings.push(format!(
                        "Backing Service {ns}/{name} does not exist (webhook inactive; failurePolicy: {failure_policy})"
                    ));
                    remediations.push(format!(
                        "Restore Service {ns}/{name} or remove stale webhook configuration {config_name}"
                    ));
                }
            } else if !is_external_name && ready_endpoints == 0 {
                if is_fail_policy {
                    escalate(&mut risk, WebhookRiskLevel::Critical);
                    findings.push(format!(
                        "failurePolicy: Fail backed by Service {ns}/{name} with 0 ready endpoints (cluster-bricking risk)"
                    ));
                    remediations.push(format!(
                        "Restore healthy pods behind Service {ns}/{name} or set failurePolicy: Ignore"
                    ));
                } else {
                    escalate(&mut risk, WebhookRiskLevel::Warning);
                    findings.push(format!(
                        "Service {ns}/{name} has 0 ready endpoints (failurePolicy: {failure_policy})"
                    ));
                    remediations.push(format!(
                        "Check pods/readiness probes for Service {ns}/{name}"
                    ));
                }
            }
        }

        // 2. Wildcard rules check.
        if has_wildcard_rule(&rules) {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            if is_full_wildcard_rule(&rules) {
                findings
                    .push("Wildcard */* rule intercepts all API groups and resources".to_owned());
            } else {
                findings.push(
                    "Wildcard rule intercepts broad or subresource wildcard targets".to_owned(),
                );
            }
            remediations.push(
                "Scope webhook rules to explicit apiGroups, apiVersions, and resources".to_owned(),
            );
        }

        // 3. Scope-aware critical namespace exclusion check.
        let targets_webhook_or_core_deadlock = rules.iter().any(|r| {
            r.resources.iter().any(|res| {
                let base = base_resource_name(res);
                matches!(
                    base.as_str(),
                    "*" | "*/*"
                        | "mutatingwebhookconfigurations"
                        | "validatingwebhookconfigurations"
                        | "pods"
                        | "deployments"
                )
            })
        });
        let immediate_outage_risk = (service_name.is_some()
            && (!service_exists || (!is_external_name && ready_endpoints == 0)))
            || service_namespace.as_deref() == Some("kube-system");

        if ns_only_rules {
            if !missing_critical_ns.is_empty() {
                escalate(&mut risk, WebhookRiskLevel::Info);
                findings.push(
                    "Admission webhook targets only Namespace objects (cannot block pods, daemonsets, or leases inside kube-system/kube-node-lease)"
                        .to_owned(),
                );
                remediations.push(NAMESPACE_OBJECT_REMEDIATION.to_owned());
            }
        } else if scope_info.scope_class != WebhookScopeClass::CrdOnlyClusterScoped
            && !missing_critical_ns.is_empty()
        {
            let missing_label = missing_critical_ns.join(", ");
            if is_fail_policy {
                if scope_info.scope_class == WebhookScopeClass::CriticalCoreWildcard {
                    escalate(&mut risk, WebhookRiskLevel::Critical);
                    let mut msg = format!(
                        "failurePolicy: Fail intercepts critical core/wildcard resources in {missing_label} without explicit namespaceSelector exclusion"
                    );
                    if immediate_outage_risk {
                        msg.push_str(" (immediate outage/deadlock risk)");
                    }
                    findings.push(msg);

                    if service_namespace.as_deref() == Some("kube-system")
                        || targets_webhook_or_core_deadlock
                    {
                        findings.push(
                            "failurePolicy: Fail with kube-system interception risks self-deadlock during webhook/control-plane recovery"
                                .to_owned(),
                        );
                    }
                } else {
                    escalate(&mut risk, WebhookRiskLevel::Warning);
                    findings.push(format!(
                        "failurePolicy: Fail intercepts CRD-only resources in {missing_label} without explicit namespaceSelector exclusion (blocks matching CRD writes if webhook is unavailable)"
                    ));
                }
            } else if scope_info.scope_class == WebhookScopeClass::CriticalCoreWildcard {
                escalate(&mut risk, WebhookRiskLevel::Warning);
                findings.push(format!(
                    "failurePolicy: Ignore intercepts critical core/wildcard resources in {missing_label} without explicit namespaceSelector exclusion (no deadlock, but adds admission latency/load to system resources)"
                ));
            } else {
                escalate(&mut risk, WebhookRiskLevel::Info);
                findings.push(format!(
                    "failurePolicy: Ignore CRD-only webhook does not exclude {missing_label} (low risk; kube-apiserver fails open)"
                ));
                let eff_timeout = timeout_seconds.unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS);
                if service_name.is_some()
                    && !is_external_name
                    && ready_endpoints <= 1
                    && eff_timeout >= DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS
                {
                    findings.push(format!(
                        "Only {ready_endpoints} ready endpoint(s) with timeoutSeconds={eff_timeout}s: if the webhook pod hangs, writes to these CRD(s) only may be delayed up to {eff_timeout}s before failing open"
                    ));
                }
            }

            if let Some(rem) = build_exclusion_remediation(
                &missing_critical_ns,
                &scope_info,
                service_namespace.as_deref(),
                existing_objects_in_kube_system.as_ref(),
                context,
            ) {
                remediations.push(rem);
            }
        }

        // 4. Timeout > 10s check.
        if let Some(timeout) = timeout_seconds
            && timeout > DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS
        {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push(format!(
                "timeoutSeconds ({timeout}s) exceeds recommended {DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS}s limit"
            ));
            remediations.push(format!(
                "Reduce timeoutSeconds to <= {DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS}s or optimize webhook latency"
            ));
        }

        // 5. clientConfig.caBundle X.509 expiry & validity check (reusing crate::tls parser).
        if let Some(ca_bundle) = json_str(wh, &["clientConfig", "caBundle"])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match crate::tls::parse_x509_certificate(ca_bundle.as_bytes()) {
                Ok(cert) => {
                    if now_epoch_ms > 0 {
                        let days = cert.days_remaining(now_epoch_ms);
                        if cert.not_after_epoch_ms <= now_epoch_ms {
                            escalate(
                                &mut risk,
                                if is_fail_policy {
                                    WebhookRiskLevel::Critical
                                } else {
                                    WebhookRiskLevel::Warning
                                },
                            );
                            findings.push(format!(
                                "clientConfig.caBundle expired ({} day(s) ago); API server TLS verification will fail",
                                days.saturating_abs()
                            ));
                            remediations.push(
                                "Rotate webhook TLS CA bundle and update clientConfig.caBundle"
                                    .to_owned(),
                            );
                        } else if days < crate::tls::DEFAULT_TLS_EXPIRY_WARN_DAYS {
                            escalate(&mut risk, WebhookRiskLevel::Warning);
                            findings
                                .push(format!("clientConfig.caBundle expires in {days} day(s)"));
                            remediations.push(
                                "Schedule webhook CA bundle rotation before expiry".to_owned(),
                            );
                        }
                    }
                }
                Err(err) => {
                    escalate(&mut risk, WebhookRiskLevel::Warning);
                    findings.push(format!(
                        "clientConfig.caBundle could not be parsed as X.509 ({err})"
                    ));
                    remediations.push(
                        "Verify clientConfig.caBundle contains valid base64-encoded PEM certificate(s)"
                            .to_owned(),
                    );
                }
            }
        }

        // 6. sideEffects check (admissionregistration.k8s.io/v1 requires None or NoneOnDryRun).
        if let Some(side_effects) = wh.get("sideEffects").and_then(Value::as_str)
            && !matches!(side_effects, "None" | "NoneOnDryRun")
        {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push(format!(
                "sideEffects is '{side_effects}' (blocks kubectl --dry-run and is disallowed in v1)"
            ));
            remediations.push("Set sideEffects to None or NoneOnDryRun".to_owned());
        }

        // 7. Non-escalating objectSelector hint for wildcard rules.
        if has_wildcard_rule(&rules) && wh.get("objectSelector").is_none() {
            findings.push(
                "No objectSelector set on wildcard webhook (consider scoping to labeled objects)"
                    .to_owned(),
            );
        }

        if let Some(hint) = &managed_by_hint
            && !remediations.is_empty()
        {
            remediations.push(managed_by_remediation_note(hint));
        }

        let finding = if findings.is_empty() {
            if scope_info.scope_class == WebhookScopeClass::CrdOnlyClusterScoped {
                "Healthy cluster-scoped CRD admission webhook (namespaceSelector not applicable)"
                    .to_owned()
            } else {
                "Healthy admission webhook".to_owned()
            }
        } else {
            findings.join("; ")
        };
        let remediation = remediations.join("; ");

        entries.push(WebhookAuditEntry {
            config_name: config_name.clone(),
            webhook_name,
            kind,
            failure_policy,
            timeout_seconds,
            service_namespace,
            service_name,
            service_port,
            service_exists,
            ready_endpoints,
            rules,
            risk,
            scope_class: scope_info.scope_class,
            scope_summary,
            namespace_selector_summary,
            object_selector_summary,
            binding_selector_summary: None,
            match_conditions_summary: format_match_conditions(
                json_at(wh, &["matchConditions"]).and_then(Value::as_array),
            ),
            validation_actions_summary: None,
            existing_objects_in_kube_system,
            cluster_scoped_note,
            managed_by_hint: managed_by_hint.clone(),
            finding,
            remediation,
        });
    }
}

fn audit_validating_admission_policy(
    wh_ref: &WebhookObjRef<'_>,
    bindings: &[&Value],
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let obj = wh_ref.json;
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let managed_by_hint =
        detect_managed_by_hint(obj, wh_ref.record_labels, wh_ref.record_annotations);
    let failure_policy = json_str(obj, &["spec", "failurePolicy"])
        .unwrap_or("Fail")
        .to_owned();
    let raw_rules =
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]).and_then(Value::as_array);
    let rules = parse_webhook_rules(raw_rules);
    let scope_info = classify_rules_scope(&rules, context);
    let ns_only_rules = is_namespace_object_only_rules(&rules);
    let ns_selector = json_at(obj, &["spec", "matchConstraints", "namespaceSelector"]);
    let obj_selector = json_at(obj, &["spec", "matchConstraints", "objectSelector"]);
    let namespace_selector_summary = format_label_selector(ns_selector);
    let object_selector_summary = format_label_selector(obj_selector);
    let match_conditions = json_at(obj, &["spec", "matchConditions"]).and_then(Value::as_array);
    let match_conditions_summary = format_match_conditions(match_conditions);
    let binding_selector_summary = format_binding_selectors(bindings);
    let (validation_actions_summary, can_deny) = collect_validation_actions(bindings);
    let existing_objects_in_kube_system = if ns_only_rules {
        None
    } else {
        probe_existing_objects_in_namespace("kube-system", &scope_info, context)
    };
    let cluster_scoped_note = if ns_only_rules {
        Some(NAMESPACE_OBJECT_SCOPED_NOTE.to_owned())
    } else {
        scope_info.cluster_scoped_note.clone()
    };

    let scope_summary = format_scope_summary_for_policy(&rules, &scope_info);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();
    let block_risk = if can_deny {
        WebhookRiskLevel::Warning
    } else {
        WebhookRiskLevel::Info
    };

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, block_risk);
        if is_full_wildcard_rule(&rules) {
            findings
                .push("Wildcard */* resourceRule matches all API groups and resources".to_owned());
        } else {
            findings.push(
                "Wildcard resourceRule matches broad or subresource wildcard targets".to_owned(),
            );
        }
        remediations.push(
            "Restrict spec.matchConstraints.resourceRules to explicit groups and resources"
                .to_owned(),
        );
    }

    if let Some(tc_warn) = type_checking_warning_summary(obj) {
        escalate(&mut risk, block_risk);
        findings.push(tc_warn);
        remediations.push(
            "Fix CEL type-checking warnings reported in status.typeChecking.expressionWarnings"
                .to_owned(),
        );
    }

    audit_param_kind_and_ref(
        obj,
        bindings,
        true,
        &mut risk,
        &mut findings,
        &mut remediations,
    );

    let validations_empty = json_at(obj, &["spec", "validations"])
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if validations_empty {
        escalate(&mut risk, block_risk);
        findings.push("ValidatingAdmissionPolicy defines no CEL validations".to_owned());
        remediations.push("Add at least one expression under spec.validations".to_owned());
    }

    let missing_critical_ns = find_missing_critical_namespaces(
        ns_selector,
        &rules,
        &scope_info,
        context,
        effective_critical_ns,
    );
    if ns_only_rules {
        // Policy targets only core/v1 Namespace objects themselves — never warn or advise
        // excluding kube-system/kube-node-lease via namespaceSelector (would bypass UPDATE guards).
        let cel_mentions_system = cel_expressions_mention_system_namespaces(obj);
        if risk == WebhookRiskLevel::Healthy {
            escalate(&mut risk, WebhookRiskLevel::Info);
        }
        let mut msg = "In-process CEL policy targets only Namespace objects (cannot block pods, daemonsets, or leases inside kube-system/kube-node-lease)".to_owned();
        if cel_mentions_system {
            msg.push_str("; CEL validations reference built-in system namespaces");
        }
        findings.push(msg);
        remediations.push(NAMESPACE_OBJECT_REMEDIATION.to_owned());
    } else if scope_info.scope_class != WebhookScopeClass::CrdOnlyClusterScoped
        && !missing_critical_ns.is_empty()
        && rules_require_critical_ns_audit(&rules)
    {
        if bindings.is_empty() {
            escalate(&mut risk, WebhookRiskLevel::Info);
            findings.push(format!(
                "In-process CEL policy targets sensitive resource(s) and does not exclude {}, but no ValidatingAdmissionPolicyBinding currently attaches this policy (not enforcing Deny)",
                missing_critical_ns.join(", ")
            ));
        } else {
            let mut deny_missing_ns: Vec<String> = Vec::new();
            let mut non_deny_missing_ns: Vec<String> = Vec::new();
            for b in bindings {
                let b_ns_sel = json_at(b, &["spec", "matchResources", "namespaceSelector"]);
                let b_raw_rules = json_at(b, &["spec", "matchResources", "resourceRules"])
                    .and_then(Value::as_array);
                let b_rules = parse_webhook_rules(b_raw_rules);
                let b_scope = if b_rules.is_empty() {
                    None
                } else {
                    Some(classify_rules_scope(&b_rules, context))
                };
                let eff_rules = if b_rules.is_empty() { &rules } else { &b_rules };
                let eff_scope = b_scope.as_ref().unwrap_or(&scope_info);
                if eff_scope.scope_class == WebhookScopeClass::CrdOnlyClusterScoped
                    || is_namespace_object_only_rules(eff_rules)
                    || !rules_require_critical_ns_audit(eff_rules)
                {
                    continue;
                }
                let b_missing = find_missing_critical_namespaces(
                    b_ns_sel,
                    eff_rules,
                    eff_scope,
                    context,
                    effective_critical_ns,
                );
                if b_missing.is_empty() {
                    continue;
                }
                let target = if binding_can_deny(b) {
                    &mut deny_missing_ns
                } else {
                    &mut non_deny_missing_ns
                };
                for ns in b_missing {
                    if !target.contains(&ns) {
                        target.push(ns);
                    }
                }
            }

            if !deny_missing_ns.is_empty() {
                escalate(&mut risk, WebhookRiskLevel::Warning);
                findings.push(format!(
                    "In-process CEL policy targets sensitive resource(s) and may evaluate against {} without explicit namespaceSelector exclusion on a Deny-capable binding",
                    deny_missing_ns.join(", ")
                ));
                if let Some(advice) = build_exclusion_remediation(
                    &deny_missing_ns,
                    &scope_info,
                    None,
                    existing_objects_in_kube_system.as_ref(),
                    context,
                ) {
                    remediations.push(advice);
                }
            } else if !non_deny_missing_ns.is_empty() {
                escalate(&mut risk, WebhookRiskLevel::Info);
                findings.push(format!(
                    "Non-enforcing (Audit/Warn) binding(s) evaluate sensitive resource(s) in {} without explicit namespaceSelector exclusion (no Deny-capable binding exposes these namespaces)",
                    non_deny_missing_ns.join(", ")
                ));
            }
        }
    }

    if let Some(hint) = &managed_by_hint
        && !remediations.is_empty()
    {
        remediations.push(managed_by_remediation_note(hint));
    }

    let finding = if findings.is_empty() {
        "Healthy in-process ValidatingAdmissionPolicy".to_owned()
    } else {
        findings.join("; ")
    };

    entries.push(WebhookAuditEntry {
        config_name: config_name.clone(),
        webhook_name: config_name,
        kind: WebhookKind::ValidatingAdmissionPolicy,
        failure_policy,
        timeout_seconds: None,
        service_namespace: None,
        service_name: None,
        service_port: None,
        service_exists: false,
        ready_endpoints: 0,
        rules,
        risk,
        scope_class: scope_info.scope_class,
        scope_summary,
        namespace_selector_summary,
        object_selector_summary,
        binding_selector_summary,
        match_conditions_summary,
        validation_actions_summary,
        existing_objects_in_kube_system,
        cluster_scoped_note,
        managed_by_hint,
        finding,
        remediation: remediations.join("; "),
    });
}

fn audit_mutating_admission_policy(
    wh_ref: &WebhookObjRef<'_>,
    bindings: &[&Value],
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let obj = wh_ref.json;
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let managed_by_hint =
        detect_managed_by_hint(obj, wh_ref.record_labels, wh_ref.record_annotations);
    let failure_policy = json_str(obj, &["spec", "failurePolicy"])
        .unwrap_or("Fail")
        .to_owned();
    let reinvocation_policy = json_str(obj, &["spec", "reinvocationPolicy"]).unwrap_or("Never");
    let raw_rules =
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]).and_then(Value::as_array);
    let rules = parse_webhook_rules(raw_rules);
    let scope_info = classify_rules_scope(&rules, context);
    let ns_only_rules = is_namespace_object_only_rules(&rules);
    let ns_selector = json_at(obj, &["spec", "matchConstraints", "namespaceSelector"]);
    let obj_selector = json_at(obj, &["spec", "matchConstraints", "objectSelector"]);
    let namespace_selector_summary = format_label_selector(ns_selector);
    let object_selector_summary = format_label_selector(obj_selector);
    let match_conditions = json_at(obj, &["spec", "matchConditions"]).and_then(Value::as_array);
    let match_conditions_summary = format_match_conditions(match_conditions);
    let binding_selector_summary = format_binding_selectors(bindings);
    let existing_objects_in_kube_system = if ns_only_rules {
        None
    } else {
        probe_existing_objects_in_namespace("kube-system", &scope_info, context)
    };
    let cluster_scoped_note = if ns_only_rules {
        Some(NAMESPACE_OBJECT_SCOPED_NOTE.to_owned())
    } else {
        scope_info.cluster_scoped_note.clone()
    };
    let scope_summary = format_scope_summary_for_policy(&rules, &scope_info);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        if is_full_wildcard_rule(&rules) {
            findings
                .push("Wildcard */* resourceRule mutates all API groups and resources".to_owned());
        } else {
            findings.push(
                "Wildcard resourceRule mutates broad or subresource wildcard targets".to_owned(),
            );
        }
        remediations.push(
            "Restrict spec.matchConstraints.resourceRules to explicit groups and resources"
                .to_owned(),
        );
    }

    if let Some(tc_warn) = type_checking_warning_summary(obj) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(tc_warn);
        remediations.push(
            "Fix CEL type-checking warnings reported in status.typeChecking.expressionWarnings"
                .to_owned(),
        );
    }

    audit_param_kind_and_ref(
        obj,
        bindings,
        false,
        &mut risk,
        &mut findings,
        &mut remediations,
    );

    let missing_critical_ns = find_missing_critical_namespaces(
        ns_selector,
        &rules,
        &scope_info,
        context,
        effective_critical_ns,
    );
    let binding_excludes_critical = all_bindings_exclude_critical(
        bindings,
        &rules,
        &scope_info,
        context,
        effective_critical_ns,
    );
    if ns_only_rules {
        if risk == WebhookRiskLevel::Healthy {
            escalate(&mut risk, WebhookRiskLevel::Info);
        }
        findings.push(
            "In-process CEL policy targets only Namespace objects (cannot mutate pods, daemonsets, or leases inside kube-system/kube-node-lease)"
                .to_owned(),
        );
        remediations.push(NAMESPACE_OBJECT_REMEDIATION.to_owned());
    } else if scope_info.scope_class != WebhookScopeClass::CrdOnlyClusterScoped
        && !missing_critical_ns.is_empty()
        && !binding_excludes_critical
        && rules_require_critical_ns_audit(&rules)
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(format!(
            "In-process CEL policy may mutate sensitive resource(s) in {} without explicit namespaceSelector exclusion",
            missing_critical_ns.join(", ")
        ));
        if let Some(advice) = build_exclusion_remediation(
            &missing_critical_ns,
            &scope_info,
            None,
            existing_objects_in_kube_system.as_ref(),
            context,
        ) {
            remediations.push(advice);
        }
    }

    let mutations = json_at(obj, &["spec", "mutations"]).and_then(Value::as_array);
    let mut cel_summaries: Vec<String> = Vec::new();
    let mut empty_mutation_expr = false;
    match mutations {
        Some(arr) if !arr.is_empty() => {
            for m in arr {
                let patch_type = m
                    .get("patchType")
                    .and_then(Value::as_str)
                    .unwrap_or("ApplyConfiguration");
                let expr = json_str(m, &["applyConfiguration", "expression"])
                    .or_else(|| json_str(m, &["jsonPatch", "expression"]))
                    .unwrap_or("")
                    .trim();
                if expr.is_empty() {
                    empty_mutation_expr = true;
                } else {
                    cel_summaries.push(format!("{patch_type}({})", truncate_cel_preview(expr, 64)));
                }
            }
        }
        _ => {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push("MutatingAdmissionPolicy defines no CEL mutations".to_owned());
            remediations.push("Add at least one mutation under spec.mutations".to_owned());
        }
    }

    if empty_mutation_expr {
        if failure_policy.eq_ignore_ascii_case("Fail") {
            escalate(&mut risk, WebhookRiskLevel::Critical);
        } else {
            escalate(&mut risk, WebhookRiskLevel::Warning);
        }
        findings.push(
            "MutatingAdmissionPolicy contains a mutation with an empty CEL expression".to_owned(),
        );
        remediations.push(
            "Populate applyConfiguration.expression or jsonPatch.expression for every mutation"
                .to_owned(),
        );
    }

    let match_cond_count = match_conditions.map_or(0, Vec::len);
    if let Some(conds) = match_conditions {
        let has_empty_cond = conds.iter().any(|c| {
            c.get("expression")
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
        });
        if has_empty_cond {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push("matchConditions contains an empty CEL expression".to_owned());
            remediations.push("Provide valid CEL expressions in spec.matchConditions".to_owned());
        }
    }

    if reinvocation_policy.eq_ignore_ascii_case("IfNeeded") && has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(
            "reinvocationPolicy: IfNeeded combined with wildcard rules increases admission latency"
                .to_owned(),
        );
        remediations.push(
            "Narrow matchConstraints or set reinvocationPolicy: Never unless chaining mutations"
                .to_owned(),
        );
    }

    if let Some(hint) = &managed_by_hint
        && !remediations.is_empty()
    {
        remediations.push(managed_by_remediation_note(hint));
    }

    let mut summary_parts = Vec::new();
    if !cel_summaries.is_empty() {
        summary_parts.push(format!("CEL: {}", cel_summaries.join(", ")));
    }
    summary_parts.push(format!("reinvocationPolicy: {reinvocation_policy}"));
    if match_cond_count > 0 {
        summary_parts.push(format!("{match_cond_count} matchCondition(s)"));
    }

    let finding = if findings.is_empty() {
        format!(
            "Healthy in-process MutatingAdmissionPolicy ({})",
            summary_parts.join("; ")
        )
    } else {
        format!("{}; {}", findings.join("; "), summary_parts.join("; "))
    };

    entries.push(WebhookAuditEntry {
        config_name: config_name.clone(),
        webhook_name: config_name,
        kind: WebhookKind::MutatingAdmissionPolicy,
        failure_policy,
        timeout_seconds: None,
        service_namespace: None,
        service_name: None,
        service_port: None,
        service_exists: false,
        ready_endpoints: 0,
        rules,
        risk,
        scope_class: scope_info.scope_class,
        scope_summary,
        namespace_selector_summary,
        object_selector_summary,
        binding_selector_summary,
        match_conditions_summary,
        validation_actions_summary: None,
        existing_objects_in_kube_system,
        cluster_scoped_note,
        managed_by_hint,
        finding,
        remediation: remediations.join("; "),
    });
}

fn audit_mutating_admission_policy_binding(
    wh_ref: &WebhookObjRef<'_>,
    known_policies: &HashMap<&str, &Value>,
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let obj = wh_ref.json;
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let managed_by_hint =
        detect_managed_by_hint(obj, wh_ref.record_labels, wh_ref.record_annotations);
    let policy_name = json_str(obj, &["spec", "policyName"])
        .unwrap_or("")
        .to_owned();
    let param_not_found = json_str(obj, &["spec", "paramRef", "parameterNotFoundAction"])
        .unwrap_or("Allow")
        .to_owned();
    let referenced_policy = if policy_name.is_empty() {
        None
    } else {
        known_policies.get(policy_name.as_str()).copied()
    };
    let raw_rules =
        json_at(obj, &["spec", "matchResources", "resourceRules"]).and_then(Value::as_array);
    let mut rules = parse_webhook_rules(raw_rules);
    if rules.is_empty()
        && let Some(policy) = referenced_policy
    {
        let p_raw_rules = json_at(policy, &["spec", "matchConstraints", "resourceRules"])
            .and_then(Value::as_array);
        rules = parse_webhook_rules(p_raw_rules);
    }
    let scope_info = classify_rules_scope(&rules, context);
    let ns_only_rules = is_namespace_object_only_rules(&rules);
    let ns_selector = json_at(obj, &["spec", "matchResources", "namespaceSelector"]);
    let obj_selector = json_at(obj, &["spec", "matchResources", "objectSelector"]);
    let namespace_selector_summary = format_label_selector(ns_selector);
    let object_selector_summary = format_label_selector(obj_selector);
    let existing_objects_in_kube_system = if ns_only_rules {
        None
    } else {
        probe_existing_objects_in_namespace("kube-system", &scope_info, context)
    };
    let cluster_scoped_note = if ns_only_rules {
        Some(NAMESPACE_OBJECT_SCOPED_NOTE.to_owned())
    } else {
        scope_info.cluster_scoped_note.clone()
    };
    let scope_summary = format_scope_summary_for_policy(&rules, &scope_info);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    if policy_name.is_empty() {
        escalate(&mut risk, WebhookRiskLevel::Critical);
        findings.push("MutatingAdmissionPolicyBinding has empty spec.policyName".to_owned());
        remediations.push("Set spec.policyName to a valid MutatingAdmissionPolicy".to_owned());
    } else if !known_policies.is_empty() && referenced_policy.is_none() {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(format!(
            "Binding references missing MutatingAdmissionPolicy '{policy_name}'"
        ));
        remediations.push(format!(
            "Create MutatingAdmissionPolicy '{policy_name}' or remove stale binding '{config_name}'"
        ));
    }

    if let Some(policy) = referenced_policy
        && json_at(policy, &["spec", "paramKind"]).is_some_and(|v| !v.is_null())
        && json_at(obj, &["spec", "paramRef"]).is_none_or(Value::is_null)
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(format!(
            "Referenced MutatingAdmissionPolicy '{policy_name}' defines spec.paramKind but binding omits spec.paramRef"
        ));
        remediations.push("Configure spec.paramRef on this binding".to_owned());
    }

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        if is_full_wildcard_rule(&rules) {
            findings.push("Binding matchResources uses wildcard */* rules".to_owned());
        } else {
            findings
                .push("Binding matchResources uses broad or subresource wildcard rules".to_owned());
        }
        remediations
            .push("Scope spec.matchResources.resourceRules to explicit resources".to_owned());
    }

    let policy_excludes_critical = referenced_policy.is_some_and(|p| {
        let p_ns_sel = json_at(p, &["spec", "matchConstraints", "namespaceSelector"]);
        let p_raw_rules =
            json_at(p, &["spec", "matchConstraints", "resourceRules"]).and_then(Value::as_array);
        let p_rules = parse_webhook_rules(p_raw_rules);
        let p_scope = classify_rules_scope(&p_rules, context);
        p_scope.scope_class == WebhookScopeClass::CrdOnlyClusterScoped
            || find_missing_critical_namespaces(
                p_ns_sel,
                &p_rules,
                &p_scope,
                context,
                effective_critical_ns,
            )
            .is_empty()
    });
    let missing_critical_ns = find_missing_critical_namespaces(
        ns_selector,
        &rules,
        &scope_info,
        context,
        effective_critical_ns,
    );
    if ns_only_rules {
        if risk == WebhookRiskLevel::Healthy {
            escalate(&mut risk, WebhookRiskLevel::Info);
        }
        findings.push(
            "In-process CEL policy binding targets only Namespace objects (cannot mutate pods, daemonsets, or leases inside kube-system/kube-node-lease)"
                .to_owned(),
        );
        remediations.push(NAMESPACE_OBJECT_REMEDIATION.to_owned());
    } else if !policy_excludes_critical
        && scope_info.scope_class != WebhookScopeClass::CrdOnlyClusterScoped
        && !missing_critical_ns.is_empty()
        && rules_require_critical_ns_audit(&rules)
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(format!(
            "Binding may target {} without explicit namespaceSelector exclusion",
            missing_critical_ns.join(", ")
        ));
        remediations.push(format!(
            "Exclude {} in spec.matchResources.namespaceSelector",
            missing_critical_ns.join(", ")
        ));
    }

    if param_not_found.eq_ignore_ascii_case("Deny") {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(
            "spec.paramRef.parameterNotFoundAction is Deny (missing param CR blocks admissions)"
                .to_owned(),
        );
        remediations.push(
            "Verify parameter resource exists or switch parameterNotFoundAction to Allow"
                .to_owned(),
        );
    }

    if let Some(hint) = &managed_by_hint
        && !remediations.is_empty()
    {
        remediations.push(managed_by_remediation_note(hint));
    }

    let webhook_name = if policy_name.is_empty() {
        config_name.clone()
    } else {
        format!("{config_name} -> {policy_name}")
    };
    let finding = if findings.is_empty() {
        format!("Healthy MutatingAdmissionPolicyBinding targeting '{policy_name}'")
    } else {
        findings.join("; ")
    };

    entries.push(WebhookAuditEntry {
        config_name,
        webhook_name,
        kind: WebhookKind::MutatingAdmissionPolicyBinding,
        failure_policy: param_not_found,
        timeout_seconds: None,
        service_namespace: None,
        service_name: None,
        service_port: None,
        service_exists: false,
        ready_endpoints: 0,
        rules,
        risk,
        scope_class: scope_info.scope_class,
        scope_summary,
        namespace_selector_summary,
        object_selector_summary,
        binding_selector_summary: None,
        match_conditions_summary: None,
        validation_actions_summary: None,
        existing_objects_in_kube_system,
        cluster_scoped_note,
        managed_by_hint,
        finding,
        remediation: remediations.join("; "),
    });
}

fn truncate_cel_preview(s: &str, max_chars: usize) -> String {
    let single_line: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single_line.chars();
    let preview: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{preview}...")
    } else {
        preview
    }
}

fn parse_webhook_rules(raw_rules: Option<&Vec<Value>>) -> Vec<WebhookRuleSummary> {
    let Some(arr) = raw_rules else {
        return Vec::new();
    };
    arr.iter()
        .map(|r| WebhookRuleSummary {
            api_groups: string_array(r, "apiGroups"),
            api_versions: string_array(r, "apiVersions"),
            resources: string_array(r, "resources"),
            operations: string_array(r, "operations"),
            scope: r.get("scope").and_then(Value::as_str).map(str::to_owned),
        })
        .collect()
}

fn base_resource_name(resource: &str) -> String {
    resource
        .split('/')
        .next()
        .unwrap_or(resource)
        .to_ascii_lowercase()
}

fn is_critical_core_resource(group_lower: &str, base_resource: &str) -> bool {
    match group_lower {
        "" => matches!(
            base_resource,
            "pods"
                | "nodes"
                | "secrets"
                | "configmaps"
                | "services"
                | "endpoints"
                | "events"
                | "namespaces"
                | "serviceaccounts"
        ),
        "*" => CRITICAL_CORE_RESOURCES.contains(&base_resource),
        "apps" => matches!(
            base_resource,
            "deployments" | "daemonsets" | "statefulsets" | "replicasets"
        ),
        "coordination.k8s.io" => base_resource == "leases",
        "discovery.k8s.io" => base_resource == "endpointslices",
        "events.k8s.io" => base_resource == "events",
        "authentication.k8s.io" => base_resource == "tokenreviews",
        "admissionregistration.k8s.io" => matches!(
            base_resource,
            "validatingwebhookconfigurations" | "mutatingwebhookconfigurations"
        ),
        _ => false,
    }
}

fn lookup_resource_meta<'a>(
    context: &'a WebhookAuditContext,
    group_lower: &str,
    plural_lower: &str,
) -> Option<&'a WebhookResourceMeta> {
    let exact = format!("{group_lower}/{plural_lower}");
    if let Some(meta) = context.resource_scopes.get(&exact) {
        return Some(meta);
    }
    context.resource_scopes.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(&exact) {
            Some(v)
        } else {
            None
        }
    })
}

fn classify_rules_scope(
    rules: &[WebhookRuleSummary],
    context: &WebhookAuditContext,
) -> ScopeClassification {
    if rules.is_empty() {
        return ScopeClassification {
            scope_class: WebhookScopeClass::Unknown,
            scope_summary: "No rules".to_owned(),
            matched_resources: Vec::new(),
            requires_node_lease_exclusion: false,
            all_cluster_scoped_non_namespace: false,
            cluster_scoped_note: None,
        };
    }

    let mut matched: Vec<ResolvedRuleResource> = Vec::new();
    let mut seen_keys: BTreeSet<(String, String, bool)> = BTreeSet::new();
    let mut has_core_or_wildcard = false;
    let mut core_or_wild_has_wildcard = false;
    let mut has_namespaced_crd = false;
    let mut has_cluster_crd = false;
    let mut requires_node_lease = false;

    for rule in rules {
        let groups: Vec<&str> = if rule.api_groups.is_empty() {
            vec![""]
        } else {
            rule.api_groups.iter().map(String::as_str).collect()
        };
        let rule_version_is_wild = rule.api_versions.iter().any(|v| v.contains('*'));
        let resources: Vec<&str> = rule.resources.iter().map(String::as_str).collect();
        let fallback_namespaced = !rule
            .scope
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Cluster"));

        for &group in &groups {
            let group_lower = group.to_ascii_lowercase();
            let group_is_core_or_wild = group_lower.is_empty() || group_lower == "*";
            let group_contains_wild = group_lower.contains('*');
            for &res in &resources {
                let res_trimmed = res.trim();
                let res_lower = res_trimmed.to_ascii_lowercase();
                let res_is_wild = res_lower == "*" || res_lower == "*/*";
                let res_contains_wild = res_lower.contains('*');
                let base = if res_is_wild {
                    res_lower.clone()
                } else {
                    base_resource_name(res_trimmed)
                };
                let is_core_or_wild = group_is_core_or_wild
                    || res_is_wild
                    || is_critical_core_resource(&group_lower, &base);
                if res_is_wild
                    || (group_lower == "coordination.k8s.io" && base == "leases")
                    || (group_is_core_or_wild && base == "namespaces")
                    || group_lower == "*"
                {
                    requires_node_lease = true;
                }

                let meta = if res_is_wild {
                    None
                } else {
                    lookup_resource_meta(context, &group_lower, &base)
                };
                let namespaced = if is_core_or_wild {
                    meta.map_or(fallback_namespaced, |m| m.namespaced)
                } else {
                    // Never treat `scope: "*"` as wildcard when apiGroups/resources target CRDs.
                    meta.map_or(fallback_namespaced, |m| m.namespaced)
                };
                if is_core_or_wild {
                    has_core_or_wildcard = true;
                    if group_contains_wild || rule_version_is_wild || res_contains_wild {
                        core_or_wild_has_wildcard = true;
                    }
                } else if namespaced {
                    has_namespaced_crd = true;
                } else {
                    has_cluster_crd = true;
                }

                let dedup_key = (group_lower.clone(), base.clone(), namespaced);
                if seen_keys.insert(dedup_key) {
                    matched.push(ResolvedRuleResource {
                        group: group_lower.clone(),
                        plural: base,
                        kind_display: meta.map(|m| m.kind.clone()),
                        namespaced,
                        is_core_or_wildcard: is_core_or_wild,
                    });
                }
            }
        }
    }

    let format_target = |r: &ResolvedRuleResource| -> String {
        if r.group.is_empty() {
            format!("core/{}", r.plural)
        } else {
            format!("{}/{}", r.group, r.plural)
        }
    };

    let all_cluster_scoped_non_namespace = !matched.is_empty()
        && matched.iter().all(|r| {
            !r.namespaced && r.plural != "namespaces" && r.plural != "*" && r.plural != "*/*"
        });

    let (scope_class, scope_summary, cluster_scoped_note) = if has_core_or_wildcard {
        let targets: Vec<String> = matched
            .iter()
            .filter(|r| r.is_core_or_wildcard)
            .map(format_target)
            .collect();
        let prefix = if core_or_wild_has_wildcard {
            "Core/Wildcard"
        } else {
            "Core"
        };
        let display = if targets.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}: {}", targets.join(", "))
        };
        let note = if all_cluster_scoped_non_namespace {
            Some(format!(
                "Cluster-scoped resource(s) ({}): kube-apiserver ignores namespaceSelector for cluster-scoped resources; do not add namespaceSelector.",
                targets.join(", ")
            ))
        } else {
            None
        };
        (WebhookScopeClass::CriticalCoreWildcard, display, note)
    } else if has_cluster_crd && !has_namespaced_crd {
        let targets: Vec<String> = matched.iter().map(format_target).collect();
        let summary = format!("CRD-only (Cluster): {}", targets.join(", "));
        let note = format!(
            "Cluster-scoped CRD(s) ({}): kube-apiserver ignores namespaceSelector for cluster-scoped resources; do not add namespaceSelector.",
            targets.join(", ")
        );
        (WebhookScopeClass::CrdOnlyClusterScoped, summary, Some(note))
    } else if has_namespaced_crd && has_cluster_crd {
        let parts: Vec<String> = matched
            .iter()
            .map(|r| {
                let scope_lbl = if r.namespaced {
                    "Namespaced"
                } else {
                    "Cluster"
                };
                format!("{} ({scope_lbl})", format_target(r))
            })
            .collect();
        let cluster_targets: Vec<String> = matched
            .iter()
            .filter(|r| !r.namespaced)
            .map(format_target)
            .collect();
        let summary = format!("CRD-only (Mixed): {}", parts.join(", "));
        let note = format!(
            "Cluster-scoped CRD(s) ({}): kube-apiserver ignores namespaceSelector for cluster-scoped resources; namespaceSelector applies only to namespaced CRDs.",
            cluster_targets.join(", ")
        );
        (WebhookScopeClass::CrdOnlyMixed, summary, Some(note))
    } else if has_namespaced_crd {
        let targets: Vec<String> = matched.iter().map(format_target).collect();
        let summary = format!("CRD-only (Namespaced): {}", targets.join(", "));
        (WebhookScopeClass::CrdOnlyNamespaced, summary, None)
    } else {
        (
            WebhookScopeClass::Unknown,
            "No matched resources".to_owned(),
            None,
        )
    };

    ScopeClassification {
        scope_class,
        scope_summary,
        matched_resources: matched,
        requires_node_lease_exclusion: requires_node_lease,
        all_cluster_scoped_non_namespace,
        cluster_scoped_note,
    }
}

fn format_label_selector(selector: Option<&Value>) -> Option<String> {
    let obj = selector?.as_object()?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(ml) = obj.get("matchLabels").and_then(Value::as_object) {
        let mut sorted: Vec<(&String, &Value)> = ml.iter().collect();
        sorted.sort_by_key(|(k, _)| *k);
        for (k, v) in sorted {
            if let Some(s) = v.as_str() {
                parts.push(format!("{k}={s}"));
            }
        }
    }
    if let Some(exprs) = obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            if key.is_empty() || op.is_empty() {
                continue;
            }
            match op {
                "In" | "NotIn" => {
                    let vals: Vec<&str> = expr
                        .get("values")
                        .and_then(Value::as_array)
                        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    parts.push(format!("{key} {op} [{}]", vals.join(", ")));
                }
                _ => parts.push(format!("{key} {op}")),
            }
        }
    }
    if parts.is_empty() {
        Some("{} (matches all)".to_owned())
    } else {
        Some(parts.join(", "))
    }
}

fn string_array(obj: &Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn is_full_wildcard_rule(rules: &[WebhookRuleSummary]) -> bool {
    rules.iter().any(|r| {
        let all_groups = r.api_groups.iter().any(|g| g.trim() == "*");
        let all_resources = r.resources.iter().any(|res| {
            let t = res.trim();
            t == "*" || t == "*/*"
        });
        (all_groups && all_resources) || r.resources.iter().any(|res| res.trim() == "*/*")
    })
}

fn has_wildcard_rule(rules: &[WebhookRuleSummary]) -> bool {
    rules.iter().any(|r| {
        let all_groups = r.api_groups.iter().any(|g| g.trim() == "*");
        let has_resource_wildcard = r.resources.iter().any(|res| res.trim().contains('*'));
        let targets_core_res = r.resources.iter().any(|res| {
            let base = base_resource_name(res.trim());
            is_critical_core_resource("*", &base)
        });
        has_resource_wildcard || (all_groups && targets_core_res)
    })
}

fn rules_require_critical_ns_audit(rules: &[WebhookRuleSummary]) -> bool {
    has_wildcard_rule(rules) || touches_sensitive_in_process_resource(rules)
}

fn format_scope_summary_for_policy(
    rules: &[WebhookRuleSummary],
    scope_info: &ScopeClassification,
) -> String {
    if !rules.is_empty() && !has_wildcard_rule(rules) {
        format_explicit_rules_scope(rules)
    } else {
        scope_info.scope_summary.clone()
    }
}

fn all_bindings_exclude_critical(
    bindings: &[&Value],
    policy_rules: &[WebhookRuleSummary],
    policy_scope: &ScopeClassification,
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
) -> bool {
    !bindings.is_empty()
        && bindings.iter().all(|b| {
            let b_ns_sel = json_at(b, &["spec", "matchResources", "namespaceSelector"]);
            let b_raw_rules =
                json_at(b, &["spec", "matchResources", "resourceRules"]).and_then(Value::as_array);
            let b_rules = parse_webhook_rules(b_raw_rules);
            let b_scope = if b_rules.is_empty() {
                None
            } else {
                Some(classify_rules_scope(&b_rules, context))
            };
            let eff_rules = if b_rules.is_empty() {
                policy_rules
            } else {
                &b_rules
            };
            let eff_scope = b_scope.as_ref().unwrap_or(policy_scope);
            eff_scope.scope_class == WebhookScopeClass::CrdOnlyClusterScoped
                || find_missing_critical_namespaces(
                    b_ns_sel,
                    eff_rules,
                    eff_scope,
                    context,
                    effective_critical_ns,
                )
                .is_empty()
        })
}

fn find_missing_critical_namespaces(
    namespace_selector: Option<&Value>,
    rules: &[WebhookRuleSummary],
    scope_info: &ScopeClassification,
    context: &WebhookAuditContext,
    effective_critical_ns: &[String],
) -> Vec<String> {
    if rules.is_empty()
        || scope_info.scope_class == WebhookScopeClass::CrdOnlyClusterScoped
        || scope_info.all_cluster_scoped_non_namespace
    {
        return Vec::new();
    }

    let excludes_ks = excludes_namespace(namespace_selector, "kube-system", context);
    let mut missing = Vec::new();
    for ns in effective_critical_ns {
        if ns == "kube-node-lease" {
            // Only require `kube-node-lease` exclusion for core/wildcard webhooks matching
            // leases/namespaces/wildcards, OR when `kube-system` itself is unexcluded on core/wildcard.
            // CRD-only webhooks never target `leases` inside `kube-node-lease`.
            let required = scope_info.scope_class == WebhookScopeClass::CriticalCoreWildcard
                && (scope_info.requires_node_lease_exclusion || !excludes_ks);
            if !required {
                continue;
            }
        }
        if !excludes_namespace(namespace_selector, ns, context) {
            missing.push(ns.clone());
        }
    }
    missing
}

/// Evaluates whether a Kubernetes `LabelSelector` excludes `target_ns`.
///
/// When `context.namespace_labels` contains actual labels for `target_ns`, evaluates the full
/// `LabelSelector` (`matchLabels` + `matchExpressions`: `In`, `NotIn`, `Exists`, `DoesNotExist`)
/// directly against those labels (always injecting `kubernetes.io/metadata.name = target_ns`).
/// Otherwise falls back to matching against `kubernetes.io/metadata.name` / `name` and known
/// `kube-system` labels.
fn excludes_namespace(
    namespace_selector: Option<&Value>,
    target_ns: &str,
    context: &WebhookAuditContext,
) -> bool {
    let Some(sel_val) = namespace_selector else {
        return false;
    };
    let Some(sel_obj) = sel_val.as_object() else {
        return false;
    };
    if sel_obj.is_empty() {
        return false;
    }

    if let Some(actual) = context.namespace_labels.get(target_ns) {
        let mut labels = actual.clone();
        labels
            .entry("kubernetes.io/metadata.name".to_owned())
            .or_insert_with(|| target_ns.to_owned());
        if let Some(spec) = parse_strict_label_selector(sel_val) {
            return !spec.matches(&labels);
        }
    }

    // Fallback when actual namespace labels are not provided.
    if let Some(ml) = sel_obj.get("matchLabels").and_then(Value::as_object) {
        let targets_this_ns = ml.iter().any(|(k, v)| {
            (k == "kubernetes.io/metadata.name" || k == "name") && v.as_str() == Some(target_ns)
        });
        // Do NOT return false early when matchLabels names target_ns: Kubernetes ANDs
        // matchLabels with matchExpressions, so a NotIn/In clause can still exclude target_ns.
        if !targets_this_ns {
            for (k, v) in ml {
                let Some(val) = v.as_str() else {
                    continue;
                };
                if k == "kubernetes.io/metadata.name" || k == "name" {
                    if val != target_ns {
                        return true;
                    }
                } else if target_ns != "kube-system" || !is_known_kube_system_label(k, val) {
                    return true;
                }
            }
        }
    }

    if let Some(exprs) = sel_obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            if key.is_empty() {
                continue;
            }
            let values: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();

            if key == "kubernetes.io/metadata.name" || key == "name" {
                match op {
                    "NotIn" if values.contains(&target_ns) => return true,
                    "In" if !values.is_empty() && !values.contains(&target_ns) => return true,
                    "DoesNotExist" => return true,
                    _ => {}
                }
            } else {
                match op {
                    "In" if !values.is_empty()
                        && values.iter().all(|val| {
                            target_ns != "kube-system" || !is_known_kube_system_label(key, val)
                        }) =>
                    {
                        return true;
                    }
                    "Exists"
                        if target_ns != "kube-system" || !is_known_kube_system_label_key(key) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
        }
    }

    false
}

/// Parses a Kubernetes `LabelSelector` strictly (`matchLabels` and `matchExpressions` only).
fn parse_strict_label_selector(val: &Value) -> Option<LabelSelectorSpec> {
    let obj = val.as_object()?;
    if obj.is_empty() || obj.contains_key("matchLabels") || obj.contains_key("matchExpressions") {
        LabelSelectorSpec::from_k8s_selector_json(val)
    } else {
        None
    }
}

fn probe_existing_objects_in_namespace(
    namespace: &str,
    scope_info: &ScopeClassification,
    context: &WebhookAuditContext,
) -> Option<WebhookNamespaceObjectProbe> {
    if scope_info.scope_class == WebhookScopeClass::CrdOnlyClusterScoped {
        return Some(WebhookNamespaceObjectProbe {
            namespace: namespace.to_owned(),
            status: WebhookObjectProbeStatus::NotApplicable,
            total_count: 0,
            counts_by_kind: Vec::new(),
            detail: Some("cluster-scoped CRDs are not namespaced".to_owned()),
        });
    }

    let mut counts_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_count = 0usize;
    let mut saw_any = false;
    let mut saw_counted = false;
    let mut saw_skipped = false;
    let mut saw_unable = false;
    let mut details: Vec<String> = Vec::new();

    for r in &scope_info.matched_resources {
        if !r.namespaced || r.plural == "*" || r.plural == "*/*" {
            continue;
        }
        let probe_key = format!("{namespace}|{}/{}", r.group, r.plural);
        let Some(entry) = context.existing_objects.get(&probe_key) else {
            continue;
        };
        saw_any = true;
        let kind_name = if !entry.kind.is_empty() {
            entry.kind.clone()
        } else {
            r.kind_display.clone().unwrap_or_else(|| r.plural.clone())
        };
        match entry.status {
            WebhookObjectProbeStatus::Counted => {
                saw_counted = true;
                total_count = total_count.saturating_add(entry.count);
                *counts_map.entry(kind_name).or_insert(0) += entry.count;
            }
            WebhookObjectProbeStatus::SkippedNoPermission => {
                saw_skipped = true;
                if let Some(d) = &entry.detail {
                    details.push(d.clone());
                }
            }
            WebhookObjectProbeStatus::UnableToVerify => {
                saw_unable = true;
                if let Some(d) = &entry.detail {
                    details.push(d.clone());
                }
            }
            WebhookObjectProbeStatus::NotApplicable => {}
        }
    }

    if !saw_any {
        return None;
    }

    let status = if saw_counted && total_count > 0 {
        WebhookObjectProbeStatus::Counted
    } else if saw_skipped {
        WebhookObjectProbeStatus::SkippedNoPermission
    } else if saw_unable {
        WebhookObjectProbeStatus::UnableToVerify
    } else if saw_counted {
        WebhookObjectProbeStatus::Counted
    } else {
        WebhookObjectProbeStatus::NotApplicable
    };

    Some(WebhookNamespaceObjectProbe {
        namespace: namespace.to_owned(),
        status,
        total_count,
        counts_by_kind: counts_map.into_iter().collect(),
        detail: if details.is_empty() {
            None
        } else {
            Some(details.join("; "))
        },
    })
}

fn namespace_has_existing_objects(
    namespace: &str,
    scope_info: &ScopeClassification,
    context: &WebhookAuditContext,
) -> bool {
    scope_info.matched_resources.iter().any(|r| {
        if !r.namespaced || r.plural == "*" || r.plural == "*/*" {
            return false;
        }
        let key = format!("{namespace}|{}/{}", r.group, r.plural);
        context
            .existing_objects
            .get(&key)
            .is_some_and(|c| c.status == WebhookObjectProbeStatus::Counted && c.count > 0)
    })
}

fn build_exclusion_remediation(
    missing_critical_ns: &[String],
    scope_info: &ScopeClassification,
    service_namespace: Option<&str>,
    kube_system_probe: Option<&WebhookNamespaceObjectProbe>,
    context: &WebhookAuditContext,
) -> Option<String> {
    if scope_info.scope_class == WebhookScopeClass::CrdOnlyClusterScoped {
        return None;
    }

    let mut notes = Vec::new();
    let ks_missing = missing_critical_ns.iter().any(|n| n == "kube-system");

    let ks_has_objects = ks_missing
        && kube_system_probe
            .is_some_and(|p| p.status == WebhookObjectProbeStatus::Counted && p.total_count > 0);
    let ks_unverified = ks_missing
        && kube_system_probe.is_some_and(|p| {
            matches!(
                p.status,
                WebhookObjectProbeStatus::SkippedNoPermission
                    | WebhookObjectProbeStatus::UnableToVerify
            )
        });

    if ks_has_objects && let Some(probe) = kube_system_probe {
        let non_zero: Vec<String> = probe
            .counts_by_kind
            .iter()
            .filter(|(_, c)| *c > 0)
            .map(|(k, c)| format!("{c} existing `{k}` resources"))
            .collect();
        let desc = if non_zero.len() == 1 {
            non_zero[0].clone()
        } else if non_zero.is_empty() {
            format!("{} existing resources", probe.total_count)
        } else {
            non_zero.join(", ")
        };
        notes.push(format!(
            "Do NOT exclude `kube-system`: {desc} live in `kube-system`; excluding it would silently bypass validation."
        ));
    } else if ks_unverified && let Some(probe) = kube_system_probe {
        notes.push(format!(
            "Existing object probe in `kube-system` is {}: verify no matching resources exist in `kube-system` before adding a namespaceSelector exclusion.",
            probe.display_summary()
        ));
    }

    let safe_to_recommend: Vec<String> = missing_critical_ns
        .iter()
        .filter(|ns| {
            let n = ns.as_str();
            if n == "kube-system" && (ks_has_objects || ks_unverified) {
                return false;
            }
            if scope_info.scope_class.is_crd_only() {
                if PROTECTED_OPERATOR_NAMESPACES.contains(&n) {
                    return false;
                }
                if service_namespace == Some(n) {
                    return false;
                }
            }
            !namespace_has_existing_objects(n, scope_info, context)
        })
        .cloned()
        .collect();

    if !safe_to_recommend.is_empty() {
        let quoted: Vec<String> = safe_to_recommend
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect();
        if scope_info.scope_class == WebhookScopeClass::CriticalCoreWildcard {
            notes.push(format!(
                "Add namespaceSelector.matchExpressions excluding kubernetes.io/metadata.name NotIn [{}]",
                quoted.join(", ")
            ));
        } else if scope_info.scope_class == WebhookScopeClass::CrdOnlyMixed {
            notes.push(format!(
                "For namespaced CRDs only (never cluster-scoped CRDs), optionally exclude {} via namespaceSelector.matchExpressions (kubernetes.io/metadata.name NotIn [{}]) after confirming no operator/controller creates matching CRs there",
                safe_to_recommend.join(", "),
                quoted.join(", ")
            ));
        } else {
            notes.push(format!(
                "If matching CRs are not needed in {}, optionally exclude via namespaceSelector.matchExpressions (kubernetes.io/metadata.name NotIn [{}]); never exclude operator/controller namespaces",
                safe_to_recommend.join(", "),
                quoted.join(", ")
            ));
        }
    }

    if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    }
}

fn detect_managed_by_hint(
    obj: &Value,
    record_labels: Option<&BTreeMap<String, String>>,
    record_annotations: Option<&BTreeMap<String, String>>,
) -> Option<String> {
    let label = |key: &str| -> Option<&str> {
        record_labels
            .and_then(|m| m.get(key).map(String::as_str))
            .or_else(|| json_str(obj, &["metadata", "labels", key]))
            .filter(|s| !s.trim().is_empty())
    };
    let annotation = |key: &str| -> Option<&str> {
        record_annotations
            .and_then(|m| m.get(key).map(String::as_str))
            .or_else(|| json_str(obj, &["metadata", "annotations", key]))
            .filter(|s| !s.trim().is_empty())
    };

    // Check Flux labels before generic Helm labels: Flux HelmRelease always stamps standard
    // Helm labels too, which would otherwise shadow the more specific Flux hint.
    if let Some(helm_name) = label("helm.toolkit.fluxcd.io/name") {
        if let Some(helm_ns) = label("helm.toolkit.fluxcd.io/namespace") {
            return Some(format!("Flux (HelmRelease: {helm_ns}/{helm_name})"));
        }
        return Some(format!("Flux (HelmRelease: {helm_name})"));
    }

    if let Some(kust_name) = label("kustomize.toolkit.fluxcd.io/name") {
        if let Some(kust_ns) = label("kustomize.toolkit.fluxcd.io/namespace") {
            return Some(format!("Flux (Kustomization: {kust_ns}/{kust_name})"));
        }
        return Some(format!("Flux (Kustomization: {kust_name})"));
    }

    let is_helm = label("app.kubernetes.io/managed-by")
        .is_some_and(|v| v.eq_ignore_ascii_case("helm"))
        || label("helm.sh/chart").is_some()
        || annotation("meta.helm.sh/release-name").is_some();
    if is_helm {
        if let Some(release) = annotation("meta.helm.sh/release-name") {
            return Some(format!("Helm (release: {release})"));
        }
        if let Some(chart) = label("helm.sh/chart") {
            return Some(format!("Helm (chart: {chart})"));
        }
        return Some("Helm".to_owned());
    }

    if annotation("argocd.argoproj.io/tracking-id").is_some() {
        return Some("Argo CD".to_owned());
    }

    if label("olm.owner").is_some()
        || label("olm.managed").is_some()
        || annotation("olm.operatorGroup").is_some()
    {
        return Some("OLM".to_owned());
    }

    None
}

fn is_known_kube_system_label_key(key: &str) -> bool {
    matches!(
        key,
        "kubernetes.io/metadata.name"
            | "name"
            | "pod-security.kubernetes.io/enforce"
            | "pod-security.kubernetes.io/audit"
            | "pod-security.kubernetes.io/warn"
            | "kubernetes.io/cluster-service"
            | "control-plane"
    )
}

fn is_known_kube_system_label(key: &str, val: &str) -> bool {
    matches!(
        (key, val),
        ("pod-security.kubernetes.io/enforce", "privileged")
            | ("pod-security.kubernetes.io/audit", "privileged")
            | ("pod-security.kubernetes.io/warn", "privileged")
            | ("kubernetes.io/cluster-service", "true")
            | ("control-plane", "true")
    )
}

fn escalate(current: &mut WebhookRiskLevel, next: WebhookRiskLevel) {
    if next > *current {
        *current = next;
    }
}

fn managed_by_remediation_note(hint: &str) -> String {
    if hint.starts_with("Flux (Kustomization") {
        format!(
            "Managed by {hint}: patch via Flux Kustomization / Kustomize overlay rather than hand-editing live objects"
        )
    } else if hint.starts_with("Flux (HelmRelease") {
        format!(
            "Managed by {hint}: patch via Helm values / postRenderers in the Flux HelmRelease rather than hand-editing live objects"
        )
    } else if hint.starts_with("Helm") {
        format!(
            "Managed by {hint}: patch via Helm postRenderers or Kustomize rather than hand-editing live objects"
        )
    } else {
        format!(
            "Managed by {hint}: patch via GitOps / Kustomize overlay rather than hand-editing live objects"
        )
    }
}

fn is_namespace_object_only_rules(rules: &[WebhookRuleSummary]) -> bool {
    !rules.is_empty()
        && rules.iter().all(|rule| {
            let groups_core_only =
                rule.api_groups.is_empty() || rule.api_groups.iter().all(String::is_empty);
            let resources_ns_only = !rule.resources.is_empty()
                && rule
                    .resources
                    .iter()
                    .all(|r| r.trim().eq_ignore_ascii_case("namespaces"));
            groups_core_only && resources_ns_only
        })
}

fn touches_sensitive_in_process_resource(rules: &[WebhookRuleSummary]) -> bool {
    rules.iter().any(|rule| {
        let groups: Vec<&str> = if rule.api_groups.is_empty() {
            vec![""]
        } else {
            rule.api_groups.iter().map(String::as_str).collect()
        };
        groups.iter().any(|g| {
            let gl = g.to_ascii_lowercase();
            rule.resources.iter().any(|r| {
                let rl = r.trim().to_ascii_lowercase();
                if gl == "*" || rl.contains('*') {
                    return true;
                }
                let base = base_resource_name(&rl);
                is_critical_core_resource(&gl, &base)
            })
        })
    })
}

fn format_explicit_rules_scope(rules: &[WebhookRuleSummary]) -> String {
    let parts: Vec<String> = rules
        .iter()
        .map(|r| {
            let groups = if r.api_groups.is_empty() {
                "core".to_owned()
            } else {
                r.api_groups
                    .iter()
                    .map(|g| if g.is_empty() { "core" } else { g.as_str() })
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let gv = if r.api_versions.is_empty() {
                groups
            } else {
                format!("{groups}/{}", r.api_versions.join(","))
            };
            let res = if r.resources.is_empty() {
                String::new()
            } else {
                format!(" {}", r.resources.join(", "))
            };
            let ops = if r.operations.is_empty() {
                String::new()
            } else {
                format!(" [{}]", r.operations.join(", "))
            };
            let scope = match r.scope.as_deref() {
                Some(s) if !s.is_empty() && s != "*" => format!(" ({s})"),
                _ => String::new(),
            };
            format!("{gv}{res}{ops}{scope}")
        })
        .collect();
    parts.join("; ")
}

fn format_match_conditions(conds: Option<&Vec<Value>>) -> Option<String> {
    let arr = conds?;
    if arr.is_empty() {
        return None;
    }
    let exprs: Vec<String> = arr
        .iter()
        .filter_map(|c| {
            let expr = c.get("expression").and_then(Value::as_str)?.trim();
            if expr.is_empty() {
                return None;
            }
            let preview = truncate_cel_preview(expr, 96);
            match c.get("name").and_then(Value::as_str).map(str::trim) {
                Some(name) if !name.is_empty() => Some(format!("{name}: {preview}")),
                _ => Some(preview),
            }
        })
        .collect();
    (!exprs.is_empty()).then(|| exprs.join("; "))
}

fn format_binding_selectors(bindings: &[&Value]) -> Option<String> {
    if bindings.is_empty() {
        return None;
    }
    let parts: Vec<String> = bindings
        .iter()
        .map(|b| {
            let name = json_str(b, &["metadata", "name"]).unwrap_or("<binding>");
            let mr = json_at(b, &["spec", "matchResources"]);
            let ns_sel = mr.and_then(|m| m.get("namespaceSelector"));
            let obj_sel = mr.and_then(|m| m.get("objectSelector"));
            let res_rules = mr
                .and_then(|m| m.get("resourceRules"))
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty());
            let excl_rules = mr
                .and_then(|m| m.get("excludeResourceRules"))
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty());
            let match_policy = mr
                .and_then(|m| m.get("matchPolicy"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("Equivalent"));

            let mut fields: Vec<String> = Vec::new();
            if let Some(ns_txt) = format_label_selector(ns_sel) {
                fields.push(format!("namespaceSelector={ns_txt}"));
            }
            if let Some(obj_txt) = format_label_selector(obj_sel) {
                fields.push(format!("objectSelector={obj_txt}"));
            }
            if let Some(arr) = res_rules {
                let parsed = parse_webhook_rules(Some(arr));
                fields.push(format!(
                    "resourceRules=[{}]",
                    format_explicit_rules_scope(&parsed)
                ));
            }
            if let Some(arr) = excl_rules {
                let parsed = parse_webhook_rules(Some(arr));
                fields.push(format!(
                    "excludeResourceRules=[{}]",
                    format_explicit_rules_scope(&parsed)
                ));
            }
            if let Some(mp) = match_policy {
                fields.push(format!("matchPolicy={mp}"));
            }

            if fields.is_empty() {
                format!("{name}: matchResources={{}}")
            } else {
                format!("{name}: {}", fields.join(", "))
            }
        })
        .collect();
    Some(parts.join("; "))
}

fn binding_can_deny(binding: &Value) -> bool {
    match json_at(binding, &["spec", "validationActions"]).and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() => {
            let mut saw_valid_str = false;
            let mut has_deny = false;
            for item in arr {
                if let Some(a) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    saw_valid_str = true;
                    if a.eq_ignore_ascii_case("Deny") {
                        has_deny = true;
                    }
                }
            }
            !saw_valid_str || has_deny
        }
        // Omitted or explicit empty `spec.validationActions: []` is treated as invalid/default Deny.
        _ => true,
    }
}

fn audit_param_kind_and_ref(
    obj: &Value,
    bindings: &[&Value],
    is_validating: bool,
    risk: &mut WebhookRiskLevel,
    findings: &mut Vec<String>,
    remediations: &mut Vec<String>,
) {
    let has_param_kind = json_at(obj, &["spec", "paramKind"]).is_some_and(|v| !v.is_null());
    if !has_param_kind || bindings.is_empty() {
        return;
    }
    let missing_param_ref_any = bindings
        .iter()
        .any(|b| json_at(b, &["spec", "paramRef"]).is_none_or(Value::is_null));
    let missing_param_ref_enforcing = bindings.iter().any(|b| {
        json_at(b, &["spec", "paramRef"]).is_none_or(Value::is_null)
            && (!is_validating || binding_can_deny(b))
    });
    let deny_param_not_found = bindings.iter().any(|b| {
        (!is_validating || binding_can_deny(b))
            && json_str(b, &["spec", "paramRef", "parameterNotFoundAction"])
                .is_some_and(|a| a.eq_ignore_ascii_case("Deny"))
    });
    if missing_param_ref_any {
        escalate(
            risk,
            if missing_param_ref_enforcing {
                WebhookRiskLevel::Warning
            } else {
                WebhookRiskLevel::Info
            },
        );
        findings.push("Policy defines spec.paramKind but a binding omits spec.paramRef".to_owned());
        remediations.push("Configure spec.paramRef on every binding".to_owned());
    }
    if deny_param_not_found {
        escalate(risk, WebhookRiskLevel::Warning);
        findings.push(
            "Binding sets parameterNotFoundAction: Deny (missing param CR blocks admissions)"
                .to_owned(),
        );
        remediations.push(
            "Verify parameter resource exists or switch parameterNotFoundAction to Allow"
                .to_owned(),
        );
    }
}

fn collect_validation_actions(bindings: &[&Value]) -> (Option<String>, bool) {
    if bindings.is_empty() {
        return (None, false);
    }
    let mut actions: Vec<String> = Vec::new();
    let mut can_deny = false;
    let mut saw_invalid_empty = false;
    for b in bindings {
        match json_at(b, &["spec", "validationActions"]).and_then(Value::as_array) {
            Some(arr) if !arr.is_empty() => {
                let mut saw_valid_str = false;
                for item in arr {
                    if let Some(a) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        saw_valid_str = true;
                        if a.eq_ignore_ascii_case("Deny") {
                            can_deny = true;
                        }
                        if !actions
                            .iter()
                            .any(|existing| existing.eq_ignore_ascii_case(a))
                        {
                            actions.push(a.to_owned());
                        }
                    }
                }
                if !saw_valid_str {
                    can_deny = true;
                    saw_invalid_empty = true;
                    if !actions.iter().any(|e| e.eq_ignore_ascii_case("Deny")) {
                        actions.push("Deny".to_owned());
                    }
                }
            }
            Some(_) => {
                // Explicit empty `spec.validationActions: []` is invalid; treat as default Deny.
                can_deny = true;
                saw_invalid_empty = true;
                if !actions.iter().any(|e| e.eq_ignore_ascii_case("Deny")) {
                    actions.push("Deny".to_owned());
                }
            }
            None => {
                // Default Kubernetes validationAction when omitted is Deny.
                can_deny = true;
                if !actions.iter().any(|e| e.eq_ignore_ascii_case("Deny")) {
                    actions.push("Deny".to_owned());
                }
            }
        }
    }
    let summary = if actions.is_empty() {
        None
    } else if saw_invalid_empty {
        Some(format!(
            "{} (empty validationActions invalid)",
            actions.join(", ")
        ))
    } else {
        Some(actions.join(", "))
    };
    (summary, can_deny)
}

fn type_checking_warning_summary(obj: &Value) -> Option<String> {
    let warnings = json_at(obj, &["status", "typeChecking", "expressionWarnings"])
        .and_then(Value::as_array)?;
    if warnings.is_empty() {
        return None;
    }
    let first = warnings
        .first()
        .and_then(|w| w.get("warning").and_then(Value::as_str))
        .unwrap_or("CEL type-checking warning");
    Some(format!(
        "status.typeChecking reports {} expression warning(s): {}",
        warnings.len(),
        truncate_cel_preview(first, 96)
    ))
}

fn cel_expressions_mention_system_namespaces(obj: &Value) -> bool {
    let mentions = |arr_path: &[&str]| -> bool {
        json_at(obj, arr_path)
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|item| {
                    item.get("expression")
                        .and_then(Value::as_str)
                        .is_some_and(|expr| {
                            expr.contains("kube-system") || expr.contains("kube-node-lease")
                        })
                })
            })
    };
    mentions(&["spec", "validations"])
        || mentions(&["spec", "matchConditions"])
        || mentions(&["spec", "variables"])
}

/// Counts webhooks grouped by `(config_name, risk)` for compact summaries.
#[must_use]
pub fn summarize_webhooks_by_config(
    report: &WebhookAuditReport,
) -> BTreeMap<String, (usize, usize, usize)> {
    let mut out: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for entry in &report.entries {
        let counts = out.entry(entry.config_name.clone()).or_insert((0, 0, 0));
        match entry.risk {
            WebhookRiskLevel::Critical => counts.0 += 1,
            WebhookRiskLevel::Warning => counts.1 += 1,
            WebhookRiskLevel::Info | WebhookRiskLevel::Healthy => counts.2 += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn webhook_audit_flags_invalid_cabundle_side_effects_and_deadlock() {
        let cluster_id = ClusterId::new("c1");
        let wh = json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "gatekeeper" },
            "webhooks": [{
                "name": "check.example.com",
                "failurePolicy": "Fail",
                "sideEffects": "Some",
                "clientConfig": {
                    "caBundle": "not-a-valid-cert",
                    "service": { "namespace": "kube-system", "name": "gk-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["*"],
                    "apiVersions": ["*"],
                    "resources": ["*"],
                    "operations": ["CREATE"]
                }]
            }]
        });
        let svc = json!({ "metadata": { "namespace": "kube-system", "name": "gk-svc" } });
        let ep = json!({
            "metadata": { "namespace": "kube-system", "name": "gk-svc" },
            "subsets": [{ "addresses": [{ "ip": "10.0.0.2" }] }]
        });

        let report =
            analyze_webhook_objects(&cluster_id, &[wh], &[svc], &[], &[ep], 1_700_000_000_000);
        assert_eq!(report.critical_count, 1);
        let entry = &report.entries[0];
        assert!(entry.finding.contains("caBundle"));
        assert!(entry.finding.contains("sideEffects"));
        assert!(entry.finding.contains("self-deadlock"));
        assert!(entry.finding.contains("objectSelector"));
    }

    #[test]
    fn vap_and_map_respect_binding_namespace_selector_and_label_equality_selectors() {
        let cluster_id = ClusterId::new("ops");
        let objs = vec![
            // VAP with no matchConstraints.namespaceSelector, protected by VAPB excluding kube-system.
            json!({
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "vap-binding-excluded" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": ["apps"],
                            "apiVersions": ["v1"],
                            "resources": ["deployments"],
                            "operations": ["CREATE", "UPDATE"]
                        }]
                    },
                    "validations": [{ "expression": "object.spec.replicas >= 1" }]
                }
            }),
            json!({
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": { "name": "vap-binding-excluded-binding" },
                "spec": {
                    "policyName": "vap-binding-excluded",
                    "matchResources": {
                        "namespaceSelector": {
                            "matchExpressions": [{
                                "key": "kubernetes.io/metadata.name",
                                "operator": "NotIn",
                                "values": ["kube-system", "kube-public", "flux-system"]
                            }]
                        }
                    }
                }
            }),
            // VAP with 2 bindings where one does NOT exclude kube-system -> must still warn.
            json!({
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "vap-mixed-bindings" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["pods"],
                            "operations": ["CREATE"]
                        }]
                    },
                    "validations": [{ "expression": "true" }]
                }
            }),
            json!({
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": { "name": "vap-mixed-safe" },
                "spec": {
                    "policyName": "vap-mixed-bindings",
                    "matchResources": {
                        "namespaceSelector": { "matchLabels": { "env": "production" } }
                    }
                }
            }),
            json!({
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": { "name": "vap-mixed-broad" },
                "spec": {
                    "policyName": "vap-mixed-bindings",
                    "matchResources": {}
                }
            }),
            // VAP using matchExpressions In on a custom opt-in label.
            json!({
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "vap-k0smotron-cp" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "namespaceSelector": {
                            "matchExpressions": [{
                                "key": "platform.passiontech.dev/k0smotron-cp",
                                "operator": "In",
                                "values": ["true"]
                            }]
                        },
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["pods"],
                            "operations": ["CREATE"]
                        }]
                    },
                    "validations": [{ "expression": "true" }]
                }
            }),
            // MAP using matchExpressions In on env=production + unbound check not triggered.
            json!({
                "kind": "MutatingAdmissionPolicy",
                "metadata": { "name": "map-env-prod" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "namespaceSelector": {
                            "matchExpressions": [{
                                "key": "env",
                                "operator": "In",
                                "values": ["production"]
                            }]
                        },
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["pods"],
                            "operations": ["CREATE"]
                        }]
                    },
                    "mutations": [{
                        "patchType": "ApplyConfiguration",
                        "applyConfiguration": {
                            "expression": "Object{metadata: Object.metadata{labels: {'env': 'production'}}}"
                        }
                    }]
                }
            }),
            // MAPB without its own namespaceSelector inherits policy exclusion.
            json!({
                "kind": "MutatingAdmissionPolicyBinding",
                "metadata": { "name": "map-env-prod-binding" },
                "spec": {
                    "policyName": "map-env-prod"
                }
            }),
            // Explicitly targeting kube-system in matchLabels must still warn even with extra labels.
            json!({
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "vap-explicit-ks" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "namespaceSelector": {
                            "matchLabels": {
                                "kubernetes.io/metadata.name": "kube-system",
                                "env": "production"
                            }
                        },
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["pods"],
                            "operations": ["CREATE"]
                        }]
                    },
                    "validations": [{ "expression": "true" }]
                }
            }),
            json!({
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": { "name": "vap-explicit-ks-binding" },
                "spec": {
                    "policyName": "vap-explicit-ks"
                }
            }),
        ];

        let report = analyze_webhook_objects(&cluster_id, &objs, &[], &[], &[], 1_700_000_000_000);
        assert_eq!(report.critical_count, 0);
        assert_eq!(report.warning_count, 2);

        let by_name = |name: &str| {
            report
                .entries
                .iter()
                .find(|e| e.config_name == name)
                .expect("missing entry")
        };
        assert_eq!(
            by_name("vap-binding-excluded").risk,
            WebhookRiskLevel::Healthy
        );
        assert_eq!(by_name("vap-k0smotron-cp").risk, WebhookRiskLevel::Healthy);
        assert_eq!(by_name("map-env-prod").risk, WebhookRiskLevel::Healthy);
        assert_eq!(
            by_name("map-env-prod-binding").risk,
            WebhookRiskLevel::Healthy
        );
        assert_eq!(
            by_name("vap-mixed-bindings").risk,
            WebhookRiskLevel::Warning
        );
        assert!(
            by_name("vap-mixed-bindings")
                .finding
                .contains("kube-system")
        );
        assert_eq!(by_name("vap-explicit-ks").risk, WebhookRiskLevel::Warning);
    }

    #[test]
    fn analyze_webhooks_reads_endpoint_slice_service_label_from_record_labels() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("dbx"),
            ..ClusterSnapshot::default()
        };
        let wh_kind = clustivo_types::ResourceKindRef {
            group: "admissionregistration.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "ValidatingWebhookConfiguration".to_owned(),
            plural: "validatingwebhookconfigurations".to_owned(),
            namespaced: false,
            ..clustivo_types::ResourceKindRef::default()
        };
        let es_kind = clustivo_types::ResourceKindRef {
            group: "discovery.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "EndpointSlice".to_owned(),
            plural: "endpointslices".to_owned(),
            namespaced: true,
            ..clustivo_types::ResourceKindRef::default()
        };

        snap.kind_records_mut(wh_kind.canonical_key())
            .push(clustivo_types::ResourceRecord {
                key: clustivo_types::ObjectKey {
                    cluster_id: ClusterId::new("dbx"),
                    kind: wh_kind,
                    namespace: None,
                    name: "cnpg-webhook".to_owned(),
                    uid: clustivo_types::ResourceUid::new("wh-1"),
                },
                summary_json: Some(std::sync::Arc::new(json!({
                    "webhooks": [{
                        "name": "vcluster.cnpg.io",
                        "failurePolicy": "Fail",
                        "timeoutSeconds": 5,
                        "clientConfig": {
                            "service": { "namespace": "cnpg-system", "name": "cnpg-webhook-service", "port": 443 }
                        },
                        "namespaceSelector": {
                            "matchExpressions": [{
                                "key": "kubernetes.io/metadata.name",
                                "operator": "NotIn",
                                "values": ["kube-system"]
                            }]
                        },
                        "rules": [{
                            "apiGroups": ["postgresql.cnpg.io"],
                            "apiVersions": ["v1"],
                            "resources": ["clusters"],
                            "operations": ["CREATE"]
                        }]
                    }]
                }))),
                ..clustivo_types::ResourceRecord::default()
            });

        let svc_kind = clustivo_types::ResourceKindRef::service();
        snap.kind_records_mut(svc_kind.canonical_key())
            .push(clustivo_types::ResourceRecord {
                key: clustivo_types::ObjectKey {
                    cluster_id: ClusterId::new("dbx"),
                    kind: svc_kind,
                    namespace: Some("cnpg-system".to_owned()),
                    name: "cnpg-webhook-service".to_owned(),
                    uid: clustivo_types::ResourceUid::new("svc-1"),
                },
                summary_json: Some(std::sync::Arc::new(json!({
                    "spec": { "type": "ClusterIP" }
                }))),
                ..clustivo_types::ResourceRecord::default()
            });

        // Mimic real kube::api::DynamicObject projection where `metadata` is NOT inside `summary_json`.
        let mut es_labels = BTreeMap::new();
        es_labels.insert(
            "kubernetes.io/service-name".to_owned(),
            "cnpg-webhook-service".to_owned(),
        );
        snap.kind_records_mut(es_kind.canonical_key())
            .push(clustivo_types::ResourceRecord {
                key: clustivo_types::ObjectKey {
                    cluster_id: ClusterId::new("dbx"),
                    kind: es_kind,
                    namespace: Some("cnpg-system".to_owned()),
                    name: "cnpg-webhook-service-abc".to_owned(),
                    uid: clustivo_types::ResourceUid::new("es-1"),
                },
                labels: es_labels,
                summary_json: Some(std::sync::Arc::new(json!({
                    "addressType": "IPv4",
                    "endpoints": [
                        { "addresses": ["10.244.0.10"], "conditions": { "ready": true } },
                        { "addresses": ["10.244.0.11"] }
                    ]
                }))),
                ..clustivo_types::ResourceRecord::default()
            });

        let report = analyze_webhooks(&snap, 1_700_000_000_000);
        assert_eq!(report.critical_count, 0);
        assert_eq!(report.warning_count, 0);
        assert_eq!(report.entries[0].ready_endpoints, 2);
        assert_eq!(report.entries[0].risk, WebhookRiskLevel::Healthy);
    }

    #[test]
    fn knative_services_crd_is_not_classified_as_critical_core_and_mapb_inherits_rules() {
        let cluster_id = ClusterId::new("c1");
        let objs = vec![
            json!({
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "knative-wh" },
                "webhooks": [{
                    "name": "svc.knative.dev",
                    "failurePolicy": "Fail",
                    "clientConfig": {
                        "service": { "namespace": "knative-serving", "name": "webhook", "port": 443 }
                    },
                    "rules": [{
                        "apiGroups": ["serving.knative.dev"],
                        "apiVersions": ["v1"],
                        "resources": ["services"],
                        "operations": ["CREATE"],
                        "scope": "Namespaced"
                    }]
                }]
            }),
            json!({
                "kind": "MutatingAdmissionPolicy",
                "metadata": { "name": "map-pods" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["pods"],
                            "operations": ["CREATE"]
                        }]
                    },
                    "mutations": [{
                        "patchType": "ApplyConfiguration",
                        "applyConfiguration": { "expression": "Object{}" }
                    }]
                }
            }),
            json!({
                "kind": "MutatingAdmissionPolicyBinding",
                "metadata": { "name": "map-pods-binding" },
                "spec": { "policyName": "map-pods" }
            }),
        ];
        let report = analyze_webhook_objects(&cluster_id, &objs, &[], &[], &[], 1_700_000_000_000);
        let knative = report
            .entries
            .iter()
            .find(|e| e.config_name == "knative-wh")
            .unwrap();
        assert_eq!(knative.scope_class, WebhookScopeClass::CrdOnlyNamespaced);

        let binding = report
            .entries
            .iter()
            .find(|e| e.config_name == "map-pods-binding")
            .unwrap();
        assert_eq!(binding.scope_class, WebhookScopeClass::CriticalCoreWildcard);
        assert_eq!(binding.risk, WebhookRiskLevel::Warning);
        assert!(binding.finding.contains("kube-system"));
    }
}

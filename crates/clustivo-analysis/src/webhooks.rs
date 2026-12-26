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

use std::collections::{BTreeMap, HashMap, HashSet};

use clustivo_types::{
    ClusterId, ClusterSnapshot, WebhookAuditEntry, WebhookAuditReport, WebhookKind,
    WebhookRiskLevel, WebhookRuleSummary,
};
use serde_json::Value;

use crate::helpers::{json_at, json_i64, json_str, resources_of_kind};

/// Recommended maximum admission webhook timeout in seconds before warning.
pub const DEFAULT_WEBHOOK_TIMEOUT_WARN_SECS: i32 = 10;

#[derive(Clone, Debug, Default)]
struct ServiceEndpointInfo {
    exists: bool,
    is_external_name: bool,
    ready_endpoints: u32,
    has_endpoint_slice: bool,
}

/// Audits all admission webhook configurations and `ValidatingAdmissionPolicy` objects inside
/// a [`ClusterSnapshot`] (`F-05.8`).
#[must_use]
pub fn analyze_webhooks(snapshot: &ClusterSnapshot, now_epoch_ms: i64) -> WebhookAuditReport {
    let mut webhook_objs: Vec<(&Value, &str, &str, Option<&str>)> = Vec::new();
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
                webhook_objs.push((
                    json,
                    rec.key.kind.kind.as_str(),
                    rec.key.name.as_str(),
                    None,
                ));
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
        now_epoch_ms,
    )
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
    let wh_refs: Vec<(&Value, &str, &str, Option<&str>)> = webhook_configs
        .iter()
        .map(|obj| {
            (
                obj,
                json_str(obj, &["kind"]).unwrap_or(""),
                json_str(obj, &["metadata", "name"]).unwrap_or("<unnamed>"),
                json_str(obj, &["metadata", "namespace"]),
            )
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
        now_epoch_ms,
    )
}

fn analyze_webhook_refs(
    cluster_id: &ClusterId,
    webhook_configs: &[(&Value, &str, &str, Option<&str>)],
    services: &[(&Value, &str, Option<&str>)],
    endpoint_slices: &[(&Value, &str, Option<&str>, Option<&str>)],
    endpoints: &[(&Value, &str, Option<&str>)],
    now_epoch_ms: i64,
) -> WebhookAuditReport {
    let svc_index = build_service_index(services, endpoint_slices, endpoints);
    let mut mutating_policies_by_name: HashMap<&str, &Value> = HashMap::new();
    let mut vap_bindings_by_policy: HashMap<&str, Vec<&Value>> = HashMap::new();
    let mut map_bindings_by_policy: HashMap<&str, Vec<&Value>> = HashMap::new();
    for &(obj, k, name, _) in webhook_configs {
        match k {
            "MutatingAdmissionPolicy" => {
                mutating_policies_by_name.insert(name, obj);
            }
            "ValidatingAdmissionPolicyBinding" => {
                if let Some(policy_name) =
                    json_str(obj, &["spec", "policyName"]).filter(|s| !s.is_empty())
                {
                    vap_bindings_by_policy
                        .entry(policy_name)
                        .or_default()
                        .push(obj);
                }
            }
            "MutatingAdmissionPolicyBinding" => {
                if let Some(policy_name) =
                    json_str(obj, &["spec", "policyName"]).filter(|s| !s.is_empty())
                {
                    map_bindings_by_policy
                        .entry(policy_name)
                        .or_default()
                        .push(obj);
                }
            }
            _ => {}
        }
    }
    let mut entries = Vec::new();

    for &(obj, raw_kind, fallback_name, _) in webhook_configs {
        let kind = match raw_kind {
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
                    obj,
                    kind,
                    fallback_name,
                    &svc_index,
                    now_epoch_ms,
                    &mut entries,
                );
            }
            WebhookKind::ValidatingAdmissionPolicy => {
                let name = json_str(obj, &["metadata", "name"]).unwrap_or(fallback_name);
                let bindings = vap_bindings_by_policy
                    .get(name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                audit_validating_admission_policy(obj, bindings, &mut entries);
            }
            WebhookKind::MutatingAdmissionPolicy => {
                let name = json_str(obj, &["metadata", "name"]).unwrap_or(fallback_name);
                let bindings = map_bindings_by_policy
                    .get(name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                audit_mutating_admission_policy(obj, bindings, &mut entries);
            }
            WebhookKind::MutatingAdmissionPolicyBinding => {
                audit_mutating_admission_policy_binding(
                    obj,
                    &mutating_policies_by_name,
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

    WebhookAuditReport {
        cluster_id: cluster_id.clone(),
        entries,
        critical_count,
        warning_count,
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
    obj: &Value,
    kind: WebhookKind,
    fallback_name: &str,
    svc_index: &HashMap<(String, String), ServiceEndpointInfo>,
    now_epoch_ms: i64,
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or(fallback_name)
        .to_owned();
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

        // 2. Wildcard */* rules check.
        if has_wildcard_rule(&rules) {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push("Wildcard */* rule intercepts all API groups and resources".to_owned());
            remediations.push(
                "Scope webhook rules to explicit apiGroups, apiVersions, and resources".to_owned(),
            );
        }

        // 3. kube-system interception without namespaceSelector exclusion.
        if intercepts_kube_system(wh.get("namespaceSelector"), &rules, wh.get("rules")) {
            escalate(&mut risk, WebhookRiskLevel::Warning);
            findings.push(
                "May intercept kube-system resources without explicit namespaceSelector exclusion"
                    .to_owned(),
            );
            remediations.push(
                "Add namespaceSelector.matchExpressions excluding kubernetes.io/metadata.name NotIn [\"kube-system\"]"
                    .to_owned(),
            );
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

        // 7. Self-intercepting / control-plane deadlock risk when failurePolicy: Fail.
        let intercepts_ks =
            intercepts_kube_system(wh.get("namespaceSelector"), &rules, wh.get("rules"));
        if is_fail_policy && intercepts_ks {
            let targets_webhook_configs = rules.iter().any(|r| {
                r.resources.iter().any(|res| {
                    let rl = res.to_ascii_lowercase();
                    rl == "*"
                        || rl == "*/*"
                        || rl == "mutatingwebhookconfigurations"
                        || rl == "validatingwebhookconfigurations"
                        || rl == "pods"
                        || rl == "deployments"
                })
            });
            if service_namespace.as_deref() == Some("kube-system") || targets_webhook_configs {
                escalate(&mut risk, WebhookRiskLevel::Critical);
                findings.push(
                    "failurePolicy: Fail with kube-system interception risks self-deadlock during webhook/control-plane recovery"
                        .to_owned(),
                );
                remediations.push(
                    "Exclude kube-system via namespaceSelector and avoid matching webhook configuration kinds under failurePolicy: Fail"
                        .to_owned(),
                );
            }
        }

        // 8. Non-escalating objectSelector hint for wildcard rules.
        if has_wildcard_rule(&rules) && wh.get("objectSelector").is_none() {
            findings.push(
                "No objectSelector set on wildcard webhook (consider scoping to labeled objects)"
                    .to_owned(),
            );
        }

        let finding = if findings.is_empty() {
            "Healthy admission webhook".to_owned()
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
            finding,
            remediation,
        });
    }
}

fn audit_validating_admission_policy(
    obj: &Value,
    bindings: &[&Value],
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let failure_policy = json_str(obj, &["spec", "failurePolicy"])
        .unwrap_or("Fail")
        .to_owned();
    let raw_rules =
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]).and_then(Value::as_array);
    let rules = parse_webhook_rules(raw_rules);
    let ns_selector = json_at(obj, &["spec", "matchConstraints", "namespaceSelector"]);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push("Wildcard */* resourceRule matches all API groups and resources".to_owned());
        remediations.push(
            "Restrict spec.matchConstraints.resourceRules to explicit groups and resources"
                .to_owned(),
        );
    }

    if intercepts_kube_system(
        ns_selector,
        &rules,
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]),
    ) && !all_bindings_exclude_kube_system(bindings)
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(
            "May evaluate against kube-system without explicit namespaceSelector exclusion"
                .to_owned(),
        );
        remediations.push(
            "Add matchConstraints.namespaceSelector excluding kubernetes.io/metadata.name NotIn [\"kube-system\"]"
                .to_owned(),
        );
    }

    let validations_empty = json_at(obj, &["spec", "validations"])
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if validations_empty {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push("ValidatingAdmissionPolicy defines no CEL validations".to_owned());
        remediations.push("Add at least one expression under spec.validations".to_owned());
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
        finding,
        remediation: remediations.join("; "),
    });
}

fn audit_mutating_admission_policy(
    obj: &Value,
    bindings: &[&Value],
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let failure_policy = json_str(obj, &["spec", "failurePolicy"])
        .unwrap_or("Fail")
        .to_owned();
    let reinvocation_policy = json_str(obj, &["spec", "reinvocationPolicy"]).unwrap_or("Never");
    let raw_rules =
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]).and_then(Value::as_array);
    let rules = parse_webhook_rules(raw_rules);
    let ns_selector = json_at(obj, &["spec", "matchConstraints", "namespaceSelector"]);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push("Wildcard */* resourceRule mutates all API groups and resources".to_owned());
        remediations.push(
            "Restrict spec.matchConstraints.resourceRules to explicit groups and resources"
                .to_owned(),
        );
    }

    if intercepts_kube_system(
        ns_selector,
        &rules,
        json_at(obj, &["spec", "matchConstraints", "resourceRules"]),
    ) && !all_bindings_exclude_kube_system(bindings)
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(
            "May mutate kube-system resources without explicit namespaceSelector exclusion"
                .to_owned(),
        );
        remediations.push(
            "Add matchConstraints.namespaceSelector excluding kubernetes.io/metadata.name NotIn [\"kube-system\"]"
                .to_owned(),
        );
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

    let match_conditions = json_at(obj, &["spec", "matchConditions"]).and_then(Value::as_array);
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
        finding,
        remediation: remediations.join("; "),
    });
}

fn audit_mutating_admission_policy_binding(
    obj: &Value,
    known_policies: &HashMap<&str, &Value>,
    entries: &mut Vec<WebhookAuditEntry>,
) {
    let config_name = json_str(obj, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let policy_name = json_str(obj, &["spec", "policyName"])
        .unwrap_or("")
        .to_owned();
    let param_not_found = json_str(obj, &["spec", "paramRef", "parameterNotFoundAction"])
        .unwrap_or("Allow")
        .to_owned();
    let raw_rules =
        json_at(obj, &["spec", "matchResources", "resourceRules"]).and_then(Value::as_array);
    let rules = parse_webhook_rules(raw_rules);
    let ns_selector = json_at(obj, &["spec", "matchResources", "namespaceSelector"]);

    let mut risk = WebhookRiskLevel::Healthy;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    let referenced_policy = if policy_name.is_empty() {
        None
    } else {
        known_policies.get(policy_name.as_str()).copied()
    };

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

    if has_wildcard_rule(&rules) {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push("Binding matchResources uses wildcard */* rules".to_owned());
        remediations
            .push("Scope spec.matchResources.resourceRules to explicit resources".to_owned());
    }

    let policy_excludes_ks = referenced_policy.is_some_and(|p| {
        let p_ns_sel = json_at(p, &["spec", "matchConstraints", "namespaceSelector"]);
        let p_raw_rules = json_at(p, &["spec", "matchConstraints", "resourceRules"]);
        all_rules_cluster_scoped(p_raw_rules) || excludes_kube_system(p_ns_sel)
    });
    if !policy_excludes_ks
        && intercepts_kube_system(
            ns_selector,
            &rules,
            json_at(obj, &["spec", "matchResources", "resourceRules"]),
        )
    {
        escalate(&mut risk, WebhookRiskLevel::Warning);
        findings.push(
            "Binding may target kube-system without explicit namespaceSelector exclusion"
                .to_owned(),
        );
        remediations
            .push("Exclude kube-system in spec.matchResources.namespaceSelector".to_owned());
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
        })
        .collect()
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

fn has_wildcard_rule(rules: &[WebhookRuleSummary]) -> bool {
    rules.iter().any(|r| {
        let all_groups = r.api_groups.iter().any(|g| g == "*");
        let all_resources = r.resources.iter().any(|res| res == "*" || res == "*/*");
        (all_groups && all_resources) || r.resources.iter().any(|res| res == "*/*")
    })
}

fn all_rules_cluster_scoped(raw_rules: Option<&Value>) -> bool {
    raw_rules.and_then(Value::as_array).is_some_and(|arr| {
        !arr.is_empty()
            && arr.iter().all(|r| {
                r.get("scope")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("Cluster"))
            })
    })
}

fn all_bindings_exclude_kube_system(bindings: &[&Value]) -> bool {
    !bindings.is_empty()
        && bindings.iter().all(|b| {
            let b_ns_sel = json_at(b, &["spec", "matchResources", "namespaceSelector"]);
            let b_raw_rules = json_at(b, &["spec", "matchResources", "resourceRules"]);
            all_rules_cluster_scoped(b_raw_rules) || excludes_kube_system(b_ns_sel)
        })
}

fn intercepts_kube_system(
    namespace_selector: Option<&Value>,
    rules: &[WebhookRuleSummary],
    raw_rules: Option<&Value>,
) -> bool {
    if rules.is_empty() {
        return false;
    }

    // If every rule explicitly sets `scope: Cluster`, namespace interception doesn't apply.
    if all_rules_cluster_scoped(raw_rules) {
        return false;
    }

    !excludes_kube_system(namespace_selector)
}

fn excludes_kube_system(namespace_selector: Option<&Value>) -> bool {
    let Some(sel) = namespace_selector.and_then(Value::as_object) else {
        return false;
    };

    // If matchLabels explicitly pins the namespace name to `kube-system`, do not treat it as
    // excluded even when other custom labels are also listed.
    if let Some(ml) = sel.get("matchLabels").and_then(Value::as_object) {
        let targets_kube_system = ml.iter().any(|(k, v)| {
            (k == "kubernetes.io/metadata.name" || k == "name") && v.as_str() == Some("kube-system")
        });
        if targets_kube_system {
            return false;
        }
        // Check matchLabels targeting a specific namespace other than kube-system, or opt-in
        // custom labels (e.g. `istio-injection: enabled`, `env: production`,
        // `platform.passiontech.dev/k0smotron-cp: "true"`) not present on `kube-system`.
        for (k, v) in ml {
            let Some(val) = v.as_str() else {
                continue;
            };
            if k == "kubernetes.io/metadata.name" || k == "name" {
                if val != "kube-system" {
                    return true;
                }
            } else if !is_known_kube_system_label(k, val) {
                return true;
            }
        }
    }

    // Check `all` only when every value is a valid non-empty string and none matches a known
    // kube-system label.
    if let Some(exprs) = sel.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            if key.is_empty() {
                continue;
            }
            if key == "kubernetes.io/metadata.name" || key == "name" {
                if op == "NotIn" {
                    let excludes = expr
                        .get("values")
                        .and_then(Value::as_array)
                        .is_some_and(|vals| vals.iter().any(|v| v.as_str() == Some("kube-system")));
                    if excludes {
                        return true;
                    }
                }
                if op == "In"
                    && let Some(vals) = expr.get("values").and_then(Value::as_array)
                    && !vals.is_empty()
                    && vals.iter().all(|v| v.as_str() != Some("kube-system"))
                {
                    return true;
                }
            } else if op == "In" {
                if let Some(vals) = expr.get("values").and_then(Value::as_array)
                    && !vals.is_empty()
                    && vals.iter().all(|v| {
                        v.as_str()
                            .is_some_and(|val| !is_known_kube_system_label(key, val))
                    })
                {
                    return true;
                }
            } else if op == "Exists" && !is_known_kube_system_label_key(key) {
                return true;
            }
        }
    }

    false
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
            WebhookRiskLevel::Healthy => counts.2 += 1,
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
}

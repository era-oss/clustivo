//! Pure-Rust Custom Policy / Guardrail Rule Pack Evaluator & SARIF 2.1.0 Export (`F-13.7`).
//!
//! Evaluates user-authored [`PolicyPack`] rules (label requirements, allowed container image
//! registries, privileged container denials, resource limit requirements, read-only rootfs,
//! host namespace denials, and RFC 9535 JSONPath assertions) against a [`ClusterSnapshot`],
//! and serializes combined Sanitizer + Custom Policy findings into OASIS SARIF 2.1.0 JSON.

use std::collections::{BTreeMap, HashSet};

use clustivo_types::{
    ClusterSnapshot, PolicyEvaluationReport, PolicyPack, PolicyRule, PolicyRuleKind,
    PolicyViolation, ResourceRecord, SanitizerReport, SanitizerSeverity,
};
use serde_json::{Value, json};

use crate::helpers::{
    all_resources, extract_all_containers, extract_pod_spec, is_platform_namespace,
    is_workload_kind, json_bool, json_str,
};
use crate::sweep::{eval_jsonpath, synthesize_record_json};

/// Optional scoping options when evaluating a [`PolicyPack`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyEvalOptions {
    pub include_namespaces: HashSet<String>,
    pub exclude_namespaces: HashSet<String>,
    pub skip_platform_namespaces: bool,
}

/// Evaluates a [`PolicyPack`] against a [`ClusterSnapshot`].
#[must_use]
pub fn evaluate_policy_pack(
    snapshot: &ClusterSnapshot,
    pack: &PolicyPack,
    now_epoch_ms: i64,
) -> PolicyEvaluationReport {
    evaluate_policy_pack_with_options(snapshot, pack, &PolicyEvalOptions::default(), now_epoch_ms)
}

/// Evaluates a [`PolicyPack`] with explicit namespace scoping options.
#[must_use]
pub fn evaluate_policy_pack_with_options(
    snapshot: &ClusterSnapshot,
    pack: &PolicyPack,
    options: &PolicyEvalOptions,
    now_epoch_ms: i64,
) -> PolicyEvaluationReport {
    if !pack.enabled {
        return PolicyEvaluationReport {
            cluster_id: snapshot.cluster_id.clone(),
            pack_id: pack.id.clone(),
            violations: Vec::new(),
            checked_resources: 0,
            evaluated_at_epoch_ms: now_epoch_ms,
        };
    }

    let mut violations = Vec::new();
    let mut checked_resources = 0usize;

    for rec in all_resources(snapshot) {
        if let Some(ns) = rec.key.namespace.as_deref() {
            if options.skip_platform_namespaces && is_platform_namespace(ns) {
                continue;
            }
            if !options.include_namespaces.is_empty() && !options.include_namespaces.contains(ns) {
                continue;
            }
            if options.exclude_namespaces.contains(ns) {
                continue;
            }
        }

        let mut matched_any_rule = false;
        for rule in &pack.rules {
            if !rule_applies_to_record(rule, rec) {
                continue;
            }
            matched_any_rule = true;
            evaluate_rule_on_record(&pack.id, rule, rec, &mut violations);
        }
        if matched_any_rule {
            checked_resources += 1;
        }
    }

    violations.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| {
                a.target
                    .display_qualified()
                    .cmp(&b.target.display_qualified())
            })
    });

    PolicyEvaluationReport {
        cluster_id: snapshot.cluster_id.clone(),
        pack_id: pack.id.clone(),
        violations,
        checked_resources,
        evaluated_at_epoch_ms: now_epoch_ms,
    }
}

/// Returns a built-in Pod Security & Production Hygiene guardrail pack ready for evaluation.
#[must_use]
pub fn default_pod_security_policy_pack() -> PolicyPack {
    PolicyPack {
        id: "builtin-pss-restricted".to_owned(),
        name: "Pod Security & Production Hygiene".to_owned(),
        version: "1.0.0".to_owned(),
        enabled: true,
        rules: vec![
            PolicyRule {
                id: "POL-001".to_owned(),
                name: "Deny Privileged Containers".to_owned(),
                description: "Containers must not run with securityContext.privileged=true."
                    .to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::DenyPrivileged,
                target_kinds: vec![
                    "Pod".to_owned(),
                    "Deployment".to_owned(),
                    "StatefulSet".to_owned(),
                    "DaemonSet".to_owned(),
                ],
                param: String::new(),
                remediation: "Set securityContext.privileged: false on every container.".to_owned(),
            },
            PolicyRule {
                id: "POL-002".to_owned(),
                name: "Deny Host Namespaces".to_owned(),
                description: "Workloads must not share hostNetwork, hostPID, or hostIPC."
                    .to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::DenyHostNamespace,
                target_kinds: vec![
                    "Pod".to_owned(),
                    "Deployment".to_owned(),
                    "StatefulSet".to_owned(),
                    "DaemonSet".to_owned(),
                ],
                param: String::new(),
                remediation: "Remove hostNetwork, hostPID, and hostIPC from pod spec.".to_owned(),
            },
            PolicyRule {
                id: "POL-003".to_owned(),
                name: "Require Read-Only Root Filesystem".to_owned(),
                description: "Containers should mount their root filesystem read-only.".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::RequireReadOnlyRootFs,
                target_kinds: vec!["Deployment".to_owned(), "StatefulSet".to_owned()],
                param: String::new(),
                remediation: "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for temp files.".to_owned(),
            },
            PolicyRule {
                id: "POL-004".to_owned(),
                name: "Require Resource Limits".to_owned(),
                description: "Containers must specify CPU and memory limits.".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::RequireResourceLimits,
                target_kinds: vec!["Deployment".to_owned(), "StatefulSet".to_owned()],
                param: String::new(),
                remediation: "Set resources.limits.cpu and resources.limits.memory on all containers.".to_owned(),
            },
        ],
    }
}

/// Serializes combined [`SanitizerReport`] and [`PolicyEvaluationReport`]s into a standards-compliant
/// OASIS **SARIF 2.1.0** JSON `Value` (`F-13.7`).
#[must_use]
pub fn export_sarif_2_1_0(
    sanitizer: Option<&SanitizerReport>,
    policy_reports: &[&PolicyEvaluationReport],
) -> Value {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    if let Some(san) = sanitizer {
        for finding in &san.findings {
            let level = sarif_level(finding.severity);
            rules_by_id
                .entry(finding.rule_id.clone())
                .or_insert_with(|| {
                    json!({
                        "id": finding.rule_id,
                        "name": finding.rule_id,
                        "shortDescription": {
                            "text": format!("Clustivo Sanitizer ({})", finding.category)
                        },
                        "help": {
                            "text": finding.remediation
                        },
                        "defaultConfiguration": {
                            "level": level
                        },
                        "properties": {
                            "category": finding.category,
                            "source": "sanitizer"
                        }
                    })
                });

            results.push(build_sarif_result(
                &finding.rule_id,
                level,
                &finding.message,
                &finding.remediation,
                &finding.target,
                "sanitizer",
                None,
            ));
        }
    }

    for report in policy_reports {
        for v in &report.violations {
            let level = sarif_level(v.severity);
            rules_by_id.entry(v.rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": v.rule_id,
                    "name": v.rule_id,
                    "shortDescription": {
                        "text": format!("Clustivo Policy Pack ({})", v.pack_id)
                    },
                    "help": {
                        "text": v.remediation
                    },
                    "defaultConfiguration": {
                        "level": level
                    },
                    "properties": {
                        "packId": v.pack_id,
                        "source": "policy"
                    }
                })
            });

            results.push(build_sarif_result(
                &v.rule_id,
                level,
                &v.message,
                &v.remediation,
                &v.target,
                "policy",
                Some(&v.pack_id),
            ));
        }
    }

    let rules: Vec<Value> = rules_by_id.into_values().collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Clustivo",
                        "informationUri": "https://github.com/clustivo/clustivo",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}

/// Serializes combined Sanitizer + Policy findings to a pretty-printed SARIF 2.1.0 JSON string.
#[must_use]
pub fn export_sarif_2_1_0_string(
    sanitizer: Option<&SanitizerReport>,
    policy_reports: &[&PolicyEvaluationReport],
) -> String {
    let val = export_sarif_2_1_0(sanitizer, policy_reports);
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned())
}

fn build_sarif_result(
    rule_id: &str,
    level: &str,
    message: &str,
    remediation: &str,
    target: &clustivo_types::ObjectKey,
    source: &str,
    pack_id: Option<&str>,
) -> Value {
    let ns = target.namespace.as_deref().unwrap_or("_cluster");
    let uri = format!(
        "k8s://{}/{}/{}/{}",
        target.cluster_id.as_str(),
        ns,
        target.kind.kind,
        target.name
    );
    let fqn = format!("{}/{}/{}", ns, target.kind.kind, target.name);

    let mut props = serde_json::Map::new();
    props.insert(
        "clusterId".to_owned(),
        Value::String(target.cluster_id.as_str().to_owned()),
    );
    props.insert(
        "namespace".to_owned(),
        target.namespace.clone().map_or(Value::Null, Value::String),
    );
    props.insert("kind".to_owned(), Value::String(target.kind.kind.clone()));
    props.insert("name".to_owned(), Value::String(target.name.clone()));
    props.insert(
        "remediation".to_owned(),
        Value::String(remediation.to_owned()),
    );
    props.insert("source".to_owned(), Value::String(source.to_owned()));
    if let Some(pid) = pack_id {
        props.insert("packId".to_owned(), Value::String(pid.to_owned()));
    }

    json!({
        "ruleId": rule_id,
        "level": level,
        "message": {
            "text": message
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri
                    }
                },
                "logicalLocations": [
                    {
                        "name": target.name,
                        "fullyQualifiedName": fqn,
                        "kind": target.kind.kind
                    }
                ]
            }
        ],
        "properties": props
    })
}

const fn sarif_level(severity: SanitizerSeverity) -> &'static str {
    match severity {
        SanitizerSeverity::Error => "error",
        SanitizerSeverity::Warn => "warning",
        SanitizerSeverity::Info => "note",
    }
}

fn rule_applies_to_record(rule: &PolicyRule, rec: &ResourceRecord) -> bool {
    if !rule.target_kinds.is_empty() {
        return rule.target_kinds.iter().any(|k| {
            k == "*"
                || k.eq_ignore_ascii_case(&rec.key.kind.kind)
                || k.eq_ignore_ascii_case(&rec.key.kind.plural)
        });
    }

    // When target_kinds is empty, container-centric rules scope to Pod + workload controllers.
    match rule.kind {
        PolicyRuleKind::AllowedRegistryPrefix
        | PolicyRuleKind::DenyPrivileged
        | PolicyRuleKind::RequireResourceLimits
        | PolicyRuleKind::RequireReadOnlyRootFs
        | PolicyRuleKind::DenyHostNamespace => {
            rec.key.kind.kind == "Pod" || is_workload_kind(&rec.key.kind.kind)
        }
        PolicyRuleKind::RequireLabel | PolicyRuleKind::CustomJsonPathEquals => true,
    }
}

fn evaluate_rule_on_record(
    pack_id: &str,
    rule: &PolicyRule,
    rec: &ResourceRecord,
    out: &mut Vec<PolicyViolation>,
) {
    match rule.kind {
        PolicyRuleKind::RequireLabel => {
            let param = rule.param.trim();
            if param.is_empty() {
                return;
            }
            if let Some((k, expected_val)) = param.split_once('=') {
                let key = k.trim();
                let expected = expected_val.trim();
                if rec.labels.get(key).map(String::as_str) != Some(expected) {
                    push_violation(
                        out,
                        pack_id,
                        rule,
                        rec,
                        format!(
                            "{} '{}' is missing required label '{key}={expected}'.",
                            rec.key.kind.kind,
                            rec.key.display_qualified()
                        ),
                    );
                }
            } else if !rec.labels.contains_key(param) {
                push_violation(
                    out,
                    pack_id,
                    rule,
                    rec,
                    format!(
                        "{} '{}' is missing required label '{param}'.",
                        rec.key.kind.kind,
                        rec.key.display_qualified()
                    ),
                );
            }
        }
        PolicyRuleKind::AllowedRegistryPrefix => {
            let prefixes: Vec<&str> = rule
                .param
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if prefixes.is_empty() {
                return;
            }
            for (container, _) in extract_all_containers(rec) {
                let cname = container
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container");
                let Some(img) = container.get("image").and_then(Value::as_str) else {
                    continue;
                };
                if !prefixes.iter().any(|p| img.starts_with(p)) {
                    push_violation(
                        out,
                        pack_id,
                        rule,
                        rec,
                        format!(
                            "Container '{cname}' image '{img}' is not from an allowed registry ({}).",
                            prefixes.join(", ")
                        ),
                    );
                }
            }
        }
        PolicyRuleKind::DenyPrivileged => {
            let strict = rule.param.trim().eq_ignore_ascii_case("strict");
            for (container, _) in extract_all_containers(rec) {
                let cname = container
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container");
                let is_priv =
                    json_bool(container, &["securityContext", "privileged"]) == Some(true);
                let allows_esc = strict
                    && json_bool(container, &["securityContext", "allowPrivilegeEscalation"])
                        == Some(true);
                if is_priv || allows_esc {
                    let detail = if is_priv {
                        "securityContext.privileged=true"
                    } else {
                        "securityContext.allowPrivilegeEscalation=true"
                    };
                    push_violation(
                        out,
                        pack_id,
                        rule,
                        rec,
                        format!("Container '{cname}' violates privilege guardrail ({detail})."),
                    );
                }
            }
        }
        PolicyRuleKind::RequireResourceLimits => {
            let require_requests = rule.param.trim().eq_ignore_ascii_case("with_requests");
            for (container, is_init) in extract_all_containers(rec) {
                if is_init {
                    continue;
                }
                let cname = container
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container");
                let has_cpu_lim = json_str(container, &["resources", "limits", "cpu"]).is_some();
                let has_mem_lim = json_str(container, &["resources", "limits", "memory"]).is_some();
                let has_cpu_req = json_str(container, &["resources", "requests", "cpu"]).is_some();
                let has_mem_req =
                    json_str(container, &["resources", "requests", "memory"]).is_some();

                let mut missing = Vec::new();
                if !has_cpu_lim {
                    missing.push("limits.cpu");
                }
                if !has_mem_lim {
                    missing.push("limits.memory");
                }
                if require_requests {
                    if !has_cpu_req {
                        missing.push("requests.cpu");
                    }
                    if !has_mem_req {
                        missing.push("requests.memory");
                    }
                }
                if !missing.is_empty() {
                    push_violation(
                        out,
                        pack_id,
                        rule,
                        rec,
                        format!("Container '{cname}' is missing {}.", missing.join(", ")),
                    );
                }
            }
        }
        PolicyRuleKind::RequireReadOnlyRootFs => {
            for (container, is_init) in extract_all_containers(rec) {
                if is_init {
                    continue;
                }
                let cname = container
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container");
                let ro = json_bool(container, &["securityContext", "readOnlyRootFilesystem"]);
                if ro != Some(true) {
                    push_violation(
                        out,
                        pack_id,
                        rule,
                        rec,
                        format!(
                            "Container '{cname}' does not set securityContext.readOnlyRootFilesystem=true."
                        ),
                    );
                }
            }
        }
        PolicyRuleKind::DenyHostNamespace => {
            let Some(spec) = extract_pod_spec(rec) else {
                return;
            };
            let mut flags = Vec::new();
            if json_bool(spec, &["hostNetwork"]) == Some(true) {
                flags.push("hostNetwork");
            }
            if json_bool(spec, &["hostPID"]) == Some(true) {
                flags.push("hostPID");
            }
            if json_bool(spec, &["hostIPC"]) == Some(true) {
                flags.push("hostIPC");
            }
            if !flags.is_empty() {
                push_violation(
                    out,
                    pack_id,
                    rule,
                    rec,
                    format!(
                        "{} '{}' enables forbidden host namespace(s): {}.",
                        rec.key.kind.kind,
                        rec.key.display_qualified(),
                        flags.join(", ")
                    ),
                );
            }
        }
        PolicyRuleKind::CustomJsonPathEquals => {
            let param = rule.param.trim();
            if param.is_empty() {
                return;
            }
            let doc = synthesize_record_json(rec);
            match split_top_level_jsonpath_comparison(param) {
                JsonPathComparison::NotEquals { path, forbidden } => {
                    match eval_jsonpath(&doc, path) {
                        Ok(hits) => {
                            let violated = hits.iter().any(|v| json_val_equals_str(v, forbidden));
                            if violated {
                                push_violation(
                                    out,
                                    pack_id,
                                    rule,
                                    rec,
                                    format!(
                                        "JSONPath '{path}' matched forbidden value '{forbidden}'."
                                    ),
                                );
                            }
                        }
                        Err(err) => {
                            push_violation(
                                out,
                                pack_id,
                                rule,
                                rec,
                                format!(
                                    "Malformed JSONPath '{path}' in rule '{}': {} (at position {}).",
                                    rule.id, err.message, err.position
                                ),
                            );
                        }
                    }
                }
                JsonPathComparison::Equals { path, expected } => match eval_jsonpath(&doc, path) {
                    Ok(hits) => {
                        let satisfied = hits.iter().any(|v| json_val_equals_str(v, expected));
                        if !satisfied {
                            push_violation(
                                out,
                                pack_id,
                                rule,
                                rec,
                                format!(
                                    "JSONPath '{path}' did not match required value '{expected}'."
                                ),
                            );
                        }
                    }
                    Err(err) => {
                        push_violation(
                            out,
                            pack_id,
                            rule,
                            rec,
                            format!(
                                "Malformed JSONPath '{path}' in rule '{}': {} (at position {}).",
                                rule.id, err.message, err.position
                            ),
                        );
                    }
                },
                JsonPathComparison::Exists { path } => match eval_jsonpath(&doc, path) {
                    Ok(hits) => {
                        if hits.is_empty() {
                            push_violation(
                                out,
                                pack_id,
                                rule,
                                rec,
                                format!("Required JSONPath '{path}' was absent."),
                            );
                        }
                    }
                    Err(err) => {
                        push_violation(
                            out,
                            pack_id,
                            rule,
                            rec,
                            format!(
                                "Malformed JSONPath '{path}' in rule '{}': {} (at position {}).",
                                rule.id, err.message, err.position
                            ),
                        );
                    }
                },
            }
        }
    }
}

enum JsonPathComparison<'a> {
    NotEquals { path: &'a str, forbidden: &'a str },
    Equals { path: &'a str, expected: &'a str },
    Exists { path: &'a str },
}

fn split_top_level_jsonpath_comparison(param: &str) -> JsonPathComparison<'_> {
    let bytes = param.as_bytes();
    let mut depth: usize = 0;
    let mut in_quote: Option<u8> = None;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                in_quote = Some(b);
            }
            b'[' => {
                depth += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
            }
            b'!' if depth == 0 && bytes.get(i + 1) == Some(&b'=') => {
                return JsonPathComparison::NotEquals {
                    path: param[..i].trim(),
                    forbidden: param[i + 2..].trim(),
                };
            }
            b'=' if depth == 0 => {
                let rhs_start = if bytes.get(i + 1) == Some(&b'=') {
                    i + 2
                } else {
                    i + 1
                };
                return JsonPathComparison::Equals {
                    path: param[..i].trim(),
                    expected: param[rhs_start..].trim(),
                };
            }
            _ => {}
        }
        i += 1;
    }

    JsonPathComparison::Exists { path: param.trim() }
}

fn json_val_equals_str(v: &Value, expected: &str) -> bool {
    match v {
        Value::String(s) => s == expected,
        Value::Bool(b) => (*b && expected == "true") || (!*b && expected == "false"),
        Value::Number(n) => n.to_string() == expected,
        Value::Null => expected == "null",
        Value::Array(_) | Value::Object(_) => serde_json::to_string(v).is_ok_and(|s| s == expected),
    }
}

fn push_violation(
    out: &mut Vec<PolicyViolation>,
    pack_id: &str,
    rule: &PolicyRule,
    rec: &ResourceRecord,
    message: String,
) {
    out.push(PolicyViolation {
        pack_id: pack_id.to_owned(),
        rule_id: rule.id.clone(),
        severity: rule.severity,
        target: rec.key.clone(),
        message,
        remediation: if rule.remediation.is_empty() {
            rule.description.clone()
        } else {
            rule.remediation.clone()
        },
    });
}

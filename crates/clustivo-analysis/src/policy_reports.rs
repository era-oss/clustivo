//! Pure-Rust Policy Reports Parser (`F-20.3`).
//!
//! Parses `wgpolicyk8s.io/v1alpha2` (and `v1beta1`) `PolicyReport` / `ClusterPolicyReport`
//! objects (Kyverno, Trivy Operator, Kubescape, Falco, kube-bench) AND OPA Gatekeeper
//! `Constraint` `status.violations`, correlating findings to target [`ObjectKey`]s inside a
//! [`ClusterSnapshot`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use clustivo_types::{
    ClusterId, ClusterSnapshot, ObjectKey, PolicyReportFinding, PolicyReportResult,
    PolicyReportSummary, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    SecuritySeverity,
};
use serde_json::Value;

use crate::helpers::{
    all_resources, json_at, json_i64, json_str, parse_rfc3339_epoch_ms, pluralize_k8s_kind,
};

/// Parses raw `wgpolicyk8s.io` `PolicyReport` / `ClusterPolicyReport` objects and Gatekeeper
/// `Constraint` objects into a unified [`PolicyReportSummary`] correlated against `snapshot`
/// (`F-20.3`).
#[must_use]
pub fn parse_policy_reports(
    snapshot: &ClusterSnapshot,
    raw_reports: &[Value],
    now_ms: i64,
) -> PolicyReportSummary {
    parse_policy_reports_in_namespace(snapshot, raw_reports, None, now_ms)
}

/// Parses raw `wgpolicyk8s.io` `PolicyReport` / `ClusterPolicyReport` objects and Gatekeeper
/// `Constraint` objects into a unified [`PolicyReportSummary`], enforcing optional `namespace`
/// scoping on findings (`F-20.3`).
#[must_use]
pub fn parse_policy_reports_in_namespace(
    snapshot: &ClusterSnapshot,
    raw_reports: &[Value],
    namespace: Option<&str>,
    now_ms: i64,
) -> PolicyReportSummary {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let lookup = SnapshotObjectLookup::build(snapshot);
    let mut findings: Vec<PolicyReportFinding> = Vec::new();
    let mut detected_sources: BTreeSet<String> = BTreeSet::new();

    let mut summary_pass = 0usize;
    let mut summary_fail = 0usize;
    let mut summary_warn = 0usize;
    let mut summary_error = 0usize;
    let mut summary_skip = 0usize;

    // If caller passed empty raw_reports, opportunistically inspect cached PolicyReport objects
    // already stored in `snapshot`.
    let fallback_storage: Vec<Value> = if raw_reports.is_empty() {
        all_resources(snapshot)
            .into_iter()
            .filter(|r| {
                matches!(
                    r.key.kind.kind.as_str(),
                    "PolicyReport" | "ClusterPolicyReport"
                ) || r
                    .key
                    .kind
                    .group
                    .eq_ignore_ascii_case("constraints.gatekeeper.sh")
            })
            .filter_map(|r| r.summary_json.as_deref().cloned())
            .collect()
    } else {
        Vec::new()
    };

    let reports_slice: &[Value] = if raw_reports.is_empty() {
        &fallback_storage
    } else {
        raw_reports
    };

    for raw in reports_slice {
        if !raw.is_object() {
            continue;
        }
        let api_version = json_str(raw, &["apiVersion"]).unwrap_or("");
        let kind = json_str(raw, &["kind"]).unwrap_or("");

        let is_gatekeeper = api_version
            .to_ascii_lowercase()
            .starts_with("constraints.gatekeeper.sh/")
            || (json_at(raw, &["status", "violations"]).is_some()
                && !matches!(kind, "PolicyReport" | "ClusterPolicyReport"));

        if is_gatekeeper {
            parse_gatekeeper_constraint(
                &snapshot.cluster_id,
                raw,
                &lookup,
                &mut findings,
                &mut detected_sources,
            );
        } else {
            let report_ns = json_str(raw, &["metadata", "namespace"]);
            if let Some(req_ns) = ns_filter
                && kind.eq_ignore_ascii_case("PolicyReport")
                && report_ns.is_some_and(|rns| rns != req_ns)
            {
                continue;
            }
            let extra_counts = parse_wgpolicy_report(
                &snapshot.cluster_id,
                raw,
                &lookup,
                &mut findings,
                &mut detected_sources,
            );
            let include_summary_counts = ns_filter.is_none_or(|req_ns| {
                report_ns == Some(req_ns)
                    || json_str(raw, &["scope", "namespace"]) == Some(req_ns)
                    || (json_str(raw, &["scope", "kind"])
                        .is_some_and(|k| k.eq_ignore_ascii_case("Namespace"))
                        && json_str(raw, &["scope", "name"]) == Some(req_ns))
            });
            if include_summary_counts {
                summary_pass = summary_pass.saturating_add(extra_counts.0);
                summary_fail = summary_fail.saturating_add(extra_counts.1);
                summary_warn = summary_warn.saturating_add(extra_counts.2);
                summary_error = summary_error.saturating_add(extra_counts.3);
                summary_skip = summary_skip.saturating_add(extra_counts.4);
            }
        }
    }

    if let Some(req_ns) = ns_filter {
        findings.retain(|f| {
            f.target.as_ref().is_some_and(|t| {
                t.namespace.as_deref() == Some(req_ns)
                    || (t.kind.kind.eq_ignore_ascii_case("Namespace") && t.name == req_ns)
            })
        });
    }

    // Tally counts from parsed findings + summary-only reports.
    let mut pass_count = summary_pass;
    let mut fail_count = summary_fail;
    let mut warn_count = summary_warn;
    let mut error_count = summary_error;
    let mut skip_count = summary_skip;

    for f in &findings {
        match f.result {
            PolicyReportResult::Pass => pass_count = pass_count.saturating_add(1),
            PolicyReportResult::Fail => fail_count = fail_count.saturating_add(1),
            PolicyReportResult::Warn => warn_count = warn_count.saturating_add(1),
            PolicyReportResult::Error => error_count = error_count.saturating_add(1),
            PolicyReportResult::Skip => skip_count = skip_count.saturating_add(1),
        }
    }

    // Deterministic sort: Fail/Error first, then Warn, then Pass/Skip; highest severity first.
    findings.sort_by(|a, b| {
        result_sort_rank(a.result)
            .cmp(&result_sort_rank(b.result))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.policy.cmp(&b.policy))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.report_name.cmp(&b.report_name))
            .then_with(|| {
                let ta = a.target.as_ref().map(ObjectKey::display_qualified);
                let tb = b.target.as_ref().map(ObjectKey::display_qualified);
                ta.cmp(&tb)
            })
    });

    PolicyReportSummary {
        cluster_id: snapshot.cluster_id.clone(),
        pass_count,
        fail_count,
        warn_count,
        error_count,
        skip_count,
        findings,
        detected_sources: detected_sources.into_iter().collect(),
        scanned_at_epoch_ms: now_ms,
    }
}

/// Indexes parsed policy findings by canonical target object key (`kind/namespace/name`)
/// for instant Inspector Drawer lookups (`F-20.3`).
#[must_use]
pub fn index_policy_findings_by_target(
    summary: &PolicyReportSummary,
) -> BTreeMap<String, Vec<&PolicyReportFinding>> {
    let mut map: BTreeMap<String, Vec<&PolicyReportFinding>> = BTreeMap::new();
    for finding in &summary.findings {
        if let Some(ref target) = finding.target {
            let ns = target.namespace.as_deref().unwrap_or("_cluster");
            let key = format!("{}/{}/{}", target.kind.kind, ns, target.name);
            map.entry(key).or_default().push(finding);
        }
    }
    map
}

fn result_sort_rank(r: PolicyReportResult) -> u8 {
    match r {
        PolicyReportResult::Fail => 0,
        PolicyReportResult::Error => 1,
        PolicyReportResult::Warn => 2,
        PolicyReportResult::Skip => 3,
        PolicyReportResult::Pass => 4,
    }
}

struct SnapshotObjectLookup<'a> {
    by_uid: HashMap<&'a str, &'a ResourceRecord>,
    by_kind_ns_name: HashMap<(String, Option<String>, String), &'a ResourceRecord>,
}

impl<'a> SnapshotObjectLookup<'a> {
    fn build(snapshot: &'a ClusterSnapshot) -> Self {
        let mut by_uid = HashMap::new();
        let mut by_kind_ns_name = HashMap::new();
        for rec in all_resources(snapshot) {
            if !rec.key.uid.as_str().is_empty() {
                by_uid.insert(rec.key.uid.as_str(), rec);
            }
            by_kind_ns_name.insert(
                (
                    rec.key.kind.kind.to_ascii_lowercase(),
                    rec.key.namespace.clone(),
                    rec.key.name.clone(),
                ),
                rec,
            );
        }
        Self {
            by_uid,
            by_kind_ns_name,
        }
    }

    fn resolve(
        &self,
        cluster_id: &ClusterId,
        api_version: Option<&str>,
        kind: &str,
        namespace: Option<&str>,
        name: &str,
        uid: Option<&str>,
    ) -> ObjectKey {
        if let Some(u) = uid.filter(|s| !s.is_empty())
            && let Some(rec) = self.by_uid.get(u)
        {
            return rec.key.clone();
        }
        let ns_opt = namespace.filter(|s| !s.is_empty()).map(str::to_owned);
        if let Some(rec) =
            self.by_kind_ns_name
                .get(&(kind.to_ascii_lowercase(), ns_opt.clone(), name.to_owned()))
        {
            return rec.key.clone();
        }

        let (group, version) = split_api_version(api_version.unwrap_or("v1"));
        ObjectKey {
            cluster_id: cluster_id.clone(),
            kind: ResourceKindRef {
                group,
                version,
                kind: kind.to_owned(),
                plural: pluralize_k8s_kind(kind),
                namespaced: ns_opt.is_some(),
                short_names: Vec::new(),
                category: ResourceCategory::Workloads,
            },
            namespace: ns_opt,
            name: name.to_owned(),
            uid: ResourceUid::new(uid.unwrap_or("")),
        }
    }
}

/// Parses a single `wgpolicyk8s.io/v1alpha2` `PolicyReport` or `ClusterPolicyReport`.
/// Returns `(pass, fail, warn, error, skip)` fallback summary counts ONLY when `results` is empty.
fn parse_wgpolicy_report(
    cluster_id: &ClusterId,
    raw: &Value,
    lookup: &SnapshotObjectLookup<'_>,
    findings: &mut Vec<PolicyReportFinding>,
    detected_sources: &mut BTreeSet<String>,
) -> (usize, usize, usize, usize, usize) {
    let report_name = json_str(raw, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let report_ns = json_str(raw, &["metadata", "namespace"]);
    let default_source = json_str(raw, &["metadata", "labels", "app.kubernetes.io/managed-by"])
        .or_else(|| json_str(raw, &["source"]))
        .map(normalize_source);

    let report_kind = json_str(raw, &["kind"]).unwrap_or("PolicyReport");
    let is_namespaced_report =
        report_kind.eq_ignore_ascii_case("PolicyReport") && report_ns.is_some();

    let report_scope_target = raw.get("scope").and_then(|s| {
        let kind = s.get("kind").and_then(Value::as_str)?;
        let name = s.get("name").and_then(Value::as_str)?;
        let ns = s.get("namespace").and_then(Value::as_str).or(report_ns);
        if is_namespaced_report && ns != report_ns {
            return None;
        }
        let api_version = s.get("apiVersion").and_then(Value::as_str);
        let uid = s.get("uid").and_then(Value::as_str);
        Some(lookup.resolve(cluster_id, api_version, kind, ns, name, uid))
    });

    let results = raw.get("results").and_then(Value::as_array);
    let Some(items) = results.filter(|arr| !arr.is_empty()) else {
        // Report carries summary counters without individual result entries.
        if let Some(src) = default_source {
            detected_sources.insert(src);
        }
        let pass = json_i64(raw, &["summary", "pass"])
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let fail = json_i64(raw, &["summary", "fail"])
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let warn = json_i64(raw, &["summary", "warn"])
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let error = json_i64(raw, &["summary", "error"])
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let skip = json_i64(raw, &["summary", "skip"])
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        return (pass, fail, warn, error, skip);
    };

    for item in items {
        let policy = item
            .get("policy")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let rule = item
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let source = item
            .get("source")
            .and_then(Value::as_str)
            .map(normalize_source)
            .or_else(|| default_source.clone())
            .unwrap_or_else(|| "wgpolicy".to_owned());
        detected_sources.insert(source.clone());

        let category = item
            .get("category")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("General")
            .to_owned();
        let result = parse_result(item.get("result").and_then(Value::as_str));
        let severity = parse_severity(item.get("severity").and_then(Value::as_str));
        let message = item
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let timestamp_epoch_ms = item.get("timestamp").and_then(parse_wgpolicy_timestamp);

        let resources = item.get("resources").and_then(Value::as_array);
        if let Some(res_arr) = resources.filter(|a| !a.is_empty()) {
            for r in res_arr {
                let explicit_ns = r.get("namespace").and_then(Value::as_str);
                if is_namespaced_report && explicit_ns.is_some_and(|ns| Some(ns) != report_ns) {
                    continue;
                }
                let target = r.get("kind").and_then(Value::as_str).and_then(|kind| {
                    let name = r.get("name").and_then(Value::as_str)?;
                    let ns = explicit_ns.or(report_ns);
                    let api_version = r.get("apiVersion").and_then(Value::as_str);
                    let uid = r.get("uid").and_then(Value::as_str);
                    Some(lookup.resolve(cluster_id, api_version, kind, ns, name, uid))
                });
                findings.push(PolicyReportFinding {
                    report_name: report_name.clone(),
                    policy: policy.clone(),
                    rule: rule.clone(),
                    source: source.clone(),
                    category: category.clone(),
                    severity,
                    result,
                    message: message.clone(),
                    target: target.or_else(|| report_scope_target.clone()),
                    timestamp_epoch_ms,
                });
            }
        } else {
            findings.push(PolicyReportFinding {
                report_name: report_name.clone(),
                policy,
                rule,
                source,
                category,
                severity,
                result,
                message,
                target: report_scope_target.clone(),
                timestamp_epoch_ms,
            });
        }
    }

    (0, 0, 0, 0, 0)
}

fn parse_gatekeeper_constraint(
    cluster_id: &ClusterId,
    raw: &Value,
    lookup: &SnapshotObjectLookup<'_>,
    findings: &mut Vec<PolicyReportFinding>,
    detected_sources: &mut BTreeSet<String>,
) {
    let report_name = json_str(raw, &["metadata", "name"])
        .unwrap_or("<unnamed>")
        .to_owned();
    let policy_kind = json_str(raw, &["kind"])
        .unwrap_or("GatekeeperConstraint")
        .to_owned();
    let spec_enforcement = json_str(raw, &["spec", "enforcementAction"]).unwrap_or("deny");
    let audit_ts = json_str(raw, &["status", "auditTimestamp"]).and_then(parse_rfc3339_epoch_ms);

    detected_sources.insert("gatekeeper".to_owned());

    let Some(violations) = json_at(raw, &["status", "violations"]).and_then(Value::as_array) else {
        return;
    };

    for v in violations {
        let enforcement = v
            .get("enforcementAction")
            .and_then(Value::as_str)
            .unwrap_or(spec_enforcement);
        let result = if enforcement.eq_ignore_ascii_case("warn")
            || enforcement.eq_ignore_ascii_case("dryrun")
        {
            PolicyReportResult::Warn
        } else {
            PolicyReportResult::Fail
        };
        let severity = match result {
            PolicyReportResult::Fail => SecuritySeverity::High,
            _ => SecuritySeverity::Medium,
        };
        let message = v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let target = v.get("kind").and_then(Value::as_str).and_then(|kind| {
            let name = v.get("name").and_then(Value::as_str)?;
            let ns = v.get("namespace").and_then(Value::as_str);
            let group = v.get("group").and_then(Value::as_str).unwrap_or("");
            let version = v.get("version").and_then(Value::as_str).unwrap_or("v1");
            let api_version = if group.is_empty() {
                version.to_owned()
            } else {
                format!("{group}/{version}")
            };
            Some(lookup.resolve(cluster_id, Some(&api_version), kind, ns, name, None))
        });

        findings.push(PolicyReportFinding {
            report_name: report_name.clone(),
            policy: policy_kind.clone(),
            rule: report_name.clone(),
            source: "gatekeeper".to_owned(),
            category: enforcement.to_owned(),
            severity,
            result,
            message,
            target,
            timestamp_epoch_ms: audit_ts,
        });
    }
}

fn normalize_source(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("kyverno") {
        "kyverno".to_owned()
    } else if lower.contains("trivy") {
        "trivy".to_owned()
    } else if lower.contains("kubescape") {
        "kubescape".to_owned()
    } else if lower.contains("falco") {
        "falco".to_owned()
    } else if lower.contains("gatekeeper") {
        "gatekeeper".to_owned()
    } else if lower.is_empty() {
        "wgpolicy".to_owned()
    } else {
        lower
    }
}

fn parse_result(raw: Option<&str>) -> PolicyReportResult {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("pass") => PolicyReportResult::Pass,
        Some("fail") => PolicyReportResult::Fail,
        Some("warn" | "warning") => PolicyReportResult::Warn,
        Some("error") => PolicyReportResult::Error,
        Some("skip" | "skipped") => PolicyReportResult::Skip,
        _ => PolicyReportResult::Warn,
    }
}

fn parse_severity(raw: Option<&str>) -> SecuritySeverity {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("critical") => SecuritySeverity::Critical,
        Some("high") => SecuritySeverity::High,
        Some("medium" | "moderate") => SecuritySeverity::Medium,
        Some("low" | "info") => SecuritySeverity::Low,
        _ => SecuritySeverity::Unknown,
    }
}

fn parse_wgpolicy_timestamp(val: &Value) -> Option<i64> {
    if let Some(s) = val.as_str() {
        return parse_rfc3339_epoch_ms(s);
    }
    if let Some(obj) = val.as_object() {
        let secs = obj.get("seconds").and_then(Value::as_i64)?;
        let nanos = obj.get("nanos").and_then(Value::as_i64).unwrap_or(0);
        let millis = nanos / 1_000_000;
        return secs.checked_mul(1_000)?.checked_add(millis);
    }
    if let Some(n) = val.as_i64() {
        // Distinguish seconds (~1.7e9) from milliseconds (~1.7e12) without overflowing on `i64::MIN` (`DR-36`).
        return if n.unsigned_abs() < 100_000_000_000 {
            n.checked_mul(1_000)
        } else {
            Some(n)
        };
    }
    None
}

fn split_api_version(api_version: &str) -> (String, String) {
    match api_version.split_once('/') {
        Some((g, v)) => (g.to_owned(), v.to_owned()),
        None => (String::new(), api_version.to_owned()),
    }
}

/// Aggregated breakdown of a [`PolicyReportSummary`] by severity, category, and top namespaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyReportBreakdown {
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    pub top_namespaces: Vec<(String, usize)>,
}

/// Summarizes failing/warning policy findings by severity, category, and top offending namespaces.
#[must_use]
pub fn summarize_policy_report_breakdown(summary: &PolicyReportSummary) -> PolicyReportBreakdown {
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_ns: BTreeMap<String, usize> = BTreeMap::new();
    for f in &summary.findings {
        if !matches!(
            f.result,
            PolicyReportResult::Fail | PolicyReportResult::Warn | PolicyReportResult::Error
        ) {
            continue;
        }
        *by_severity.entry(format!("{:?}", f.severity)).or_insert(0) += 1;
        let cat = if f.category.is_empty() {
            "uncategorized"
        } else {
            f.category.as_str()
        };
        *by_category.entry(cat.to_owned()).or_insert(0) += 1;
        let ns = f
            .target
            .as_ref()
            .and_then(|t| t.namespace.as_deref())
            .unwrap_or("_cluster");
        *by_ns.entry(ns.to_owned()).or_insert(0) += 1;
    }
    let mut top_namespaces: Vec<(String, usize)> = by_ns.into_iter().collect();
    top_namespaces.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_namespaces.truncate(10);
    PolicyReportBreakdown {
        by_severity,
        by_category,
        top_namespaces,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};

    #[test]
    fn policy_report_breakdown_ranks_top_namespaces_and_categories() {
        let mk_finding = |ns: &str, cat: &str, res: PolicyReportResult| PolicyReportFinding {
            report_name: "r".to_owned(),
            policy: "p".to_owned(),
            rule: "rule".to_owned(),
            source: "kyverno".to_owned(),
            category: cat.to_owned(),
            severity: SecuritySeverity::High,
            result: res,
            message: "msg".to_owned(),
            target: Some(ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some(ns.to_owned()),
                name: "pod".to_owned(),
                uid: ResourceUid::new("u"),
            }),
            timestamp_epoch_ms: None,
        };
        let summary = PolicyReportSummary {
            cluster_id: ClusterId::new("c1"),
            pass_count: 1,
            fail_count: 2,
            warn_count: 1,
            error_count: 0,
            skip_count: 0,
            findings: vec![
                mk_finding("prod", "PSS", PolicyReportResult::Fail),
                mk_finding("prod", "PSS", PolicyReportResult::Warn),
                mk_finding("staging", "RBAC", PolicyReportResult::Fail),
                mk_finding("dev", "PSS", PolicyReportResult::Pass),
            ],
            detected_sources: vec!["kyverno".to_owned()],
            scanned_at_epoch_ms: 0,
        };
        let br = summarize_policy_report_breakdown(&summary);
        assert_eq!(br.by_category.get("PSS"), Some(&2));
        assert_eq!(br.by_category.get("RBAC"), Some(&1));
        assert_eq!(br.top_namespaces[0], ("prod".to_owned(), 2));
    }
}

//! Pure-Rust Runtime Security Stream Parser (Falco & Cilium Tetragon) (`F-23.8`).
//!
//! Parses Tetragon `TracingPolicy` / `TracingPolicyNamespaced` CRDs, Tetragon `process_exec` /
//! `process_kprobe` JSON events, and Falco / Falcosidekick JSON alert payloads, with secret
//! redaction, behavioral classification, bounded deduplication, and `MAX_RUNTIME_ALERTS = 2_000`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterId, ClusterSnapshot, RuntimeAlertCategory, RuntimeSecurityAlert, RuntimeSecuritySource,
    SecuritySeverity, TetragonPolicySummary,
};
use serde_json::Value;

use crate::helpers::{all_resources, json_str, parse_rfc3339_epoch_ms};

/// Hard upper bound on runtime security alerts retained in memory (`F-23.8`).
pub const MAX_RUNTIME_ALERTS: usize = 2_000;

/// Extracts Tetragon `TracingPolicy` and `TracingPolicyNamespaced` CRD summaries from `snapshot`
/// (`F-23.8`).
#[must_use]
pub fn parse_tetragon_tracing_policies(snapshot: &ClusterSnapshot) -> Vec<TetragonPolicySummary> {
    let mut out: Vec<TetragonPolicySummary> = Vec::new();

    for rec in all_resources(snapshot) {
        let kind = rec.key.kind.kind.as_str();
        let group = rec.key.kind.group.to_ascii_lowercase();
        let is_tp = kind.eq_ignore_ascii_case("TracingPolicy")
            || kind.eq_ignore_ascii_case("TracingPolicyNamespaced");
        if !is_tp || (!group.is_empty() && group != "cilium.io") {
            continue;
        }
        let namespaced =
            kind.eq_ignore_ascii_case("TracingPolicyNamespaced") || rec.key.namespace.is_some();

        let mut kprobe_count = 0usize;
        let mut tracepoint_count = 0usize;
        let mut enforces_sigkill = false;
        let mut hooks: BTreeSet<String> = BTreeSet::new();

        if let Some(spec) = rec.summary_json.as_ref().and_then(|j| j.get("spec")) {
            if let Some(kprobes) = spec.get("kprobes").and_then(Value::as_array) {
                kprobe_count = kprobes.len();
                for kp in kprobes {
                    if let Some(call) = kp.get("call").and_then(Value::as_str)
                        && !call.is_empty()
                    {
                        hooks.insert(call.to_owned());
                    }
                    if selectors_enforce_sigkill(kp.get("selectors")) {
                        enforces_sigkill = true;
                    }
                }
            }
            if let Some(tps) = spec.get("tracepoints").and_then(Value::as_array) {
                tracepoint_count = tps.len();
                for tp in tps {
                    let subsys = tp.get("subsystem").and_then(Value::as_str).unwrap_or("");
                    let event = tp.get("event").and_then(Value::as_str).unwrap_or("");
                    if !subsys.is_empty() || !event.is_empty() {
                        hooks.insert(format!("{subsys}/{event}"));
                    }
                    if selectors_enforce_sigkill(tp.get("selectors")) {
                        enforces_sigkill = true;
                    }
                }
            }
            if let Some(lsm) = spec.get("lsmhooks").and_then(Value::as_array) {
                for hook in lsm {
                    if let Some(call) = hook.get("hook").and_then(Value::as_str)
                        && !call.is_empty()
                    {
                        hooks.insert(format!("lsm:{call}"));
                    }
                    if selectors_enforce_sigkill(hook.get("selectors")) {
                        enforces_sigkill = true;
                    }
                }
            }
        }

        out.push(TetragonPolicySummary {
            key: rec.key.clone(),
            namespaced,
            kprobe_count,
            tracepoint_count,
            enforces_sigkill,
            hooks: hooks.into_iter().collect(),
        });
    }

    out.sort_by(|a, b| {
        b.enforces_sigkill
            .cmp(&a.enforces_sigkill)
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    out
}

/// Parses a single Tetragon JSON log line (`process_exec`, `process_kprobe`, `process_tracepoint`,
/// or `process_lsm`) into a normalized, secret-redacted [`RuntimeSecurityAlert`] (`F-23.8`).
#[must_use]
pub fn parse_tetragon_event_json(
    cluster_id: &ClusterId,
    raw_line: &str,
) -> Option<RuntimeSecurityAlert> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let root: Value = serde_json::from_str(trimmed).ok()?;
    if !root.is_object() {
        return None;
    }

    let (event_kind, payload) =
        if let Some(v) = root.get("process_kprobe").filter(|v| v.is_object()) {
            ("process_kprobe", v)
        } else if let Some(v) = root.get("process_exec").filter(|v| v.is_object()) {
            ("process_exec", v)
        } else if let Some(v) = root.get("process_tracepoint").filter(|v| v.is_object()) {
            ("process_tracepoint", v)
        } else {
            let v = root.get("process_lsm").filter(|v| v.is_object())?;
            ("process_lsm", v)
        };

    let timestamp_epoch_ms = root
        .get("time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_epoch_ms)
        .unwrap_or(0);

    let process = payload.get("process");
    let pod = process.and_then(|p| p.get("pod"));
    let namespace = pod
        .and_then(|p| p.get("namespace"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let pod_name = pod
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let container_name = pod
        .and_then(|p| json_str(p, &["container", "name"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let process_binary = process
        .and_then(|p| p.get("binary"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let args = process
        .and_then(|p| p.get("arguments"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let function_name = payload
        .get("function_name")
        .or_else(|| payload.get("policy_name"))
        .and_then(Value::as_str)
        .unwrap_or(event_kind);
    let policy_name = payload
        .get("policy_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(function_name);

    let action_raw = payload
        .get("action")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let action_taken = action_raw.map(normalize_tetragon_action);
    let is_sigkill = action_taken
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("Sigkill"));

    let mut arg_summary_parts: Vec<String> = Vec::new();
    if let Some(arr) = payload.get("args").and_then(Value::as_array) {
        for a in arr {
            if let Some(path) =
                json_str(a, &["file_arg", "path"]).or_else(|| json_str(a, &["string_arg"]))
            {
                arg_summary_parts.push(path.to_owned());
            } else if let Some(daddr) = json_str(a, &["sock_arg", "daddr"]) {
                arg_summary_parts.push(daddr.to_owned());
            }
        }
    }
    let extra_args = arg_summary_parts.join(" ");

    let combined_text = format!(
        "{policy_name} {function_name} {} {args} {extra_args}",
        process_binary.as_deref().unwrap_or("")
    );

    let category = if is_sigkill {
        RuntimeAlertCategory::KernelProbeEnforcement
    } else {
        classify_runtime_category(&combined_text, process_binary.as_deref(), event_kind)
    };

    let severity = if is_sigkill
        || matches!(
            category,
            RuntimeAlertCategory::PrivilegeEscalation | RuntimeAlertCategory::SensitiveFileRead
        ) {
        SecuritySeverity::Critical
    } else if matches!(
        category,
        RuntimeAlertCategory::UnexpectedShell
            | RuntimeAlertCategory::OutboundSuspicious
            | RuntimeAlertCategory::KernelProbeEnforcement
    ) {
        SecuritySeverity::High
    } else {
        SecuritySeverity::Medium
    };

    let raw_message = format!(
        "Tetragon {event_kind} ({function_name}): bin={} args={} {}",
        process_binary.as_deref().unwrap_or("<unknown>"),
        args,
        extra_args
    )
    .trim()
    .to_owned();
    let message = redact_alert_secrets(&raw_message);

    let id = build_alert_id(
        "tetragon",
        policy_name,
        namespace.as_deref(),
        pod_name.as_deref(),
        timestamp_epoch_ms,
    );

    Some(RuntimeSecurityAlert {
        id,
        cluster_id: cluster_id.clone(),
        source: RuntimeSecuritySource::TetragonPodLogs,
        category,
        severity,
        rule_name: policy_name.to_owned(),
        message,
        namespace,
        pod_name,
        container_name,
        process_binary,
        action_taken,
        timestamp_epoch_ms,
        occurrence_count: 1,
    })
}

/// Parses a Falco JSON log line or Falcosidekick webhook JSON payload into a normalized,
/// secret-redacted [`RuntimeSecurityAlert`] (`F-23.8`).
#[must_use]
pub fn parse_falco_event_json(
    cluster_id: &ClusterId,
    source: RuntimeSecuritySource,
    raw_json: &str,
) -> Option<RuntimeSecurityAlert> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return None;
    }
    let root: Value = serde_json::from_str(trimmed).ok()?;
    if !root.is_object() {
        return None;
    }

    let rule_name = root
        .get("rule")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();

    let output = root
        .get("output")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let priority = root
        .get("priority")
        .and_then(Value::as_str)
        .unwrap_or("Warning");
    let severity = parse_falco_priority(priority);

    let timestamp_epoch_ms = root
        .get("time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_epoch_ms)
        .unwrap_or(0);

    let fields = root.get("output_fields").and_then(Value::as_object);
    let field_str = |key: &str| -> Option<String> {
        fields
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "<NA>")
            .map(str::to_owned)
    };

    let namespace = field_str("k8s.ns.name");
    let pod_name = field_str("k8s.pod.name");
    let container_name = field_str("container.name");
    let process_binary = field_str("proc.exepath")
        .or_else(|| field_str("proc.name"))
        .or_else(|| field_str("proc.cmdline"));
    let file_path = field_str("fd.name").unwrap_or_default();

    let combined = format!(
        "{rule_name} {output} {} {file_path}",
        process_binary.as_deref().unwrap_or("")
    );
    let category = classify_runtime_category(&combined, process_binary.as_deref(), "falco");
    let message = redact_alert_secrets(if output.is_empty() {
        &rule_name
    } else {
        &output
    });
    let id = build_alert_id(
        "falco",
        &rule_name,
        namespace.as_deref(),
        pod_name.as_deref(),
        timestamp_epoch_ms,
    );

    Some(RuntimeSecurityAlert {
        id,
        cluster_id: cluster_id.clone(),
        source,
        category,
        severity,
        rule_name,
        message,
        namespace,
        pod_name,
        container_name,
        process_binary,
        action_taken: Some("Alert".to_owned()),
        timestamp_epoch_ms,
        occurrence_count: 1,
    })
}

/// Deduplicates repeated [`RuntimeSecurityAlert`]s sharing `(cluster_id, source, rule_name,
/// namespace, pod_name, process_binary)` within `window_ms`, summing `occurrence_count`,
/// retaining the highest severity and latest timestamp, and capping at [`MAX_RUNTIME_ALERTS`].
#[must_use]
pub fn dedup_runtime_alerts(
    mut alerts: Vec<RuntimeSecurityAlert>,
    window_ms: i64,
) -> Vec<RuntimeSecurityAlert> {
    if alerts.is_empty() {
        return alerts;
    }
    let window = window_ms.max(0);
    // Process chronologically so sliding-window bucketing is deterministic.
    alerts.sort_by(|a, b| {
        a.timestamp_epoch_ms
            .cmp(&b.timestamp_epoch_ms)
            .then_with(|| a.id.cmp(&b.id))
    });

    type DedupKey = (
        String,
        u8,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    );

    let mut merged: Vec<RuntimeSecurityAlert> = Vec::with_capacity(alerts.len());
    let mut last_idx_by_key: BTreeMap<DedupKey, usize> = BTreeMap::new();

    for alert in alerts {
        let key: DedupKey = (
            alert.cluster_id.as_str().to_owned(),
            source_rank(alert.source),
            alert.rule_name.clone(),
            alert.namespace.clone(),
            alert.pod_name.clone(),
            alert.process_binary.clone(),
        );
        if let Some(&idx) = last_idx_by_key.get(&key)
            && let Some(prev) = merged.get_mut(idx)
            && alert
                .timestamp_epoch_ms
                .saturating_sub(prev.timestamp_epoch_ms)
                <= window
        {
            prev.occurrence_count = prev
                .occurrence_count
                .saturating_add(alert.occurrence_count.max(1));
            prev.timestamp_epoch_ms = prev.timestamp_epoch_ms.max(alert.timestamp_epoch_ms);
            if alert.severity < prev.severity {
                prev.severity = alert.severity;
            }
            if prev.action_taken.is_none() && alert.action_taken.is_some() {
                prev.action_taken = alert.action_taken;
            }
            continue;
        }
        let next_idx = merged.len();
        merged.push(alert);
        last_idx_by_key.insert(key, next_idx);
    }

    // Sort highest severity first, then newest timestamp first, then lexical id.
    merged.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    merged.truncate(MAX_RUNTIME_ALERTS);
    merged
}

fn selectors_enforce_sigkill(selectors: Option<&Value>) -> bool {
    let Some(arr) = selectors.and_then(Value::as_array) else {
        return false;
    };
    for sel in arr {
        if let Some(actions) = sel.get("matchActions").and_then(Value::as_array) {
            for act in actions {
                if let Some(name) = act.get("action").and_then(Value::as_str)
                    && (name.eq_ignore_ascii_case("Sigkill") || name.eq_ignore_ascii_case("Signal"))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn normalize_tetragon_action(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.contains("SIGKILL") {
        "Sigkill".to_owned()
    } else if upper.contains("OVERRIDE") {
        "Override".to_owned()
    } else if upper.contains("POST") {
        "Alert".to_owned()
    } else {
        raw.trim().to_owned()
    }
}

fn parse_falco_priority(raw: &str) -> SecuritySeverity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "emergency" | "alert" | "critical" => SecuritySeverity::Critical,
        "error" => SecuritySeverity::High,
        "warning" | "warn" => SecuritySeverity::Medium,
        "notice" | "informational" | "info" | "debug" => SecuritySeverity::Low,
        _ => SecuritySeverity::Unknown,
    }
}

fn classify_runtime_category(
    combined: &str,
    binary: Option<&str>,
    event_kind: &str,
) -> RuntimeAlertCategory {
    let lower = combined.to_ascii_lowercase();
    let bin_lower = binary.unwrap_or("").to_ascii_lowercase();

    if lower.contains("/etc/shadow")
        || lower.contains("/etc/passwd")
        || lower.contains("/var/run/secrets")
        || lower.contains("serviceaccount/token")
        || lower.contains("sensitive file")
        || lower.contains("private key")
    {
        return RuntimeAlertCategory::SensitiveFileRead;
    }

    if lower.contains("privilege")
        || lower.contains("setuid")
        || lower.contains("cap_sys_admin")
        || lower.contains("nsenter")
        || lower.contains("mount") && lower.contains("host")
        || lower.contains("ptrace")
        || lower.contains("sudo")
    {
        return RuntimeAlertCategory::PrivilegeEscalation;
    }

    if lower.contains("outbound")
        || lower.contains("reverse shell")
        || lower.contains("cryptominer")
        || lower.contains("tcp_connect")
        || lower.contains("metadata") && lower.contains("169.254.169.254")
    {
        return RuntimeAlertCategory::OutboundSuspicious;
    }

    if lower.contains("terminal shell")
        || lower.contains("shell in container")
        || bin_lower.ends_with("/sh")
        || bin_lower.ends_with("/bash")
        || bin_lower.ends_with("/ash")
        || bin_lower.ends_with("/zsh")
        || bin_lower == "sh"
        || bin_lower == "bash"
    {
        return RuntimeAlertCategory::UnexpectedShell;
    }

    if event_kind == "process_kprobe" || event_kind == "process_lsm" {
        return RuntimeAlertCategory::KernelProbeEnforcement;
    }

    RuntimeAlertCategory::Other
}

/// Pure-Rust in-memory secret scrubber for runtime alert messages (`Bearer ...`, `token=...`,
/// `password=...`, `secret=...`, `AKIA...`, PEM blocks).
fn redact_alert_secrets(raw: &str) -> String {
    if raw.contains("-----BEGIN ") {
        return "[REDACTED PEM MATERIAL]".to_owned();
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut redact_next = false;

    for word in raw.split_whitespace() {
        if redact_next {
            tokens.push("[REDACTED]".to_owned());
            redact_next = false;
            continue;
        }
        if word.eq_ignore_ascii_case("bearer") {
            tokens.push("Bearer".to_owned());
            redact_next = true;
            continue;
        }
        if word.starts_with("AKIA") && word.len() >= 16 {
            tokens.push("[REDACTED_AWS_KEY]".to_owned());
            continue;
        }
        if let Some((k, v)) = word.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if !v.is_empty()
                && (kl.contains("token")
                    || kl.contains("password")
                    || kl.contains("passwd")
                    || kl.contains("secret")
                    || kl.contains("apikey")
                    || kl.contains("api_key"))
            {
                tokens.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        tokens.push(word.to_owned());
    }
    tokens.join(" ")
}

fn build_alert_id(
    engine: &str,
    rule: &str,
    ns: Option<&str>,
    pod: Option<&str>,
    ts: i64,
) -> String {
    let clean_rule: String = rule
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!(
        "rt:{engine}:{}:{}:{clean_rule}:{ts}",
        ns.unwrap_or("_cluster"),
        pod.unwrap_or("_host")
    )
}

fn source_rank(s: RuntimeSecuritySource) -> u8 {
    match s {
        RuntimeSecuritySource::FalcoPodLogs => 0,
        RuntimeSecuritySource::FalcosidekickWebhook => 1,
        RuntimeSecuritySource::TetragonPodLogs => 2,
        RuntimeSecuritySource::TetragonCrd => 3,
    }
}

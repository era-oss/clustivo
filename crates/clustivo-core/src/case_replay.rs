//! Encrypted offline `.clustivo-case` sanitization, sealing, and replay mounting helpers (`P2-3`).
//!
//! Security invariants:
//! - Every Kubernetes `Secret` object is **completely stripped** from `ClusterSnapshot` before
//!   sealing and counted in [`CaseRedactionReport::stripped_secret_objects`].
//! - All remaining annotations, `kubectl.kubernetes.io/last-applied-configuration`, Kubernetes
//!   `env` `{ name, value }` pairs, `extra_columns`, Events, RCA dossier, Admission Webhook Audit
//!   findings, Helm Live Drift YAML, Pod triage cards, node summaries, sanitizer findings, and log
//!   excerpts are unconditionally scrubbed via [`SafetyGuard::redact_text_secrets`] /
//!   [`SafetyGuard::redact_yaml_secrets`] before sealing.
//! - `bundle.snapshot.read_only = true` and `bundle.redaction_report.secrets_excluded = true` are
//!   always enforced, and zero remaining `Secret` records are verified before calling Layer 0.5
//!   `clustivo_platform::case_bundle::{write_case_bundle_file, read_case_bundle_file}`.

use std::path::Path;
use std::sync::Arc;

use clustivo_analysis::rca::RcaAnalysisInput;
use clustivo_analysis::sanitizer::SanitizerOptions;
use clustivo_analysis::{
    analyze_webhooks, build_change_timeline, run_rca_playbook, run_sanitizer_with_options,
    triage_pod_with_events,
};
use clustivo_platform::case_bundle::{read_case_bundle_file, write_case_bundle_file};
use clustivo_types::{
    AppError, CASE_BUNDLE_FORMAT_MAGIC, CASE_BUNDLE_SCHEMA_VERSION, CaseNodeTriageSummary,
    CaseRedactedLogExcerpt, CaseRedactionReport, ChangeTimelineEntry, ClusterCatalogEntry,
    ClusterConnectionState, ClusterId, ClusterSnapshot, HelmLiveDriftReport, IncidentCaseBundle,
    OpenedCaseReplaySummary, PodTriageCard, REPLAY_CLUSTER_ID_PREFIX, RcaDossier, RcaPlaybookKind,
    RcaPlaybookRequest, RedactedSecret, ResourceRecord, SanitizerReport, WebhookAuditReport,
};
use serde_json::Value;

use crate::safety::{
    MountedCaseReplay, REDACTED_MARKER, ReplayStore, SafetyGuard, is_sensitive_key,
};

/// Maximum number of recent change-timeline entries embedded inside a `.clustivo-case` bundle.
pub const MAX_CASE_EVENTS: usize = 2_000;
/// Maximum number of Helm live drift reports embedded inside a `.clustivo-case` bundle.
pub const MAX_CASE_HELM_DRIFT_REPORTS: usize = 50;
/// Maximum number of degraded Pod triage cards embedded inside a `.clustivo-case` bundle.
pub const MAX_CASE_POD_TRIAGE_CARDS: usize = 100;
/// Maximum number of container log excerpts embedded inside a `.clustivo-case` bundle.
pub const MAX_CASE_LOG_EXCERPTS: usize = 10;
/// Maximum number of lines retained per container log excerpt.
pub const MAX_CASE_LOG_LINES_PER_EXCERPT: usize = 200;
/// Maximum total log lines retained across all excerpts in a `.clustivo-case` bundle.
pub const MAX_CASE_TOTAL_LOG_LINES: usize = 2_000;

/// Input payload passed into [`build_sanitized_case_bundle`] (`P2-3`).
#[derive(Debug)]
pub struct CaseBundleBuildInput<'a> {
    pub case_id: &'a str,
    pub title: &'a str,
    pub notes: &'a str,
    pub source_cluster_id: &'a ClusterId,
    pub source_cluster_name: &'a str,
    pub namespace_scope: Option<&'a str>,
    pub clustivo_version: &'a str,
    pub exported_at_epoch_ms: i64,
    pub snapshot: &'a ClusterSnapshot,
    pub include_rca: bool,
    pub include_webhooks: bool,
    pub include_helm_drift: bool,
    pub include_logs: bool,
    /// Optional pre-computed Helm live drift reports (sanitized & capped before sealing).
    pub helm_live_drift: &'a [HelmLiveDriftReport],
    /// Optional container log excerpts (capped & unconditionally redacted before sealing).
    pub log_excerpts: &'a [CaseRedactedLogExcerpt],
    /// Optional pre-computed RCA dossier (otherwise synthesized deterministically offline).
    pub rca_dossier: Option<&'a RcaDossier>,
    /// Optional pre-computed Admission Webhook audit (otherwise synthesized deterministically offline).
    pub webhook_audit: Option<&'a WebhookAuditReport>,
}

/// Builds a sanitized, Secret-free, read-only [`IncidentCaseBundle`] ready for AEAD sealing (`P2-3`).
///
/// Fails closed if any Kubernetes `Secret` record somehow remains after stripping.
pub fn build_sanitized_case_bundle(
    input: &CaseBundleBuildInput<'_>,
) -> Result<IncidentCaseBundle, AppError> {
    let mut report = CaseRedactionReport {
        stripped_secret_objects: 0,
        redacted_text_matches: 0,
        secrets_excluded: false,
    };

    let clean_title = redact_text_counting(input.title.trim(), &mut report.redacted_text_matches);
    let clean_notes = redact_text_counting(input.notes.trim(), &mut report.redacted_text_matches);
    let clean_cluster_name = redact_text_counting(
        input.source_cluster_name.trim(),
        &mut report.redacted_text_matches,
    );
    let namespace_scope = input
        .namespace_scope
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let snapshot = strip_and_redact_snapshot_for_case(input.snapshot, namespace_scope, &mut report);

    if snapshot_has_any_secret(&snapshot) {
        return Err(AppError::validation(
            "refusing to build incident case bundle: Kubernetes Secret objects remained after stripping",
        ));
    }

    let recent_events = collect_and_redact_events(
        &snapshot,
        namespace_scope,
        &mut report.redacted_text_matches,
    );

    let redacted_logs = if input.include_logs {
        sanitize_log_excerpts(input.log_excerpts, &mut report.redacted_text_matches)
    } else {
        Vec::new()
    };

    let flat_rca_logs: Vec<String> = if input.include_logs {
        redacted_logs
            .iter()
            .flat_map(|excerpt| excerpt.lines.iter().cloned())
            .take(50)
            .collect()
    } else {
        Vec::new()
    };

    let rca_dossier = if input.include_rca {
        let mut dossier = match input.rca_dossier {
            Some(existing) => existing.clone(),
            None => {
                let req = RcaPlaybookRequest {
                    cluster_id: input.source_cluster_id.clone(),
                    playbook: RcaPlaybookKind::AutoDetect,
                    target: None,
                    namespace: namespace_scope.map(str::to_owned),
                    alert_name: None,
                    incident_id: Some(input.case_id.to_owned()),
                    max_log_lines: 50,
                };
                run_rca_playbook(&RcaAnalysisInput {
                    request: req,
                    snapshot: Some(&snapshot),
                    alerts: &[],
                    events: &[],
                    redacted_logs: &flat_rca_logs,
                    logs_rbac_denied: false,
                    now_epoch_ms: input.exported_at_epoch_ms,
                })
            }
        };
        if !input.include_logs {
            dossier.redacted_log_excerpt.clear();
        }
        redact_rca_dossier(&mut dossier, &mut report.redacted_text_matches);
        Some(dossier)
    } else {
        None
    };

    let webhook_audit = if input.include_webhooks {
        let mut audit = match input.webhook_audit {
            Some(existing) => existing.clone(),
            None => analyze_webhooks(&snapshot, input.exported_at_epoch_ms),
        };
        redact_webhook_audit(&mut audit, &mut report.redacted_text_matches);
        Some(audit)
    } else {
        None
    };

    let helm_live_drift = if input.include_helm_drift {
        sanitize_helm_live_drift(input.helm_live_drift, &mut report)
    } else {
        Vec::new()
    };

    let pod_triage_cards =
        collect_and_redact_pod_triage(&snapshot, &mut report.redacted_text_matches);
    let node_summaries = collect_node_summaries(&snapshot, &mut report.redacted_text_matches);

    let mut sanitizer = run_sanitizer_with_options(
        &snapshot,
        &SanitizerOptions {
            now_epoch_ms: input.exported_at_epoch_ms,
            ..SanitizerOptions::default()
        },
    );
    redact_sanitizer_report(&mut sanitizer, &mut report.redacted_text_matches);

    report.secrets_excluded = true;

    let clean_case_id = {
        let trimmed = input.case_id.trim();
        if trimmed.is_empty() {
            format!("case-{}", input.exported_at_epoch_ms.max(0))
        } else {
            trimmed.to_owned()
        }
    };

    Ok(IncidentCaseBundle {
        format_magic: CASE_BUNDLE_FORMAT_MAGIC.to_owned(),
        schema_version: CASE_BUNDLE_SCHEMA_VERSION,
        case_id: clean_case_id,
        title: if clean_title.is_empty() {
            format!("Incident Case ({clean_cluster_name})")
        } else {
            clean_title
        },
        notes: clean_notes,
        clustivo_version: input.clustivo_version.to_owned(),
        exported_at_epoch_ms: input.exported_at_epoch_ms,
        source_cluster_id: input.source_cluster_id.clone(),
        source_cluster_name: clean_cluster_name,
        namespace_scope: namespace_scope.map(str::to_owned),
        redaction_report: report,
        snapshot,
        recent_events,
        rca_dossier,
        webhook_audit,
        helm_live_drift,
        pod_triage_cards,
        node_summaries,
        sanitizer_report: Some(sanitizer),
        redacted_logs,
    })
}

/// Builds, sanitizes, encrypts (`age`), and atomically writes a `.clustivo-case` file (`P2-3`).
///
/// Returns `(encrypted_bytes_written, redaction_report)`.
pub(crate) fn export_incident_case_file(
    path: &Path,
    input: &CaseBundleBuildInput<'_>,
    passphrase: &RedactedSecret,
) -> Result<(usize, CaseRedactionReport), AppError> {
    let bundle = build_sanitized_case_bundle(input)?;
    let bytes_written = write_case_bundle_file(path, &bundle, passphrase)?;
    Ok((bytes_written, bundle.redaction_report))
}

/// Reads, authenticates (`age`), decompresses (zip-bomb guarded), and validates a `.clustivo-case`
/// file from disk (`P2-3`).
pub(crate) fn open_incident_case_file(
    path: &Path,
    passphrase: &RedactedSecret,
) -> Result<IncidentCaseBundle, AppError> {
    let mut bundle = read_case_bundle_file(path, passphrase)?;
    bundle.snapshot.read_only = true;
    bundle.snapshot.connection_state = ClusterConnectionState::Connected;
    Ok(bundle)
}

/// Produces the canonical synthetic [`ClusterId`] (`replay:<case_id>`) for a mounted case replay.
#[must_use]
pub(crate) fn replay_cluster_id_for_case(case_id: &str) -> ClusterId {
    let sanitized: String = case_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let suffix = sanitized.trim_matches('-');
    if suffix.is_empty() {
        ClusterId::from(format!("{REPLAY_CLUSTER_ID_PREFIX}case"))
    } else {
        ClusterId::from(format!("{REPLAY_CLUSTER_ID_PREFIX}{suffix}"))
    }
}

/// Builds a lightweight [`OpenedCaseReplaySummary`] from an [`IncidentCaseBundle`].
#[must_use]
pub(crate) fn summarize_opened_case(
    bundle: &IncidentCaseBundle,
    replay_cluster_id: &ClusterId,
    source_file_display: &str,
) -> OpenedCaseReplaySummary {
    let resource_count: usize = bundle
        .snapshot
        .resources_by_kind
        .values()
        .map(|records| records.len())
        .sum();
    OpenedCaseReplaySummary {
        replay_cluster_id: replay_cluster_id.clone(),
        case_id: bundle.case_id.clone(),
        title: bundle.title.clone(),
        notes: bundle.notes.clone(),
        source_cluster_name: bundle.source_cluster_name.clone(),
        source_file_display: source_file_display.to_owned(),
        exported_at_epoch_ms: bundle.exported_at_epoch_ms,
        clustivo_version: bundle.clustivo_version.clone(),
        namespace_scope: bundle.namespace_scope.clone(),
        redaction_report: bundle.redaction_report.clone(),
        resource_count,
        event_count: bundle.recent_events.len(),
        has_rca_dossier: bundle.rca_dossier.is_some(),
        has_webhook_audit: bundle.webhook_audit.is_some(),
        helm_drift_count: bundle.helm_live_drift.len(),
        pod_triage_count: bundle.pod_triage_cards.len(),
        node_summary_count: bundle.node_summaries.len(),
        log_excerpt_count: bundle.redacted_logs.len(),
    }
}

/// Rewrites cluster IDs inside `bundle` to `replay_cluster_id` and enforces `read_only = true`.
pub(crate) fn rewrite_bundle_for_replay(
    bundle: &mut IncidentCaseBundle,
    replay_cluster_id: &ClusterId,
) {
    bundle.snapshot.cluster_id = replay_cluster_id.clone();
    bundle.snapshot.read_only = true;
    bundle.snapshot.connection_state = ClusterConnectionState::Connected;

    for records in bundle.snapshot.resources_by_kind.values_mut() {
        for rec in Arc::make_mut(records).iter_mut() {
            rec.key.cluster_id = replay_cluster_id.clone();
        }
    }
    for ev in &mut bundle.recent_events {
        ev.cluster_id = replay_cluster_id.clone();
    }
    if let Some(ref mut dossier) = bundle.rca_dossier {
        dossier.cluster_id = replay_cluster_id.clone();
        if let Some(ref mut target) = dossier.target {
            target.cluster_id = replay_cluster_id.clone();
        }
        for step in &mut dossier.steps {
            if let Some(ref mut rel) = step.related_key {
                rel.cluster_id = replay_cluster_id.clone();
            }
        }
        for hyp in &mut dossier.hypotheses {
            for act in &mut hyp.next_actions {
                if let Some(ref mut target) = act.target {
                    target.cluster_id = replay_cluster_id.clone();
                }
            }
        }
    }
    if let Some(ref mut audit) = bundle.webhook_audit {
        audit.cluster_id = replay_cluster_id.clone();
    }
    for drift in &mut bundle.helm_live_drift {
        drift.cluster_id = replay_cluster_id.clone();
    }
    if let Some(ref mut sanitizer) = bundle.sanitizer_report {
        sanitizer.cluster_id = replay_cluster_id.clone();
        for finding in &mut sanitizer.findings {
            finding.target.cluster_id = replay_cluster_id.clone();
        }
    }
}

/// Mounts an opened [`IncidentCaseBundle`] into the RAM-only [`ReplayStore`] under `replay:<case_id>`.
pub(crate) fn mount_opened_case_replay(
    store: &ReplayStore,
    mut bundle: IncidentCaseBundle,
    source_file_display: &str,
) -> Result<Arc<MountedCaseReplay>, AppError> {
    if !bundle.redaction_report.secrets_excluded || snapshot_has_any_secret(&bundle.snapshot) {
        return Err(AppError::validation(
            "refusing to mount incident case replay containing unstripped Secret objects",
        ));
    }
    let replay_cluster_id = replay_cluster_id_for_case(&bundle.case_id);
    rewrite_bundle_for_replay(&mut bundle, &replay_cluster_id);
    let summary = summarize_opened_case(&bundle, &replay_cluster_id, source_file_display);
    store.open(summary, bundle)
}

/// Unmounts a replay bundle from `store`, rejecting non-`replay:*` cluster IDs.
pub(crate) fn close_case_replay(
    store: &ReplayStore,
    replay_cluster_id: &ClusterId,
) -> Result<Option<Arc<MountedCaseReplay>>, AppError> {
    if !SafetyGuard::is_replay_cluster_id(replay_cluster_id) {
        return Err(AppError::validation(format!(
            "cannot close non-replay cluster `{replay_cluster_id}` (expected `{REPLAY_CLUSTER_ID_PREFIX}*`)"
        )));
    }
    Ok(store.close(replay_cluster_id))
}

/// Returns synthetic read-only [`ClusterCatalogEntry`] rows for all mounted offline case replays.
#[must_use]
pub(crate) fn replay_catalog_entries(store: &ReplayStore) -> Vec<ClusterCatalogEntry> {
    store
        .list()
        .into_iter()
        .map(|s| ClusterCatalogEntry {
            cluster_id: s.replay_cluster_id,
            context_name: s.case_id,
            cluster_name: s.source_cluster_name,
            display_name: format!("[Offline Replay] {}", s.title),
            server_url: "offline://clustivo-case".to_owned(),
            kubeconfig_path: s.source_file_display,
            default_namespace: s.namespace_scope,
            auth_provider: Some("clustivo-case".to_owned()),
            insecure_skip_tls_verify: false,
            connection_state: ClusterConnectionState::Connected,
            server_version: None,
            read_only: true,
            is_current_context: false,
        })
        .collect()
}

fn is_secret_canonical_key(canonical_key: &str) -> bool {
    let key_kind = canonical_key.rsplit('/').next().unwrap_or(canonical_key);
    key_kind.eq_ignore_ascii_case("secret") || key_kind.eq_ignore_ascii_case("secrets")
}

fn is_secret_record(rec: &ResourceRecord) -> bool {
    rec.key.kind.kind.eq_ignore_ascii_case("secret")
        || rec.key.kind.plural.eq_ignore_ascii_case("secrets")
}

fn snapshot_has_any_secret(snapshot: &ClusterSnapshot) -> bool {
    snapshot.resources_by_kind.iter().any(|(key, records)| {
        (is_secret_canonical_key(key) && !records.is_empty())
            || records.iter().any(is_secret_record)
    })
}

fn should_keep_record_in_scope(rec: &ResourceRecord, namespace_scope: Option<&str>) -> bool {
    let Some(ns) = namespace_scope else {
        return true;
    };
    match rec.key.namespace.as_deref() {
        Some(rec_ns) => rec_ns == ns,
        None => {
            if rec.key.kind.kind.eq_ignore_ascii_case("Namespace") {
                rec.key.name == ns
            } else {
                true
            }
        }
    }
}

fn strip_and_redact_snapshot_for_case(
    source: &ClusterSnapshot,
    namespace_scope: Option<&str>,
    report: &mut CaseRedactionReport,
) -> ClusterSnapshot {
    let mut snap = source.clone();
    snap.read_only = true;
    snap.connection_state = ClusterConnectionState::Connected;

    let mut clean_map = std::collections::BTreeMap::new();
    let old_map = std::mem::take(&mut snap.resources_by_kind);

    for (canonical_key, records_arc) in old_map {
        if is_secret_canonical_key(&canonical_key) {
            report.stripped_secret_objects = report
                .stripped_secret_objects
                .saturating_add(records_arc.len());
            continue;
        }

        let mut kept: Vec<ResourceRecord> = Vec::with_capacity(records_arc.len());
        for mut rec in records_arc.iter().cloned() {
            if is_secret_record(&rec) {
                report.stripped_secret_objects = report.stripped_secret_objects.saturating_add(1);
                continue;
            }
            if !should_keep_record_in_scope(&rec, namespace_scope) {
                continue;
            }
            redact_resource_record(&mut rec, &mut report.redacted_text_matches);
            kept.push(rec);
        }

        if !kept.is_empty() {
            clean_map.insert(canonical_key, Arc::new(kept));
        }
    }

    snap.resources_by_kind = clean_map;
    if let Some(ns) = namespace_scope {
        snap.namespaces.retain(|n| n == ns);
        if snap.namespaces.is_empty() {
            snap.namespaces.push(ns.to_owned());
        }
    }
    snap
}

fn redact_resource_record(rec: &mut ResourceRecord, redacted_count: &mut usize) {
    rec.status_phase = redact_text_counting(&rec.status_phase, redacted_count);

    for (k, v) in &mut rec.annotations {
        if k == "kubectl.kubernetes.io/last-applied-configuration" {
            if v == REDACTED_MARKER || v.is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(v) {
                let redacted = redact_json_with_k8s_env_pairs(&parsed, redacted_count);
                *v = redacted.to_string();
            } else {
                *v = REDACTED_MARKER.to_owned();
                *redacted_count = redacted_count.saturating_add(1);
            }
        } else if is_sensitive_key(k) {
            if v != REDACTED_MARKER && !v.is_empty() {
                *v = REDACTED_MARKER.to_owned();
                *redacted_count = redacted_count.saturating_add(1);
            }
        } else {
            *v = redact_text_counting(v, redacted_count);
        }
    }

    for (k, v) in &mut rec.labels {
        if is_sensitive_key(k) {
            if v != REDACTED_MARKER && !v.is_empty() {
                *v = REDACTED_MARKER.to_owned();
                *redacted_count = redacted_count.saturating_add(1);
            }
        } else {
            *v = redact_text_counting(v, redacted_count);
        }
    }

    for (k, v) in &mut rec.extra_columns {
        if is_sensitive_key(k) {
            if v != REDACTED_MARKER && !v.is_empty() {
                *v = REDACTED_MARKER.to_owned();
                *redacted_count = redacted_count.saturating_add(1);
            }
        } else {
            *v = redact_text_counting(v, redacted_count);
        }
    }

    if let Some(ref json_val) = rec.summary_json {
        let redacted = redact_json_with_k8s_env_pairs(json_val, redacted_count);
        if redacted != **json_val {
            rec.summary_json = Some(Arc::new(redacted));
        }
    }
}

/// Recursively redacts JSON payloads including Kubernetes `Secret` blocks,
/// `kubectl.kubernetes.io/last-applied-configuration`, sensitive object keys,
/// Kubernetes container `env` `{ "name": "DB_PASSWORD", "value": "..." }` pairs,
/// and inline secret tokens/headers/PEM blocks inside string values.
fn redact_json_with_k8s_env_pairs(value: &Value, redacted_count: &mut usize) -> Value {
    match value {
        Value::Object(map) => {
            let is_secret_kind = map
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));
            let is_sensitive_env_entry = map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(is_sensitive_key)
                && map.contains_key("value");

            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_secret_kind && (k == "data" || k == "stringData") {
                    out.insert(k.clone(), redact_object_leaves_counting(v, redacted_count));
                } else if is_sensitive_env_entry && k == "value" {
                    if let Some(s) = v.as_str() {
                        if s != REDACTED_MARKER && !s.is_empty() {
                            *redacted_count = redacted_count.saturating_add(1);
                        }
                        out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                    } else if v.is_null() {
                        out.insert(k.clone(), Value::Null);
                    } else {
                        *redacted_count = redacted_count.saturating_add(1);
                        out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                    }
                } else if k == "kubectl.kubernetes.io/last-applied-configuration"
                    && let Some(raw_str) = v.as_str()
                {
                    if raw_str == REDACTED_MARKER || raw_str.is_empty() {
                        out.insert(k.clone(), Value::String(raw_str.to_owned()));
                    } else if let Ok(parsed) = serde_json::from_str::<Value>(raw_str) {
                        let redacted = redact_json_with_k8s_env_pairs(&parsed, redacted_count);
                        out.insert(k.clone(), Value::String(redacted.to_string()));
                    } else {
                        *redacted_count = redacted_count.saturating_add(1);
                        out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                    }
                } else if is_sensitive_key(k) && v.is_string() {
                    if let Some(s) = v.as_str()
                        && s != REDACTED_MARKER
                        && !s.is_empty()
                    {
                        *redacted_count = redacted_count.saturating_add(1);
                    }
                    out.insert(k.clone(), Value::String(REDACTED_MARKER.to_owned()));
                } else {
                    out.insert(k.clone(), redact_json_with_k8s_env_pairs(v, redacted_count));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_json_with_k8s_env_pairs(item, redacted_count))
                .collect(),
        ),
        Value::String(s) => Value::String(redact_text_counting(s, redacted_count)),
        other => other.clone(),
    }
}

fn redact_object_leaves_counting(value: &Value, redacted_count: &mut usize) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    if v.as_str() != Some(REDACTED_MARKER) && !v.is_null() {
                        *redacted_count = redacted_count.saturating_add(1);
                    }
                    (k.clone(), Value::String(REDACTED_MARKER.to_owned()))
                })
                .collect(),
        ),
        Value::Null => Value::Null,
        other => {
            if other.as_str() != Some(REDACTED_MARKER) {
                *redacted_count = redacted_count.saturating_add(1);
            }
            Value::String(REDACTED_MARKER.to_owned())
        }
    }
}

fn collect_and_redact_events(
    snapshot: &ClusterSnapshot,
    namespace_scope: Option<&str>,
    redacted_count: &mut usize,
) -> Vec<ChangeTimelineEntry> {
    let mut events = build_change_timeline(snapshot, namespace_scope, 60_000);
    events.truncate(MAX_CASE_EVENTS);
    for ev in &mut events {
        ev.target_name = redact_text_counting(&ev.target_name, redacted_count);
        ev.summary = redact_text_counting(&ev.summary, redacted_count);
        if let Some(ref mut detail) = ev.detail {
            *detail = redact_text_counting(detail, redacted_count);
        }
    }
    events
}

fn redact_rca_dossier(dossier: &mut RcaDossier, redacted_count: &mut usize) {
    dossier.headline = redact_text_counting(&dossier.headline, redacted_count);
    if let Some(ref mut alert_name) = dossier.alert_name {
        *alert_name = redact_text_counting(alert_name, redacted_count);
    }
    dossier.markdown_summary = redact_text_counting(&dossier.markdown_summary, redacted_count);
    for step in &mut dossier.steps {
        step.title = redact_text_counting(&step.title, redacted_count);
        step.summary = redact_text_counting(&step.summary, redacted_count);
        for line in &mut step.evidence_lines {
            *line = redact_text_counting(line, redacted_count);
        }
    }
    for hyp in &mut dossier.hypotheses {
        hyp.title = redact_text_counting(&hyp.title, redacted_count);
        hyp.explanation = redact_text_counting(&hyp.explanation, redacted_count);
        for act in &mut hyp.next_actions {
            act.label = redact_text_counting(&act.label, redacted_count);
            act.detail = redact_text_counting(&act.detail, redacted_count);
        }
    }
    for line in &mut dossier.redacted_log_excerpt {
        *line = redact_text_counting(line, redacted_count);
    }
}

fn redact_webhook_audit(audit: &mut WebhookAuditReport, redacted_count: &mut usize) {
    for entry in &mut audit.entries {
        entry.finding = redact_text_counting(&entry.finding, redacted_count);
        entry.remediation = redact_text_counting(&entry.remediation, redacted_count);
        entry.scope_summary = redact_text_counting(&entry.scope_summary, redacted_count);
        if let Some(ref mut s) = entry.namespace_selector_summary {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.object_selector_summary {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.binding_selector_summary {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.match_conditions_summary {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.validation_actions_summary {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.cluster_scoped_note {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut s) = entry.managed_by_hint {
            *s = redact_text_counting(s, redacted_count);
        }
        if let Some(ref mut probe) = entry.existing_objects_in_kube_system
            && let Some(ref mut detail) = probe.detail
        {
            *detail = redact_text_counting(detail, redacted_count);
        }
    }
}

fn sanitize_helm_live_drift(
    reports: &[HelmLiveDriftReport],
    redaction: &mut CaseRedactionReport,
) -> Vec<HelmLiveDriftReport> {
    reports
        .iter()
        .take(MAX_CASE_HELM_DRIFT_REPORTS)
        .cloned()
        .map(|mut drift| {
            for entry in &mut drift.entries {
                if entry.kind.eq_ignore_ascii_case("secret") {
                    entry.local_yaml = REDACTED_MARKER.to_owned();
                    if entry.live_yaml.is_some() {
                        entry.live_yaml = Some(REDACTED_MARKER.to_owned());
                    }
                    drift.redacted_secret_count = drift.redacted_secret_count.saturating_add(1);
                    redaction.redacted_text_matches =
                        redaction.redacted_text_matches.saturating_add(1);
                } else {
                    entry.local_yaml = redact_yaml_and_text_counting(
                        &entry.local_yaml,
                        &mut redaction.redacted_text_matches,
                    );
                    if let Some(ref mut live_yaml) = entry.live_yaml {
                        *live_yaml = redact_yaml_and_text_counting(
                            live_yaml,
                            &mut redaction.redacted_text_matches,
                        );
                    }
                }
                entry.summary =
                    redact_text_counting(&entry.summary, &mut redaction.redacted_text_matches);
            }
            for warning in &mut drift.warnings {
                *warning = redact_text_counting(warning, &mut redaction.redacted_text_matches);
            }
            drift
        })
        .collect()
}

fn collect_and_redact_pod_triage(
    snapshot: &ClusterSnapshot,
    redacted_count: &mut usize,
) -> Vec<PodTriageCard> {
    let mut events: Vec<&ResourceRecord> = Vec::new();
    let mut pods: Vec<&ResourceRecord> = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            if rec.key.kind.kind.eq_ignore_ascii_case("Event") {
                events.push(rec);
            } else if rec.key.kind.kind.eq_ignore_ascii_case("Pod")
                && rec.health != clustivo_types::HealthLevel::Healthy
                && !rec.status_phase.eq_ignore_ascii_case("Succeeded")
                && !rec.status_phase.eq_ignore_ascii_case("Completed")
            {
                pods.push(rec);
            }
        }
    }
    pods.sort_by(|a, b| {
        a.key
            .namespace
            .cmp(&b.key.namespace)
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    let mut cards = Vec::new();
    for pod in pods.into_iter().take(MAX_CASE_POD_TRIAGE_CARDS) {
        if let Some(mut card) = triage_pod_with_events(pod, &events) {
            card.headline = redact_text_counting(&card.headline, redacted_count);
            card.explanation = redact_text_counting(&card.explanation, redacted_count);
            for act in &mut card.suggested_actions {
                *act = redact_text_counting(act, redacted_count);
            }
            cards.push(card);
        }
    }
    cards
}

fn collect_node_summaries(
    snapshot: &ClusterSnapshot,
    redacted_count: &mut usize,
) -> Vec<CaseNodeTriageSummary> {
    let mut nodes: Vec<&ResourceRecord> = snapshot
        .resources_by_kind
        .values()
        .flat_map(|records| records.iter())
        .filter(|rec| rec.key.kind.kind.eq_ignore_ascii_case("Node"))
        .collect();
    nodes.sort_by(|a, b| a.key.name.cmp(&b.key.name));

    nodes
        .into_iter()
        .map(|node| {
            let kubelet_version = node
                .summary_json
                .as_ref()
                .and_then(|j| j.pointer("/status/nodeInfo/kubeletVersion"))
                .and_then(Value::as_str)
                .map(|s| redact_text_counting(s, redacted_count));
            let conditions = node
                .summary_json
                .as_ref()
                .and_then(|j| j.pointer("/status/conditions"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| {
                            let ctype = c.get("type").and_then(Value::as_str)?;
                            let status = c.get("status").and_then(Value::as_str).unwrap_or("?");
                            let raw = format!("{ctype}={status}");
                            Some(redact_text_counting(&raw, redacted_count))
                        })
                        .collect()
                })
                .unwrap_or_default();
            CaseNodeTriageSummary {
                node_name: node.key.name.clone(),
                status: redact_text_counting(&node.status_phase, redacted_count),
                health: node.health,
                conditions,
                kubelet_version,
                cpu_usage_m: node.cpu_usage_m,
                mem_usage_bytes: node.mem_usage_bytes,
            }
        })
        .collect()
}

fn redact_sanitizer_report(report: &mut SanitizerReport, redacted_count: &mut usize) {
    for finding in &mut report.findings {
        finding.message = redact_text_counting(&finding.message, redacted_count);
        finding.remediation = redact_text_counting(&finding.remediation, redacted_count);
    }
}

fn sanitize_log_excerpts(
    excerpts: &[CaseRedactedLogExcerpt],
    redacted_count: &mut usize,
) -> Vec<CaseRedactedLogExcerpt> {
    let mut out = Vec::new();
    let mut total_lines = 0_usize;
    for excerpt in excerpts.iter().take(MAX_CASE_LOG_EXCERPTS) {
        if total_lines >= MAX_CASE_TOTAL_LOG_LINES {
            break;
        }
        let remaining_budget = MAX_CASE_TOTAL_LOG_LINES - total_lines;
        let take_n = MAX_CASE_LOG_LINES_PER_EXCERPT.min(remaining_budget);
        let lines: Vec<String> = excerpt
            .lines
            .iter()
            .take(take_n)
            .map(|line| redact_text_counting(line, redacted_count))
            .collect();
        total_lines = total_lines.saturating_add(lines.len());
        out.push(CaseRedactedLogExcerpt {
            namespace: redact_text_counting(&excerpt.namespace, redacted_count),
            pod_name: redact_text_counting(&excerpt.pod_name, redacted_count),
            container_name: redact_text_counting(&excerpt.container_name, redacted_count),
            previous: excerpt.previous,
            lines,
        });
    }
    out
}

fn redact_text_counting(raw: &str, redacted_count: &mut usize) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let cleaned = SafetyGuard::redact_text_secrets(raw);
    if cleaned != raw {
        *redacted_count = redacted_count.saturating_add(count_marker_delta(raw, &cleaned));
    }
    cleaned
}

fn redact_yaml_and_text_counting(raw: &str, redacted_count: &mut usize) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let yaml_clean = SafetyGuard::redact_yaml_secrets(raw);
    let cleaned = SafetyGuard::redact_text_secrets(&yaml_clean);
    if cleaned != raw {
        *redacted_count = redacted_count.saturating_add(count_marker_delta(raw, &cleaned));
    }
    cleaned
}

fn count_marker_delta(before: &str, after: &str) -> usize {
    let before_n = before.matches(REDACTED_MARKER).count();
    let after_n = after.matches(REDACTED_MARKER).count();
    after_n.saturating_sub(before_n).max(1)
}

#[cfg(test)]
mod tests {
    use clustivo_types::{WebhookAuditEntry, WebhookAuditReport};

    use super::*;

    #[test]
    fn redact_webhook_audit_scrubs_policy_summaries() {
        let secret_token = "sk-live-supersecret123456";
        let bearer_token = "my-secret-bearer-token";
        let mut audit = WebhookAuditReport {
            entries: vec![WebhookAuditEntry {
                binding_selector_summary: Some(format!("Authorization: Bearer {bearer_token}")),
                match_conditions_summary: Some(format!(
                    "request.headers['x-api-key'] == '{secret_token}'"
                )),
                validation_actions_summary: Some(format!("Deny token={secret_token}")),
                ..WebhookAuditEntry::default()
            }],
            ..WebhookAuditReport::default()
        };
        let mut count = 0_usize;
        redact_webhook_audit(&mut audit, &mut count);
        let entry = &audit.entries[0];
        assert!(
            !entry
                .binding_selector_summary
                .as_deref()
                .unwrap_or("")
                .contains(bearer_token)
        );
        assert!(
            !entry
                .match_conditions_summary
                .as_deref()
                .unwrap_or("")
                .contains(secret_token)
        );
        assert!(
            !entry
                .validation_actions_summary
                .as_deref()
                .unwrap_or("")
                .contains(secret_token)
        );
        assert!(count >= 3, "expected at least 3 redactions, got {count}");
    }
}

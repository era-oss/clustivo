//! Pure Helm release rendered-manifest extraction and live cluster drift engine (`UPG-1`).
//!
//! Parses a decoded Helm release revision's `manifest_yaml` into individual Kubernetes resource
//! objects, skipping empty/comment-only YAML documents, flattening `kind: List` objects (warning
//! when unprocessable), and redacting `Secret` `data`/`stringData` values to `"[REDACTED]"` before
//! returning or diffing so secret material never leaks into drift reports.

use std::collections::BTreeSet;

use clustivo_types::{
    HelmLiveDriftReport, HelmReleaseDetail, LocalDriftStatus, LocalManifestSourceKind,
};
use serde_json::Value;

use crate::local_drift::{api_group_from_version, compute_local_drift, is_cluster_scoped_kind};

/// Sentinel string substituted for `Secret` `data` and `stringData` values before diffing.
pub const REDACTED_SECRET_VALUE: &str = "[REDACTED]";

/// Maximum recursion depth when flattening nested `kind: List` manifests.
const MAX_LIST_DEPTH: usize = 4;

/// Single rendered Kubernetes resource extracted from a Helm release revision's `manifest_yaml`.
///
/// For `kind: Secret`, `data` and `stringData` leaf values are redacted to
/// [`REDACTED_SECRET_VALUE`] during extraction so Secret values never leak into drift reports.
#[derive(Clone, Debug, PartialEq)]
pub struct HelmManifestObject {
    pub api_version: String,
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub manifest: Value,
    pub is_secret: bool,
    pub secret_values_redacted: bool,
}

/// Result of parsing a Helm release revision's `manifest_yaml` into individual resource objects.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExtractedHelmManifests {
    pub objects: Vec<HelmManifestObject>,
    pub warnings: Vec<String>,
    pub redacted_secret_count: usize,
}

type SecretKey = (String, String, Option<String>, String);

/// Redacts `data` and `stringData` values inside a `kind: Secret` JSON object in place.
///
/// Key names are preserved so added/removed Secret keys still register as drift without exposing
/// secret values. Non-object, non-null `data`/`stringData` payloads are also replaced with
/// [`REDACTED_SECRET_VALUE`] (fail-closed).
///
/// Returns `true` if at least one Secret value was redacted.
#[must_use]
pub fn redact_secret_manifest_values(value: &mut Value) -> bool {
    let Some(root) = value.as_object_mut() else {
        return false;
    };
    let is_secret = root
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("Secret"));
    if !is_secret {
        return false;
    }

    let mut redacted = false;
    for field in ["data", "stringData"] {
        match root.get_mut(field) {
            Some(Value::Object(map)) => {
                for entry_value in map.values_mut() {
                    *entry_value = Value::String(REDACTED_SECRET_VALUE.to_owned());
                    redacted = true;
                }
            }
            Some(other) if !other.is_null() => {
                *other = Value::String(REDACTED_SECRET_VALUE.to_owned());
                redacted = true;
            }
            _ => {}
        }
    }
    redacted
}

/// Parses a Helm release revision's `manifest_yaml` into individual Kubernetes resource manifests.
///
/// - Skips empty and comment-only YAML documents.
/// - Flattens `kind: List` objects recursively up to [`MAX_LIST_DEPTH`], emitting warnings when
///   a `List` is missing a valid `items` array or exceeds the nesting limit.
/// - Warns and skips non-object YAML documents or manifests missing `apiVersion`, `kind`, or
///   `metadata.name`.
/// - Redacts `kind: Secret` `data`/`stringData` values to [`REDACTED_SECRET_VALUE`] before
///   returning.
#[must_use]
pub fn extract_helm_manifest_objects(
    manifest_yaml: &str,
    default_namespace: Option<&str>,
) -> ExtractedHelmManifests {
    let mut out = ExtractedHelmManifests::default();
    if !has_non_comment_yaml_content(manifest_yaml) {
        return out;
    }

    let parsed: Vec<Value> = match serde_saphyr::from_str_multiple(manifest_yaml.trim()) {
        Ok(docs) => docs,
        Err(err) => {
            out.warnings
                .push(format!("Failed to parse Helm release manifest YAML: {err}"));
            return out;
        }
    };

    let normalized_default_ns = default_namespace.filter(|ns| !ns.trim().is_empty());
    let mut flattened = Vec::new();
    for doc in parsed {
        flatten_manifest_value(doc, &mut flattened, &mut out.warnings, 0, "manifest");
    }

    let mut redacted_secret_keys: BTreeSet<SecretKey> = BTreeSet::new();
    for mut doc in flattened {
        let Some(root) = doc.as_object() else {
            out.warnings
                .push("Skipped non-object YAML document in Helm release manifest".to_owned());
            continue;
        };
        let api_version = root
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let kind = root
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let name = doc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();

        if api_version.is_empty() || kind.is_empty() || name.is_empty() {
            out.warnings.push(format!(
                "Skipped manifest missing apiVersion, kind, or metadata.name (apiVersion=`{api_version}`, kind=`{kind}`, name=`{name}`)"
            ));
            continue;
        }

        let explicit_ns = doc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .filter(|ns| !ns.trim().is_empty())
            .map(str::to_owned);
        let namespace = if is_cluster_scoped_kind(&kind) {
            None
        } else {
            explicit_ns.or_else(|| normalized_default_ns.map(str::to_owned))
        };

        let is_secret = kind.eq_ignore_ascii_case("Secret");
        let secret_values_redacted = redact_secret_manifest_values(&mut doc);
        if secret_values_redacted {
            redacted_secret_keys.insert((
                api_group_from_version(&api_version),
                kind.to_ascii_lowercase(),
                namespace.clone(),
                name.clone(),
            ));
        }

        out.objects.push(HelmManifestObject {
            api_version,
            kind,
            namespace,
            name,
            manifest: doc,
            is_secret,
            secret_values_redacted,
        });
    }

    out.redacted_secret_count = redacted_secret_keys.len();
    out
}

/// Computes drift between a decoded Helm release revision's rendered manifest YAML and live
/// Kubernetes resource JSON objects fetched from the cluster.
///
/// - Parses `release.manifest_yaml` via [`extract_helm_manifest_objects`], skipping
///   empty/comment-only documents and flattening `kind: List` objects.
/// - Redacts `Secret` `data`/`stringData` values on **both** rendered and live JSON objects before
///   diffing, preserving key names so added/removed Secret keys still register as drifted.
/// - Reuses [`crate::local_drift::compute_local_drift`] (with `include_cluster_only = false`) to
///   strip volatile runtime fields and format canonical unified diffs.
#[must_use]
pub fn compute_helm_live_drift(
    release: &HelmReleaseDetail,
    live_objects: &[Value],
    checked_at_epoch_ms: i64,
) -> HelmLiveDriftReport {
    let default_ns = Some(release.summary.namespace.as_str()).filter(|ns| !ns.trim().is_empty());
    let extracted = extract_helm_manifest_objects(&release.manifest_yaml, default_ns);

    let mut warnings = extracted.warnings;
    let mut local_docs: Vec<(String, String)> = Vec::with_capacity(extracted.objects.len());
    let mut local_secret_keys: BTreeSet<SecretKey> = BTreeSet::new();
    let mut redacted_secret_keys: BTreeSet<SecretKey> = BTreeSet::new();

    for obj in &extracted.objects {
        let key = (
            api_group_from_version(&obj.api_version),
            obj.kind.to_ascii_lowercase(),
            obj.namespace.clone(),
            obj.name.clone(),
        );
        if obj.is_secret {
            local_secret_keys.insert(key.clone());
        }
        if obj.secret_values_redacted {
            redacted_secret_keys.insert(key);
        }

        let source_label = format!(
            "release/{}/rev-{}/{}/{}",
            release.summary.name, release.summary.revision, obj.kind, obj.name
        );
        let yaml = serde_saphyr::to_string(&obj.manifest)
            .unwrap_or_else(|_| serde_json::to_string_pretty(&obj.manifest).unwrap_or_default());
        local_docs.push((source_label, yaml));
    }

    let mut sanitized_live: Vec<Value> = Vec::with_capacity(live_objects.len());
    for raw_live in live_objects {
        let mut expanded = Vec::new();
        flatten_manifest_value(raw_live.clone(), &mut expanded, &mut warnings, 0, "live");
        for mut live_doc in expanded {
            if !live_doc.is_object() {
                warnings.push("Skipped non-object live Kubernetes resource JSON".to_owned());
                continue;
            }
            let was_redacted = redact_secret_manifest_values(&mut live_doc);
            if was_redacted {
                let api_version = live_doc
                    .get("apiVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let kind = live_doc.get("kind").and_then(Value::as_str).unwrap_or("");
                let name = live_doc
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let explicit_ns = live_doc
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .filter(|ns| !ns.trim().is_empty())
                    .map(str::to_owned);
                let live_key = (
                    api_group_from_version(api_version),
                    kind.to_ascii_lowercase(),
                    explicit_ns.clone(),
                    name.to_owned(),
                );
                let live_key_with_default = (
                    api_group_from_version(api_version),
                    kind.to_ascii_lowercase(),
                    explicit_ns.or_else(|| default_ns.map(str::to_owned)),
                    name.to_owned(),
                );
                if local_secret_keys.contains(&live_key) {
                    redacted_secret_keys.insert(live_key);
                } else if local_secret_keys.contains(&live_key_with_default) {
                    redacted_secret_keys.insert(live_key_with_default);
                }
            }
            sanitized_live.push(live_doc);
        }
    }

    let entries = compute_local_drift(
        LocalManifestSourceKind::HelmChart,
        &local_docs,
        &sanitized_live,
        default_ns,
        false,
    );

    let mut in_sync_count = 0usize;
    let mut drifted_count = 0usize;
    let mut missing_in_cluster_count = 0usize;

    for entry in &entries {
        match entry.status {
            LocalDriftStatus::InSync => in_sync_count += 1,
            LocalDriftStatus::Drifted => drifted_count += 1,
            LocalDriftStatus::LocalOnly => missing_in_cluster_count += 1,
            LocalDriftStatus::ClusterOnly | LocalDriftStatus::ParseError => {}
        }
    }

    HelmLiveDriftReport {
        cluster_id: release.summary.cluster_id.clone(),
        namespace: release.summary.namespace.clone(),
        release_name: release.summary.name.clone(),
        revision: release.summary.revision,
        entries,
        in_sync_count,
        drifted_count,
        missing_in_cluster_count,
        redacted_secret_count: redacted_secret_keys.len(),
        warnings,
        checked_at_epoch_ms,
    }
}

fn has_non_comment_yaml_content(yaml: &str) -> bool {
    yaml.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed != "---" && trimmed != "..."
    })
}

fn flatten_manifest_value(
    value: Value,
    out: &mut Vec<Value>,
    warnings: &mut Vec<String>,
    depth: usize,
    source_label: &str,
) {
    if value.is_null() {
        return;
    }

    let is_list = value
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("List"));
    if !is_list {
        out.push(value);
        return;
    }

    if depth >= MAX_LIST_DEPTH {
        warnings.push(format!(
            "Skipped nested `kind: List` in {source_label} exceeding max depth {MAX_LIST_DEPTH}"
        ));
        return;
    }

    match value.get("items") {
        Some(Value::Array(items)) => {
            for item in items {
                flatten_manifest_value(item.clone(), out, warnings, depth + 1, source_label);
            }
        }
        _ => {
            warnings.push(format!(
                "Skipped unprocessable `kind: List` in {source_label}: missing or non-array `items`"
            ));
        }
    }
}

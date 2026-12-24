//! Pure-Rust Point-in-Time Cluster Config Snapshot Structural Diff (`F-11.9`).
//!
//! Compares two saved [`ClusterSnapshot`]s, stripping volatile Kubernetes runtime fields
//! (`metadata.resourceVersion`, `metadata.uid`, `metadata.generation`, `metadata.creationTimestamp`,
//! `metadata.managedFields`, `metadata.selfLink`, and `status`) and redacting Secret payloads,
//! emitting deterministic `Added`, `Removed`, and `Modified` drift entries with canonical YAML.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, ConfigSnapshotDiff, ConfigSnapshotDiffEntry, ConfigSnapshotMeta,
    ResourceRecord, SnapshotChangeKind,
};
use serde_json::{Map, Value};

use crate::helpers::all_resources;
use crate::sweep::synthesize_record_json;

/// Volatile `metadata.*` keys stripped before structural configuration comparison.
const VOLATILE_METADATA_FIELDS: &[&str] = &[
    "resourceVersion",
    "uid",
    "generation",
    "creationTimestamp",
    "managedFields",
    "selfLink",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
];

/// Volatile annotation keys stripped before structural configuration comparison.
const VOLATILE_ANNOTATIONS: &[&str] = &[
    "deployment.kubernetes.io/revision",
    "control-plane.alpha.kubernetes.io/leader",
    "autoscaling.alpha.kubernetes.io/current-metrics",
    "kubectl.kubernetes.io/last-applied-configuration",
];

/// Compares two point-in-time [`ClusterSnapshot`]s and produces a structural [`ConfigSnapshotDiff`].
#[must_use]
pub fn diff_cluster_snapshots(
    left_meta: ConfigSnapshotMeta,
    left: &ClusterSnapshot,
    right_meta: ConfigSnapshotMeta,
    right: &ClusterSnapshot,
) -> ConfigSnapshotDiff {
    let left_map = index_canonical_resources(left);
    let right_map = index_canonical_resources(right);

    let mut all_keys: BTreeSet<&String> = BTreeSet::new();
    all_keys.extend(left_map.keys());
    all_keys.extend(right_map.keys());

    let mut entries = Vec::new();

    for key in all_keys {
        match (left_map.get(key), right_map.get(key)) {
            (None, Some((rec, norm_right))) => {
                entries.push(ConfigSnapshotDiffEntry {
                    object_ref: key.clone(),
                    kind: rec.key.kind.kind.clone(),
                    namespace: rec.key.namespace.clone(),
                    change: SnapshotChangeKind::Added,
                    left_yaml: None,
                    right_yaml: Some(render_canonical_yaml(norm_right)),
                });
            }
            (Some((rec, norm_left)), None) => {
                entries.push(ConfigSnapshotDiffEntry {
                    object_ref: key.clone(),
                    kind: rec.key.kind.kind.clone(),
                    namespace: rec.key.namespace.clone(),
                    change: SnapshotChangeKind::Removed,
                    left_yaml: Some(render_canonical_yaml(norm_left)),
                    right_yaml: None,
                });
            }
            (Some((_, norm_left)), Some((rec_r, norm_right))) => {
                if norm_left != norm_right {
                    entries.push(ConfigSnapshotDiffEntry {
                        object_ref: key.clone(),
                        kind: rec_r.key.kind.kind.clone(),
                        namespace: rec_r.key.namespace.clone(),
                        change: SnapshotChangeKind::Modified,
                        left_yaml: Some(render_canonical_yaml(norm_left)),
                        right_yaml: Some(render_canonical_yaml(norm_right)),
                    });
                }
            }
            (None, None) => {}
        }
    }

    ConfigSnapshotDiff {
        left: left_meta,
        right: right_meta,
        entries,
    }
}

const MAX_DIFF_DEPTH: usize = 64;
const MAX_DIFF_DEPTH_SENTINEL: &str = "<clustivo:max-depth-exceeded>";

/// Strips volatile Kubernetes runtime fields (`status`, `metadata.uid`, `resourceVersion`,
/// `managedFields`, `generation`, `creationTimestamp`, etc.) and redacts Secret values so
/// structural config diffs contain zero noise and never leak credentials.
#[must_use]
pub fn strip_volatile_json(value: &Value, is_secret: bool) -> Value {
    strip_volatile_inner(value, is_secret, 0)
}

fn strip_volatile_inner(value: &Value, is_secret: bool, depth: usize) -> Value {
    if depth >= MAX_DIFF_DEPTH {
        return Value::String(MAX_DIFF_DEPTH_SENTINEL.to_owned());
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if depth == 0 && k == "status" {
                    continue;
                }
                if depth == 0 && k == "metadata" {
                    if let Value::Object(meta) = v {
                        let mut meta_out = Map::new();
                        for (mk, mv) in meta {
                            if VOLATILE_METADATA_FIELDS.contains(&mk.as_str()) {
                                continue;
                            }
                            if mk == "annotations" {
                                if let Value::Object(anns) = mv {
                                    let mut anns_out = Map::new();
                                    for (ak, av) in anns {
                                        if !VOLATILE_ANNOTATIONS.contains(&ak.as_str()) {
                                            anns_out.insert(
                                                ak.clone(),
                                                canonicalize_value_bounded(av, depth + 3),
                                            );
                                        }
                                    }
                                    if !anns_out.is_empty() {
                                        meta_out.insert(mk.clone(), Value::Object(anns_out));
                                    }
                                }
                                continue;
                            }
                            if mk == "labels"
                                && let Value::Object(lbls) = mv
                                && lbls.is_empty()
                            {
                                continue;
                            }
                            meta_out.insert(mk.clone(), canonicalize_value_bounded(mv, depth + 2));
                        }
                        out.insert(k.clone(), Value::Object(meta_out));
                    } else {
                        out.insert(k.clone(), canonicalize_value_bounded(v, depth + 1));
                    }
                    continue;
                }
                if depth == 0 && is_secret && (k == "data" || k == "stringData") {
                    if let Value::Object(sec_map) = v {
                        let mut redacted = Map::new();
                        for sk in sec_map.keys() {
                            redacted.insert(sk.clone(), Value::String("<redacted>".to_owned()));
                        }
                        out.insert(k.clone(), Value::Object(redacted));
                    } else {
                        out.insert(k.clone(), canonicalize_value_bounded(v, depth + 1));
                    }
                    continue;
                }
                out.insert(k.clone(), canonicalize_value_bounded(v, depth + 1));
            }
            Value::Object(out)
        }
        other => canonicalize_value_bounded(other, depth),
    }
}

/// Deterministic pure-Rust YAML renderer for normalized JSON objects (sorted keys, clean indentation).
#[must_use]
pub fn render_canonical_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn index_canonical_resources(
    snapshot: &ClusterSnapshot,
) -> BTreeMap<String, (&ResourceRecord, Value)> {
    let mut out = BTreeMap::new();
    for rec in all_resources(snapshot) {
        // Skip ephemeral Kubernetes Events from config diffs
        if rec.key.kind.kind == "Event" {
            continue;
        }
        let ns = rec.key.namespace.as_deref().unwrap_or("_cluster");
        let canonical_ref = if rec.key.kind.group.is_empty() {
            format!("{}/{}/{}", rec.key.kind.kind, ns, rec.key.name)
        } else {
            format!(
                "{}.{}/{}/{}",
                rec.key.kind.kind, rec.key.kind.group, ns, rec.key.name
            )
        };
        // Only build and normalize a full JSON view once per record (avoiding 3x deep clones).
        let is_secret = rec.key.kind.kind == "Secret";
        let normalized = if let Some(ref summary) = rec.summary_json {
            let mut val = strip_volatile_inner(summary, is_secret, 0);
            if let Value::Object(ref mut root) = val {
                root.entry("apiVersion")
                    .or_insert_with(|| Value::String(rec.key.kind.api_version()));
                root.entry("kind")
                    .or_insert_with(|| Value::String(rec.key.kind.kind.clone()));
                let meta_val = root
                    .entry("metadata")
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(meta) = meta_val {
                    meta.entry("name")
                        .or_insert_with(|| Value::String(rec.key.name.clone()));
                    if let Some(ref ns) = rec.key.namespace {
                        meta.entry("namespace")
                            .or_insert_with(|| Value::String(ns.clone()));
                    }
                    if !rec.labels.is_empty() {
                        meta.entry("labels").or_insert_with(|| {
                            Value::Object(
                                rec.labels
                                    .iter()
                                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                                    .collect(),
                            )
                        });
                    }
                    if !rec.annotations.is_empty() {
                        let filtered_anns: Map<String, Value> = rec
                            .annotations
                            .iter()
                            .filter(|(k, _)| !VOLATILE_ANNOTATIONS.contains(&k.as_str()))
                            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                            .collect();
                        if !filtered_anns.is_empty() {
                            meta.entry("annotations")
                                .or_insert_with(|| Value::Object(filtered_anns));
                        }
                    }
                }
            }
            val
        } else {
            let raw = synthesize_record_json(rec);
            strip_volatile_inner(&raw, is_secret, 0)
        };
        out.insert(canonical_ref, (rec, normalized));
    }
    out
}

fn canonicalize_value_bounded(v: &Value, depth: usize) -> Value {
    if depth >= MAX_DIFF_DEPTH {
        return Value::String(MAX_DIFF_DEPTH_SENTINEL.to_owned());
    }
    match v {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, &Value> = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k, val);
            }
            let mut new_map = Map::new();
            for (k, val) in sorted {
                new_map.insert(k.clone(), canonicalize_value_bounded(val, depth + 1));
            }
            Value::Object(new_map)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| canonicalize_value_bounded(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    write_yaml_value_bounded(value, indent, out, 0);
}

fn write_yaml_value_bounded(value: &Value, indent: usize, out: &mut String, depth: usize) {
    if depth >= MAX_DIFF_DEPTH {
        out.push_str("\"…\"");
        return;
    }
    let pad = " ".repeat(indent);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&yaml_scalar_str(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                    out.push_str(&pad);
                }
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_object_inline_first(map, indent + 2, out, depth + 1);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str("-\n");
                        out.push_str(&" ".repeat(indent + 2));
                        write_yaml_value_bounded(item, indent + 2, out, depth + 1);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value_bounded(item, indent + 2, out, depth + 1);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                    out.push_str(&pad);
                }
                out.push_str(&yaml_key(k));
                out.push(':');
                match v {
                    Value::Object(inner) if !inner.is_empty() => {
                        out.push('\n');
                        out.push_str(&" ".repeat(indent + 2));
                        write_yaml_value_bounded(v, indent + 2, out, depth + 1);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push('\n');
                        out.push_str(&" ".repeat(indent + 2));
                        write_yaml_value_bounded(v, indent + 2, out, depth + 1);
                    }
                    _ => {
                        out.push(' ');
                        write_yaml_value_bounded(v, indent + 2, out, depth + 1);
                    }
                }
            }
        }
    }
}

fn write_yaml_object_inline_first(
    map: &Map<String, Value>,
    indent: usize,
    out: &mut String,
    depth: usize,
) {
    if depth >= MAX_DIFF_DEPTH {
        out.push_str("\"…\"");
        return;
    }
    let pad = " ".repeat(indent);
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
            out.push_str(&pad);
        }
        out.push_str(&yaml_key(k));
        out.push(':');
        match v {
            Value::Object(inner) if !inner.is_empty() => {
                out.push('\n');
                out.push_str(&" ".repeat(indent + 2));
                write_yaml_value_bounded(v, indent + 2, out, depth + 1);
            }
            Value::Array(inner) if !inner.is_empty() => {
                out.push('\n');
                out.push_str(&" ".repeat(indent + 2));
                write_yaml_value_bounded(v, indent + 2, out, depth + 1);
            }
            _ => {
                out.push(' ');
                write_yaml_value_bounded(v, indent + 2, out, depth + 1);
            }
        }
    }
}

fn yaml_key(k: &str) -> String {
    if k.is_empty()
        || k.contains([':', ' ', '#', '\n', '\r', '"', '\''])
        || k.starts_with(['-', '?', '*', '&', '!', '[', '{'])
    {
        format!(
            "\"{}\"",
            k.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        )
    } else {
        k.to_owned()
    }
}

fn yaml_scalar_str(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if s.is_empty()
        || matches!(
            lower.as_str(),
            "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
        )
        || s.contains([':', '#', '\n', '\r', '"', '\'', '[', ']', '{', '}', ','])
        || s.starts_with([' ', '-', '?', '*', '&', '!'])
        || s.ends_with(' ')
        || s.parse::<f64>().is_ok()
    {
        format!(
            "\"{}\"",
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        )
    } else {
        s.to_owned()
    }
}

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

/// High-level semantic summary of a [`ConfigSnapshotDiff`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotDiffSummary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub high_risk_count: usize,
    pub semantic_tags: BTreeSet<String>,
}

/// Classifies semantic impact tags for a single diff entry (`image`, `replicas`, `resources`,
/// `env`, `rbac`, `netpol`, `secret`, `probes`, `security-context`, `ingress-route`).
#[must_use]
pub fn classify_diff_entry_tags(entry: &ConfigSnapshotDiffEntry) -> Vec<&'static str> {
    let mut tags = BTreeSet::new();
    let kind_lower = entry.kind.to_ascii_lowercase();
    if matches!(
        kind_lower.as_str(),
        "role" | "clusterrole" | "rolebinding" | "clusterrolebinding" | "serviceaccount"
    ) {
        tags.insert("rbac");
    } else if kind_lower.contains("networkpolicy") {
        tags.insert("netpol");
    } else if kind_lower == "secret" {
        tags.insert("secret");
    } else if matches!(
        kind_lower.as_str(),
        "ingress" | "httproute" | "gateway" | "grpcroute" | "tcproute" | "tlsroute"
    ) {
        tags.insert("ingress-route");
    }

    // Single-pass extraction of semantic YAML subtrees per side (avoids 22x rescans and
    // per-line `format!` allocations; breaks cleanly on `indent <= effective_base` so sibling
    // keys of `- key:` list items are never swallowed into the previous block).
    const HEADERS: &[(&str, &str)] = &[
        ("image:", "image"),
        ("replicas:", "replicas"),
        ("cpu:", "resources"),
        ("memory:", "resources"),
        ("env:", "env"),
        ("envFrom:", "env"),
        ("livenessProbe:", "probes"),
        ("readinessProbe:", "probes"),
        ("startupProbe:", "probes"),
        ("securityContext:", "security-context"),
        ("privileged:", "security-context"),
    ];
    let extract_all_blocks = |yaml: &str| -> BTreeMap<&'static str, Vec<String>> {
        let mut by_tag: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        if yaml.is_empty() {
            return by_tag;
        }
        let lines: Vec<&str> = yaml.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let trimmed = lines[i].trim_start();
            let base_indent = lines[i].len() - trimmed.len();
            let (is_list_item, candidate) = match trimmed.strip_prefix("- ") {
                Some(rest) => (true, rest),
                None => (false, trimmed),
            };
            let matched = HEADERS.iter().find(|(header, _)| {
                candidate == *header
                    || candidate
                        .strip_prefix(*header)
                        .is_some_and(|rest| rest.starts_with(' '))
            });
            if let Some(&(_, tag)) = matched {
                let effective_base = if is_list_item {
                    base_indent + 2
                } else {
                    base_indent
                };
                let mut block = String::from(candidate);
                let mut j = i + 1;
                while j < lines.len() {
                    let lt = lines[j].trim_start();
                    if lt.is_empty() {
                        j += 1;
                        continue;
                    }
                    let indent = lines[j].len() - lt.len();
                    if indent <= effective_base {
                        break;
                    }
                    block.push('\n');
                    block.push_str(lines[j]);
                    j += 1;
                }
                by_tag.entry(tag).or_default().push(block);
            }
            i += 1;
        }
        for blocks in by_tag.values_mut() {
            blocks.sort();
        }
        by_tag
    };

    let left_yaml = entry.left_yaml.as_deref().unwrap_or("");
    let right_yaml = entry.right_yaml.as_deref().unwrap_or("");
    if !left_yaml.is_empty() || !right_yaml.is_empty() {
        let left_blocks = extract_all_blocks(left_yaml);
        let right_blocks = extract_all_blocks(right_yaml);
        for &tag in [
            "image",
            "replicas",
            "resources",
            "env",
            "probes",
            "security-context",
        ]
        .iter()
        {
            if left_blocks.get(tag) != right_blocks.get(tag) {
                tags.insert(tag);
            }
        }
    }
    tags.into_iter().collect()
}

/// Computes counts, semantic impact tags, and high-risk entry count for a [`ConfigSnapshotDiff`].
#[must_use]
pub fn summarize_snapshot_diff(diff: &ConfigSnapshotDiff) -> SnapshotDiffSummary {
    let mut summary = SnapshotDiffSummary::default();
    for entry in &diff.entries {
        match entry.change {
            SnapshotChangeKind::Added => summary.added += 1,
            SnapshotChangeKind::Removed => summary.removed += 1,
            SnapshotChangeKind::Modified => summary.modified += 1,
        }
        let tags = classify_diff_entry_tags(entry);
        let is_high_risk = entry.change == SnapshotChangeKind::Removed
            || tags
                .iter()
                .any(|t| matches!(*t, "rbac" | "netpol" | "secret" | "security-context"));
        if is_high_risk {
            summary.high_risk_count += 1;
        }
        for t in tags {
            summary.semantic_tags.insert(t.to_owned());
        }
    }
    summary
}

/// Renders a concise Markdown report summarizing changes, risk level, and semantic tags.
#[must_use]
pub fn format_snapshot_diff_markdown(diff: &ConfigSnapshotDiff) -> String {
    let s = summarize_snapshot_diff(diff);
    let risk = if s.high_risk_count > 0 {
        "HIGH"
    } else if s.modified > 0 || s.added > 0 {
        "MEDIUM"
    } else {
        "NONE"
    };
    let tags = if s.semantic_tags.is_empty() {
        "none".to_owned()
    } else {
        s.semantic_tags.into_iter().collect::<Vec<_>>().join(", ")
    };
    let mut out = format!(
        "## Snapshot Diff Summary\n- Added: {}\n- Modified: {}\n- Removed: {}\n- High-risk entries: {} (Risk: {})\n- Semantic tags: {}\n",
        s.added, s.modified, s.removed, s.high_risk_count, risk, tags
    );
    for entry in &diff.entries {
        let etags = classify_diff_entry_tags(entry);
        let tag_str = if etags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", etags.join(", "))
        };
        out.push_str(&format!(
            "- {:?} `{}`{tag_str}\n",
            entry.change, entry.object_ref
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_diff_classifies_semantic_tags_and_risk_summary() {
        let diff = ConfigSnapshotDiff {
            left: ConfigSnapshotMeta::default(),
            right: ConfigSnapshotMeta::default(),
            entries: vec![
                ConfigSnapshotDiffEntry {
                    object_ref: "Deployment/prod/api".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some("prod".to_owned()),
                    change: SnapshotChangeKind::Modified,
                    left_yaml: Some("spec:\n  replicas: 2\n  image: api:v1\n".to_owned()),
                    right_yaml: Some("spec:\n  replicas: 5\n  image: api:v2\n".to_owned()),
                },
                ConfigSnapshotDiffEntry {
                    object_ref: "ClusterRoleBinding/admin".to_owned(),
                    kind: "ClusterRoleBinding".to_owned(),
                    namespace: None,
                    change: SnapshotChangeKind::Added,
                    left_yaml: None,
                    right_yaml: Some("kind: ClusterRoleBinding\n".to_owned()),
                },
            ],
        };

        let summary = summarize_snapshot_diff(&diff);
        assert_eq!(summary.added, 1);
        assert_eq!(summary.modified, 1);
        assert_eq!(summary.high_risk_count, 1);
        assert!(summary.semantic_tags.contains("image"));
        assert!(summary.semantic_tags.contains("replicas"));
        assert!(summary.semantic_tags.contains("rbac"));

        let md = format_snapshot_diff_markdown(&diff);
        assert!(md.contains("Risk: HIGH"));
        assert!(md.contains("ClusterRoleBinding/admin"));
    }

    #[test]
    fn snapshot_diff_detects_nested_env_probe_and_security_context_block_edits() {
        let diff = ConfigSnapshotDiff {
            left: ConfigSnapshotMeta::default(),
            right: ConfigSnapshotMeta::default(),
            entries: vec![ConfigSnapshotDiffEntry {
                object_ref: "Deployment/prod/api".to_owned(),
                kind: "Deployment".to_owned(),
                namespace: Some("prod".to_owned()),
                change: SnapshotChangeKind::Modified,
                left_yaml: Some(
                    "spec:\n  securityContext:\n    runAsNonRoot: true\n  env:\n    - name: MODE\n      value: prod\n  readinessProbe:\n    initialDelaySeconds: 5\n"
                        .to_owned(),
                ),
                right_yaml: Some(
                    "spec:\n  securityContext:\n    runAsNonRoot: false\n  env:\n    - name: MODE\n      value: debug\n  readinessProbe:\n    initialDelaySeconds: 30\n"
                        .to_owned(),
                ),
            }],
        };
        let summary = summarize_snapshot_diff(&diff);
        assert!(summary.semantic_tags.contains("security-context"));
        assert!(summary.semantic_tags.contains("env"));
        assert!(summary.semantic_tags.contains("probes"));
        assert_eq!(summary.high_risk_count, 1);
    }
}

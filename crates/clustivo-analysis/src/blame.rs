//! Pure-Rust Server-Side Apply (`managedFields`) YAML Blame Engine (`F-20.1`).
//!
//! Walks `metadata.managedFields[*].fieldsV1` (`f:`, `k:{...}`, `v:`, `i:`, `.: {}`) alongside
//! deterministic canonical YAML rendering (omitting `metadata.managedFields` itself from displayed
//! lines) to attribute every YAML line to its owning field manager, operation, subresource, and
//! timestamp, while flagging overlapping `Apply` ownership as SSA conflicts.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{FieldManagerSummary, ObjectKey, YamlBlameLine, YamlBlameReport};
use serde_json::{Map, Value};

use crate::helpers::{json_str, parse_rfc3339_epoch_ms};

/// Hard recursion guard preventing stack overflow on pathological JSON inputs.
const MAX_BLAME_DEPTH: usize = 64;

/// Pre-parsed `fieldsV1` node eliminating repeated `format!("f:...")` allocations and repeated
/// `serde_json::from_str` parses of `k:{...}` / `v:...` keys for every rendered YAML line.
#[derive(Clone, Debug)]
struct ParsedFieldsV1 {
    has_dot: bool,
    is_empty: bool,
    fields: BTreeMap<String, ParsedFieldsV1>,
    assoc_keys: Vec<(Map<String, Value>, ParsedFieldsV1)>,
    set_values: Vec<(Value, ParsedFieldsV1)>,
    indices: BTreeMap<usize, ParsedFieldsV1>,
}

impl ParsedFieldsV1 {
    fn from_map(node: &Map<String, Value>, depth: usize) -> Self {
        if depth >= MAX_BLAME_DEPTH || node.is_empty() {
            return Self {
                has_dot: false,
                is_empty: node.is_empty(),
                fields: BTreeMap::new(),
                assoc_keys: Vec::new(),
                set_values: Vec::new(),
                indices: BTreeMap::new(),
            };
        }
        let mut has_dot = false;
        let mut fields = BTreeMap::new();
        let mut assoc_keys = Vec::new();
        let mut set_values = Vec::new();
        let mut indices = BTreeMap::new();

        for (k, v) in node {
            if k == "." {
                has_dot = true;
                continue;
            }
            let Some(child_map) = v.as_object() else {
                continue;
            };
            let child = Self::from_map(child_map, depth + 1);
            if let Some(field_name) = k.strip_prefix("f:") {
                fields.insert(field_name.to_owned(), child);
            } else if let Some(key_json_str) = k.strip_prefix("k:") {
                if let Ok(Value::Object(key_map)) = serde_json::from_str::<Value>(key_json_str)
                    && !key_map.is_empty()
                {
                    assoc_keys.push((key_map, child));
                }
            } else if let Some(val_json_str) = k.strip_prefix("v:") {
                if let Ok(expected) = serde_json::from_str::<Value>(val_json_str) {
                    set_values.push((expected, child));
                }
            } else if let Some(idx_str) = k.strip_prefix("i:")
                && let Ok(idx) = idx_str.parse::<usize>()
            {
                indices.insert(idx, child);
            }
        }

        Self {
            has_dot,
            is_empty: false,
            fields,
            assoc_keys,
            set_values,
            indices,
        }
    }

    const fn claim_kind(&self) -> ClaimKind {
        if self.is_empty {
            ClaimKind::Leaf
        } else if self.has_dot {
            ClaimKind::ContainerDot
        } else {
            ClaimKind::Ancestor
        }
    }
}

/// Parsed metadata for a single `metadata.managedFields[*]` entry.
#[derive(Clone, Debug)]
struct ManagedFieldEntry {
    manager: String,
    operation: String,
    subresource: Option<String>,
    timestamp_epoch_ms: Option<i64>,
    fields_v1: ParsedFieldsV1,
}

/// Segment of the JSON path currently being rendered into canonical YAML.
#[derive(Clone, Debug)]
enum PathStep<'a> {
    Field(&'a str),
    ArrayElem { index: usize, value: &'a Value },
}

/// Strength of a `fieldsV1` claim at a specific path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ClaimKind {
    /// Entry traverses through this container to own descendant field(s).
    Ancestor = 1,
    /// Entry explicitly marks container existence (`".": {}`) alongside child keys.
    ContainerDot = 2,
    /// Entry directly claims this exact leaf / atomic field (`{}`).
    Leaf = 3,
}

/// Matched manager claim on a rendered YAML line.
#[derive(Clone, Debug)]
struct MatchedClaim<'a> {
    entry: &'a ManagedFieldEntry,
    claim: ClaimKind,
}

/// Computes a line-by-line Server-Side Apply `managedFields` blame report for a Kubernetes object
/// (`F-20.1`).
#[must_use]
pub fn compute_yaml_blame(key: &ObjectKey, raw_object_json: &Value) -> YamlBlameReport {
    let entries = parse_managed_fields(raw_object_json);
    let display_json = strip_managed_fields_and_canonicalize(raw_object_json, 0);

    let mut yaml_lines: Vec<String> = Vec::new();
    let mut line_paths: Vec<Vec<PathStep<'_>>> = Vec::new();
    let mut line_is_leaf: Vec<bool> = Vec::new();

    // Render canonical YAML while capturing the exact path stack for each line.
    let mut stack: Vec<PathStep<'_>> = Vec::new();
    render_value_with_paths(
        &display_json,
        0,
        &mut stack,
        &mut yaml_lines,
        &mut line_paths,
        &mut line_is_leaf,
        0,
    );

    let mut canonical_yaml = yaml_lines.join("\n");
    if !canonical_yaml.is_empty() {
        canonical_yaml.push('\n');
    }

    let mut blame_lines = Vec::with_capacity(yaml_lines.len());
    let mut conflict_paths_set: BTreeSet<String> = BTreeSet::new();
    let mut manager_stats: BTreeMap<(String, String), (u32, Option<i64>)> = BTreeMap::new();

    for (idx, path) in line_paths.iter().enumerate() {
        let line_no = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        let field_path = format_field_path(path);
        let is_leaf = line_is_leaf.get(idx).copied().unwrap_or(false);

        let claims = collect_claims_for_path(&entries, path);
        let conflict = detect_ssa_conflict(&claims, is_leaf);
        if conflict && !field_path.is_empty() {
            conflict_paths_set.insert(field_path.clone());
        }

        let winner = select_primary_claim(&claims);
        let (manager, operation, subresource, timestamp_epoch_ms) = match winner {
            Some(c) => (
                c.entry.manager.clone(),
                c.entry.operation.clone(),
                c.entry.subresource.clone(),
                c.entry.timestamp_epoch_ms,
            ),
            None => (String::new(), String::new(), None, None),
        };

        if !manager.is_empty() {
            let stat = manager_stats
                .entry((manager.clone(), operation.clone()))
                .or_insert((0, None));
            stat.0 = stat.0.saturating_add(1);
            if let Some(ts) = timestamp_epoch_ms {
                stat.1 = Some(stat.1.map_or(ts, |prev| prev.max(ts)));
            }
        }

        blame_lines.push(YamlBlameLine {
            line_no,
            manager,
            operation,
            subresource,
            timestamp_epoch_ms,
            field_path,
            conflict,
        });
    }

    let mut managers: Vec<FieldManagerSummary> = manager_stats
        .into_iter()
        .map(
            |((manager, operation), (line_count, last_updated_epoch_ms))| FieldManagerSummary {
                manager,
                operation,
                line_count,
                last_updated_epoch_ms,
            },
        )
        .collect();

    managers.sort_by(|a, b| {
        b.line_count
            .cmp(&a.line_count)
            .then_with(|| a.manager.cmp(&b.manager))
            .then_with(|| a.operation.cmp(&b.operation))
    });

    YamlBlameReport {
        key: key.clone(),
        canonical_yaml,
        lines: blame_lines,
        managers,
        conflict_paths: conflict_paths_set.into_iter().collect(),
    }
}

fn parse_managed_fields(raw: &Value) -> Vec<ManagedFieldEntry> {
    let Some(arr) = raw
        .get("metadata")
        .and_then(|m| m.get("managedFields"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(fields_v1) = item.get("fieldsV1").and_then(Value::as_object) else {
            continue;
        };
        let manager = item
            .get("manager")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_owned();
        let operation = item
            .get("operation")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("Update")
            .to_owned();
        let subresource = item
            .get("subresource")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let timestamp_epoch_ms = item
            .get("time")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_epoch_ms);

        let fields_v1 = ParsedFieldsV1::from_map(fields_v1, 0);
        out.push(ManagedFieldEntry {
            manager,
            operation,
            subresource,
            timestamp_epoch_ms,
            fields_v1,
        });
    }
    out
}

fn strip_managed_fields_and_canonicalize(value: &Value, depth: usize) -> Value {
    if depth >= MAX_BLAME_DEPTH {
        return Value::Null;
    }
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, &Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, v);
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                if depth == 0 && k == "metadata" {
                    if let Value::Object(meta) = v {
                        let mut meta_sorted: BTreeMap<&String, &Value> = BTreeMap::new();
                        for (mk, mv) in meta {
                            if mk == "managedFields" {
                                continue;
                            }
                            meta_sorted.insert(mk, mv);
                        }
                        let mut meta_out = Map::new();
                        for (mk, mv) in meta_sorted {
                            meta_out.insert(
                                mk.clone(),
                                strip_managed_fields_and_canonicalize(mv, depth + 2),
                            );
                        }
                        out.insert(k.clone(), Value::Object(meta_out));
                    } else {
                        out.insert(
                            k.clone(),
                            strip_managed_fields_and_canonicalize(v, depth + 1),
                        );
                    }
                } else {
                    out.insert(
                        k.clone(),
                        strip_managed_fields_and_canonicalize(v, depth + 1),
                    );
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| strip_managed_fields_and_canonicalize(v, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn render_value_with_paths<'a>(
    value: &'a Value,
    indent: usize,
    stack: &mut Vec<PathStep<'a>>,
    lines: &mut Vec<String>,
    paths: &mut Vec<Vec<PathStep<'a>>>,
    is_leaf_flags: &mut Vec<bool>,
    depth: usize,
) {
    if depth >= MAX_BLAME_DEPTH {
        lines.push(format!("{}\"…\"", " ".repeat(indent)));
        paths.push(stack.clone());
        is_leaf_flags.push(true);
        return;
    }

    let pad = " ".repeat(indent);
    match value {
        Value::Object(map) => {
            if map.is_empty() {
                lines.push(format!("{pad}{{}}"));
                paths.push(stack.clone());
                is_leaf_flags.push(true);
                return;
            }
            for (k, v) in map {
                stack.push(PathStep::Field(k.as_str()));
                let key_str = yaml_key(k);
                match v {
                    Value::Object(inner) if !inner.is_empty() => {
                        lines.push(format!("{pad}{key_str}:"));
                        paths.push(stack.clone());
                        is_leaf_flags.push(false);
                        render_value_with_paths(
                            v,
                            indent + 2,
                            stack,
                            lines,
                            paths,
                            is_leaf_flags,
                            depth + 1,
                        );
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        lines.push(format!("{pad}{key_str}:"));
                        paths.push(stack.clone());
                        is_leaf_flags.push(false);
                        render_value_with_paths(
                            v,
                            indent + 2,
                            stack,
                            lines,
                            paths,
                            is_leaf_flags,
                            depth + 1,
                        );
                    }
                    _ => {
                        lines.push(format!("{pad}{key_str}: {}", format_inline_scalar(v)));
                        paths.push(stack.clone());
                        is_leaf_flags.push(true);
                    }
                }
                stack.pop();
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                lines.push(format!("{pad}[]"));
                paths.push(stack.clone());
                is_leaf_flags.push(true);
                return;
            }
            for (idx, item) in arr.iter().enumerate() {
                stack.push(PathStep::ArrayElem {
                    index: idx,
                    value: item,
                });
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        render_array_object_item(
                            map,
                            indent,
                            stack,
                            lines,
                            paths,
                            is_leaf_flags,
                            depth + 1,
                        );
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        lines.push(format!("{pad}-"));
                        paths.push(stack.clone());
                        is_leaf_flags.push(false);
                        render_value_with_paths(
                            item,
                            indent + 2,
                            stack,
                            lines,
                            paths,
                            is_leaf_flags,
                            depth + 1,
                        );
                    }
                    _ => {
                        lines.push(format!("{pad}- {}", format_inline_scalar(item)));
                        paths.push(stack.clone());
                        is_leaf_flags.push(true);
                    }
                }
                stack.pop();
            }
        }
        _ => {
            lines.push(format!("{pad}{}", format_inline_scalar(value)));
            paths.push(stack.clone());
            is_leaf_flags.push(true);
        }
    }
}

fn render_array_object_item<'a>(
    map: &'a Map<String, Value>,
    indent: usize,
    stack: &mut Vec<PathStep<'a>>,
    lines: &mut Vec<String>,
    paths: &mut Vec<Vec<PathStep<'a>>>,
    is_leaf_flags: &mut Vec<bool>,
    depth: usize,
) {
    let first_prefix = format!("{}- ", " ".repeat(indent));
    let cont_prefix = " ".repeat(indent + 2);

    for (entry_idx, (k, v)) in map.iter().enumerate() {
        let prefix = if entry_idx == 0 {
            first_prefix.as_str()
        } else {
            cont_prefix.as_str()
        };
        stack.push(PathStep::Field(k.as_str()));
        let key_str = yaml_key(k);
        match v {
            Value::Object(inner) if !inner.is_empty() => {
                lines.push(format!("{prefix}{key_str}:"));
                paths.push(stack.clone());
                is_leaf_flags.push(false);
                render_value_with_paths(
                    v,
                    indent + 4,
                    stack,
                    lines,
                    paths,
                    is_leaf_flags,
                    depth + 1,
                );
            }
            Value::Array(inner) if !inner.is_empty() => {
                lines.push(format!("{prefix}{key_str}:"));
                paths.push(stack.clone());
                is_leaf_flags.push(false);
                render_value_with_paths(
                    v,
                    indent + 4,
                    stack,
                    lines,
                    paths,
                    is_leaf_flags,
                    depth + 1,
                );
            }
            _ => {
                lines.push(format!("{prefix}{key_str}: {}", format_inline_scalar(v)));
                paths.push(stack.clone());
                is_leaf_flags.push(true);
            }
        }
        stack.pop();
    }
}

fn collect_claims_for_path<'a>(
    entries: &'a [ManagedFieldEntry],
    path: &[PathStep<'_>],
) -> Vec<MatchedClaim<'a>> {
    let mut claims = Vec::new();
    for entry in entries {
        if let Some(claim) = match_fields_v1(&entry.fields_v1, path, 0) {
            claims.push(MatchedClaim { entry, claim });
        }
    }
    claims
}

/// Evaluates whether a pre-parsed `fieldsV1` tree claims the given JSON path.
fn match_fields_v1(
    node: &ParsedFieldsV1,
    path: &[PathStep<'_>],
    depth: usize,
) -> Option<ClaimKind> {
    if depth >= MAX_BLAME_DEPTH {
        return None;
    }

    if path.is_empty() {
        return Some(node.claim_kind());
    }

    // Empty `{}` at an earlier step in `fieldsV1` means the manager owns this entire subtree
    // atomically (e.g. `"f:command": {}` owns all list items inside `command`).
    if node.is_empty && depth > 0 {
        return Some(ClaimKind::Leaf);
    }

    let (first, rest) = path.split_first()?;
    match first {
        PathStep::Field(field_name) => {
            let child = node.fields.get(*field_name)?;
            if rest.is_empty() {
                Some(child.claim_kind())
            } else if child.is_empty {
                Some(ClaimKind::Leaf)
            } else {
                match_fields_v1(child, rest, depth + 1)
            }
        }
        PathStep::ArrayElem { index, value } => {
            let mut best: Option<ClaimKind> = None;

            if let Some(item_obj) = value.as_object() {
                for (key_map, child) in &node.assoc_keys {
                    let matched = key_map.iter().all(|(k, expected)| {
                        if let Some(actual) = item_obj.get(k) {
                            json_values_equivalent(actual, expected)
                        } else {
                            k == "protocol"
                                && expected
                                    .as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("TCP"))
                        }
                    });
                    if !matched {
                        continue;
                    }
                    let candidate = if rest.is_empty() {
                        Some(child.claim_kind())
                    } else if child.is_empty {
                        Some(ClaimKind::Leaf)
                    } else {
                        match_fields_v1(child, rest, depth + 1)
                    };
                    if let Some(c) = candidate {
                        best = Some(best.map_or(c, |prev| prev.max(c)));
                    }
                }
            }

            for (expected, child) in &node.set_values {
                if !json_values_equivalent(value, expected) {
                    continue;
                }
                let candidate = if rest.is_empty() {
                    Some(child.claim_kind())
                } else if child.is_empty {
                    Some(ClaimKind::Leaf)
                } else {
                    match_fields_v1(child, rest, depth + 1)
                };
                if let Some(c) = candidate {
                    best = Some(best.map_or(c, |prev| prev.max(c)));
                }
            }

            if let Some(child) = node.indices.get(index) {
                let candidate = if rest.is_empty() {
                    Some(child.claim_kind())
                } else if child.is_empty {
                    Some(ClaimKind::Leaf)
                } else {
                    match_fields_v1(child, rest, depth + 1)
                };
                if let Some(c) = candidate {
                    best = Some(best.map_or(c, |prev| prev.max(c)));
                }
            }

            best
        }
    }
}

fn json_values_equivalent(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if na == nb {
                return true;
            }
            match (na.as_i64(), nb.as_i64()) {
                (Some(ia), Some(ib)) => ia == ib,
                _ => match (na.as_f64(), nb.as_f64()) {
                    (Some(fa), Some(fb)) => (fa - fb).abs() < f64::EPSILON,
                    _ => false,
                },
            }
        }
        _ => a == b,
    }
}

/// Returns `true` when `manager` looks like a GitOps / IaC reconciler.
#[must_use]
pub fn is_gitops_manager(manager: &str) -> bool {
    let lower = manager.to_ascii_lowercase();
    lower.contains("argocd")
        || lower.contains("argo-cd")
        || lower.contains("argo-rollouts")
        || lower.contains("flux")
        || lower.contains("kustomize-controller")
        || lower.contains("helm-controller")
        || lower == "helm"
        || lower.contains("crossplane")
}

/// Returns `true` when `manager` looks like an interactive / manual operator tool.
#[must_use]
pub fn is_manual_manager(manager: &str) -> bool {
    let lower = manager.to_ascii_lowercase();
    lower.contains("kubectl")
        || lower.contains("clustivo")
        || lower.contains("k9s")
        || lower.contains("openlens")
        || lower.contains("lens")
        || lower.contains("dashboard")
        || lower.contains("curl")
}

/// Returns sorted distinct manager names participating in conflicted / dual-owner lines.
#[must_use]
pub fn summarize_gitops_drift_managers(report: &YamlBlameReport) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in &report.lines {
        if line.conflict && !line.manager.is_empty() {
            set.insert(line.manager.clone());
        }
    }
    set.into_iter().collect()
}

/// Detects overlapping Server-Side Apply field ownership OR dual-owner GitOps drift:
/// 1. At least one `Apply` manager AND at least one other distinct manager co-owning a leaf field.
/// 2. A GitOps controller AND a manual tool (`kubectl`/`clustivo`/`k9s`/etc.) co-owning a leaf field
///    (even when both use `operation: Update`).
fn detect_ssa_conflict(claims: &[MatchedClaim<'_>], is_leaf: bool) -> bool {
    let mut has_apply_manager = false;
    let mut has_gitops = false;
    let mut has_manual = false;
    let mut leaf_managers: BTreeSet<&str> = BTreeSet::new();
    for c in claims {
        if c.claim == ClaimKind::Leaf || (is_leaf && c.claim == ClaimKind::ContainerDot) {
            if c.entry.operation.eq_ignore_ascii_case("Apply") {
                has_apply_manager = true;
            }
            if is_gitops_manager(&c.entry.manager) {
                has_gitops = true;
            }
            if is_manual_manager(&c.entry.manager) {
                has_manual = true;
            }
            leaf_managers.insert(c.entry.manager.as_str());
        }
    }
    (has_apply_manager || (has_gitops && has_manual)) && leaf_managers.len() > 1
}

/// Picks the deterministic winning manager for a YAML line:
/// 1. Strongest claim (`Leaf` > `ContainerDot` > `Ancestor`)
/// 2. Most recent `timestamp_epoch_ms`
/// 3. `Apply` preferred over `Update` on equal timestamps
/// 4. Lexical `manager` name for determinism
fn select_primary_claim<'a>(claims: &'a [MatchedClaim<'a>]) -> Option<&'a MatchedClaim<'a>> {
    claims.iter().max_by(|a, b| {
        a.claim
            .cmp(&b.claim)
            .then_with(|| a.entry.timestamp_epoch_ms.cmp(&b.entry.timestamp_epoch_ms))
            .then_with(|| {
                let a_apply = a.entry.operation.eq_ignore_ascii_case("Apply");
                let b_apply = b.entry.operation.eq_ignore_ascii_case("Apply");
                a_apply.cmp(&b_apply)
            })
            .then_with(|| b.entry.manager.cmp(&a.entry.manager))
    })
}

fn format_field_path(steps: &[PathStep<'_>]) -> String {
    let mut out = String::new();
    for step in steps {
        match step {
            PathStep::Field(f) => {
                if !out.is_empty() {
                    out.push('.');
                }
                if f.contains(['.', ' ', '/']) {
                    out.push('[');
                    out.push('"');
                    out.push_str(f);
                    out.push('"');
                    out.push(']');
                } else {
                    out.push_str(f);
                }
            }
            PathStep::ArrayElem { index, value } => {
                if let Some(name) = json_str(value, &["name"]) {
                    out.push_str(&format!("[name={name}]"));
                } else if let Some(ty) = json_str(value, &["type"]) {
                    out.push_str(&format!("[type={ty}]"));
                } else if let Some(port) = value.get("containerPort").and_then(Value::as_i64) {
                    out.push_str(&format!("[containerPort={port}]"));
                } else {
                    out.push_str(&format!("[{index}]"));
                }
            }
        }
    }
    out
}

fn format_inline_scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => yaml_scalar_str(s),
        Value::Array(_) => "[]".to_owned(),
        Value::Object(_) => "{}".to_owned(),
    }
}

fn escape_yaml_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                if code <= 0xFF {
                    out.push_str(&format!("\\x{code:02X}"));
                } else {
                    out.push_str(&format!("\\u{code:04X}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_key(k: &str) -> String {
    if k.is_empty()
        || k.chars()
            .any(|c| c.is_control() || matches!(c, ':' | ' ' | '#' | '"' | '\'' | '\t'))
        || k.starts_with(['-', '?', '*', '&', '!', '[', '{'])
    {
        escape_yaml_double_quoted(k)
    } else {
        k.to_owned()
    }
}

fn yaml_scalar_str(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if s.is_empty()
        || matches!(
            lower.as_str(),
            "true"
                | "false"
                | "null"
                | "~"
                | "yes"
                | "no"
                | "y"
                | "n"
                | "on"
                | "off"
                | ".inf"
                | "+.inf"
                | "-.inf"
                | ".nan"
        )
        || s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ':' | '#' | '"' | '\'' | '[' | ']' | '{' | '}' | ',' | '\t'
                )
        })
        || s.starts_with([' ', '-', '?', '*', '&', '!', '|', '>', '%', '@', '`'])
        || s.ends_with(' ')
        || s.parse::<f64>().is_ok()
    {
        escape_yaml_double_quoted(s)
    } else {
        s.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;

    #[test]
    fn blame_detects_gitops_plus_kubectl_dual_owner_drift_on_update() {
        let key = ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                category: ResourceCategory::Custom,
                short_names: Vec::new(),
            },
            namespace: Some("prod".to_owned()),
            name: "api".to_owned(),
            uid: ResourceUid::new("dep-api"),
        };
        let obj = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "api",
                "namespace": "prod",
                "managedFields": [
                    {
                        "manager": "argocd-application-controller",
                        "operation": "Update",
                        "time": "2024-01-01T00:00:00Z",
                        "fieldsV1": { "f:spec": { "f:replicas": {} } }
                    },
                    {
                        "manager": "kubectl-edit",
                        "operation": "Update",
                        "time": "2024-01-01T01:00:00Z",
                        "fieldsV1": { "f:spec": { "f:replicas": {} } }
                    }
                ]
            },
            "spec": { "replicas": 5 }
        });
        let report = compute_yaml_blame(&key, &obj);
        assert!(
            report.conflict_paths.iter().any(|p| p == "spec.replicas"),
            "expected spec.replicas drift in {:?}",
            report.conflict_paths
        );
        let drift_mgrs = summarize_gitops_drift_managers(&report);
        assert!(drift_mgrs.contains(&"kubectl-edit".to_owned()));
    }
}

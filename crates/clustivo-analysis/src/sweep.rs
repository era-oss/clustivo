//! Pure-Rust Exhaustive `:all` Resource Sweep (`F-03.6`), RFC 9535 JSONPath Projection &
//! Export Helper (`F-03.7`), and Event Burst Histogram Bucketing (`F-10.6`).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use clustivo_types::{
    ClusterSnapshot, ColumnFilterExpr, CustomColumnFormatHint, CustomViewColumnDef,
    GlobalSearchHit, GlobalSearchQuery, JsonPathQueryResult, JsonPathQueryRow, ResourceRecord,
    SweepAllFilter, SweepAllResult,
};
use serde_json::{Map, Value, json};

use crate::helpers::{
    all_resources, extract_pod_spec, json_at, json_str, parse_rfc3339_epoch_ms, resources_of_kind,
};

/// Default record ceiling for `:all` exhaustive sweeps when caller does not specify a cap.
pub const DEFAULT_SWEEP_MAX_RECORDS: usize = 50_000;
/// Default maximum hit count for cross-cluster global search (`F-20.8`).
pub const DEFAULT_GLOBAL_SEARCH_LIMIT: usize = 200;

// =========================================================================
// 1. Exhaustive `:all` (`ketall`) Cross-Kind Resource Sweep (F-03.6)
// =========================================================================

/// Evaluates a Kubernetes-style comma-separated label selector (`a=b,c!=d,e,!f`).
#[must_use]
pub fn matches_label_selector_str(selector: &str, labels: &BTreeMap<String, String>) -> bool {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return true;
    }
    for term in trimmed.split(',') {
        let t = term.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once("!=") {
            if labels.get(k.trim()).map(String::as_str) == Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = t.split_once("==") {
            if labels.get(k.trim()).map(String::as_str) != Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = t.split_once('=') {
            if labels.get(k.trim()).map(String::as_str) != Some(v.trim()) {
                return false;
            }
        } else if let Some(key) = t.strip_prefix('!') {
            if labels.contains_key(key.trim()) {
                return false;
            }
        } else if !labels.contains_key(t) {
            return false;
        }
    }
    true
}

enum LabelSelectorTerm<'a> {
    Eq(&'a str, &'a str),
    Neq(&'a str, &'a str),
    Exists(&'a str),
    NotExists(&'a str),
}

fn parse_label_selector_terms(selector: &str) -> Vec<LabelSelectorTerm<'_>> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(',')
        .filter_map(|term| {
            let t = term.trim();
            if t.is_empty() {
                return None;
            }
            if let Some((k, v)) = t.split_once("!=") {
                Some(LabelSelectorTerm::Neq(k.trim(), v.trim()))
            } else if let Some((k, v)) = t.split_once("==") {
                Some(LabelSelectorTerm::Eq(k.trim(), v.trim()))
            } else if let Some((k, v)) = t.split_once('=') {
                Some(LabelSelectorTerm::Eq(k.trim(), v.trim()))
            } else if let Some(key) = t.strip_prefix('!') {
                Some(LabelSelectorTerm::NotExists(key.trim()))
            } else {
                Some(LabelSelectorTerm::Exists(t))
            }
        })
        .collect()
}

fn matches_label_selector_terms(
    terms: &[LabelSelectorTerm<'_>],
    labels: &BTreeMap<String, String>,
) -> bool {
    for term in terms {
        match *term {
            LabelSelectorTerm::Neq(k, v) => {
                if labels.get(k).map(String::as_str) == Some(v) {
                    return false;
                }
            }
            LabelSelectorTerm::Eq(k, v) => {
                if labels.get(k).map(String::as_str) != Some(v) {
                    return false;
                }
            }
            LabelSelectorTerm::NotExists(k) => {
                if labels.contains_key(k) {
                    return false;
                }
            }
            LabelSelectorTerm::Exists(k) => {
                if !labels.contains_key(k) {
                    return false;
                }
            }
        }
    }
    true
}

/// Sweeps all resources across one or more [`ClusterSnapshot`]s using [`SweepAllFilter`].
#[must_use]
pub fn sweep_all_resources(
    snapshots: &[&ClusterSnapshot],
    filter: &SweepAllFilter,
    now_epoch_ms: i64,
    max_records: usize,
) -> SweepAllResult {
    let limit = if max_records == 0 {
        DEFAULT_SWEEP_MAX_RECORDS
    } else {
        max_records
    };
    let excluded: HashSet<String> = filter
        .exclude_kinds
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    let cutoff_ms = filter
        .since_seconds
        .filter(|s| *s > 0)
        .map(|s| now_epoch_ms.saturating_sub(s.saturating_mul(1_000)));
    let label_terms: Option<Vec<LabelSelectorTerm<'_>>> = filter
        .label_selector
        .as_deref()
        .map(parse_label_selector_terms)
        .filter(|terms| !terms.is_empty());

    let mut scanned_kinds: HashSet<(&str, &str, &str)> = HashSet::new();
    let mut records: Vec<ResourceRecord> = Vec::new();
    let mut truncated = false;

    for snap in snapshots {
        if !filter.cluster_ids.is_empty()
            && !filter.cluster_ids.iter().any(|c| c == &snap.cluster_id)
        {
            continue;
        }

        for rec in all_resources(snap) {
            scanned_kinds.insert((
                rec.key.kind.group.as_str(),
                rec.key.kind.version.as_str(),
                rec.key.kind.kind.as_str(),
            ));

            if is_kind_excluded(&rec.key.kind, &excluded) {
                continue;
            }
            if let Some(ref ns_filter) = filter.namespace
                && !ns_filter.is_empty()
                && rec.key.namespace.as_deref() != Some(ns_filter.as_str())
            {
                continue;
            }
            if let Some(ref terms) = label_terms
                && !matches_label_selector_terms(terms, &rec.labels)
            {
                continue;
            }
            if let Some(cutoff) = cutoff_ms
                && rec.created_at_epoch_ms < cutoff
            {
                continue;
            }

            if records.len() >= limit {
                truncated = true;
                continue;
            }
            records.push(rec.clone());
        }
    }

    records.sort_by(|a, b| {
        b.created_at_epoch_ms
            .cmp(&a.created_at_epoch_ms)
            .then_with(|| a.key.cluster_id.cmp(&b.key.cluster_id))
            .then_with(|| a.key.kind.kind.cmp(&b.key.kind.kind))
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    SweepAllResult {
        records,
        scanned_kinds: scanned_kinds.len(),
        truncated,
    }
}

fn is_kind_excluded(kind: &clustivo_types::ResourceKindRef, excluded: &HashSet<String>) -> bool {
    if excluded.is_empty() {
        return false;
    }
    excluded.contains(&kind.kind.to_ascii_lowercase())
        || excluded.contains(&kind.plural.to_ascii_lowercase())
        || kind
            .short_names
            .iter()
            .any(|s| excluded.contains(&s.to_ascii_lowercase()))
}

// =========================================================================
// 2. Pure-Rust RFC 9535 JSONPath Engine & Export Helper (F-03.7)
// =========================================================================

/// Error returned when parsing a malformed RFC 9535 JSONPath expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonPathError {
    pub message: String,
    pub position: usize,
}

impl fmt::Display for JsonPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSONPath error at {}: {}", self.position, self.message)
    }
}

impl std::error::Error for JsonPathError {}

#[derive(Clone, Debug, PartialEq)]
enum PathSegment {
    Child(String),
    Index(isize),
    Wildcard,
    Slice {
        start: Option<isize>,
        end: Option<isize>,
        step: isize,
    },
    RecursiveChild(String),
    RecursiveWildcard,
    Filter(FilterExpr),
}

#[derive(Clone, Debug, PartialEq)]
enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Exists(Vec<PathSegment>),
    Compare {
        path: Vec<PathSegment>,
        op: CmpOp,
        literal: FilterLiteral,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq)]
enum FilterLiteral {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

/// Evaluates an RFC 9535 JSONPath expression against a `serde_json::Value`.
///
/// Supports `$`, `.field`, `['field']`/`["field"]`, `[idx]` (including negative indices),
/// `[*]`/`.*`, `[start:end:step]` slices, recursive descent `..field` / `..[*]`,
/// and filter predicates `[?@.key == 'val' && @.count > 0]`.
pub fn eval_jsonpath<'a>(
    root: &'a Value,
    expression: &str,
) -> Result<Vec<&'a Value>, JsonPathError> {
    let segments = parse_jsonpath(expression)?;
    Ok(eval_segments(root, &segments))
}

/// Evaluates an RFC 9535 JSONPath expression across a list of [`ResourceRecord`]s.
pub fn run_jsonpath_query(
    records: &[&ResourceRecord],
    expression: &str,
) -> Result<JsonPathQueryResult, JsonPathError> {
    let segments = parse_jsonpath(expression)?;
    let mut rows = Vec::new();
    let mut matched_count = 0usize;

    for rec in records {
        let doc = synthesize_record_json(rec);
        let hits = eval_segments(&doc, &segments);
        if !hits.is_empty() {
            matched_count += 1;
            let values = hits.into_iter().map(format_json_scalar).collect();
            rows.push(JsonPathQueryRow {
                key: rec.key.clone(),
                values,
            });
        }
    }

    Ok(JsonPathQueryResult {
        expression: expression.trim().to_owned(),
        rows,
        matched_count,
    })
}

/// Exports a [`JsonPathQueryResult`] to RFC 4180 CSV (`cluster,namespace,kind,name,values`).
#[must_use]
pub fn export_jsonpath_csv(result: &JsonPathQueryResult) -> String {
    let mut out = String::from("cluster,namespace,kind,name,value\n");
    for row in &result.rows {
        let cluster = csv_escape(row.key.cluster_id.as_str());
        let ns = csv_escape(row.key.namespace.as_deref().unwrap_or(""));
        let kind = csv_escape(&row.key.kind.kind);
        let name = csv_escape(&row.key.name);
        let joined = csv_escape(&row.values.join("; "));
        out.push_str(&format!("{cluster},{ns},{kind},{name},{joined}\n"));
    }
    out
}

/// Exports a [`JsonPathQueryResult`] to pretty-printed JSON.
#[must_use]
pub fn export_jsonpath_json(result: &JsonPathQueryResult) -> String {
    serde_json::to_string_pretty(result).unwrap_or_else(|_| "{}".to_owned())
}

/// Synthesizes a complete Kubernetes JSON view for a [`ResourceRecord`] so standard metadata/status
/// paths (`.metadata.name`, `.metadata.labels`, `.status.phase`, `.spec.*`) always resolve cleanly.
pub(crate) fn synthesize_record_json(rec: &ResourceRecord) -> Value {
    let mut root = match rec.summary_json.as_deref() {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };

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
        if !rec.key.uid.as_str().is_empty() {
            meta.entry("uid")
                .or_insert_with(|| Value::String(rec.key.uid.as_str().to_owned()));
        }
        if !rec.resource_version.is_empty() {
            meta.entry("resourceVersion")
                .or_insert_with(|| Value::String(rec.resource_version.clone()));
        }
        if !rec.labels.is_empty() {
            let lbls: Map<String, Value> = rec
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            meta.entry("labels").or_insert_with(|| Value::Object(lbls));
        }
        if !rec.annotations.is_empty() {
            let anns: Map<String, Value> = rec
                .annotations
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            meta.entry("annotations")
                .or_insert_with(|| Value::Object(anns));
        }
    }

    let status_val = root
        .entry("status")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(status) = status_val
        && !rec.status_phase.is_empty()
    {
        status
            .entry("phase")
            .or_insert_with(|| Value::String(rec.status_phase.clone()));
    }

    Value::Object(root)
}

fn format_json_scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => v.to_string(),
    }
}

fn csv_escape(s: &str) -> String {
    // Neutralize spreadsheet formula injection (CSV/DDE injection) on leading control/formula chars.
    let neutralized;
    let cell = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        neutralized = format!("'{s}");
        neutralized.as_str()
    } else {
        s
    };
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_owned()
    }
}

const MAX_JSONPATH_DEPTH: usize = 64;
const MAX_JSONPATH_RESULTS: usize = 50_000;

fn eval_segments<'a>(root: &'a Value, segments: &[PathSegment]) -> Vec<&'a Value> {
    eval_segments_bounded(root, segments, 0)
}

fn eval_segments_bounded<'a>(
    root: &'a Value,
    segments: &[PathSegment],
    depth: usize,
) -> Vec<&'a Value> {
    if depth >= MAX_JSONPATH_DEPTH {
        return Vec::new();
    }
    let mut current: Vec<&'a Value> = vec![root];

    for seg in segments {
        let mut next: Vec<&'a Value> = Vec::new();
        for node in current {
            if next.len() >= MAX_JSONPATH_RESULTS {
                break;
            }
            match seg {
                PathSegment::Child(key) => {
                    if let Some(v) = node.get(key.as_str()) {
                        next.push(v);
                    }
                }
                PathSegment::Index(idx) => {
                    if let Some(arr) = node.as_array()
                        && let Some(resolved) = resolve_index(*idx, arr.len())
                        && let Some(v) = arr.get(resolved)
                    {
                        next.push(v);
                    }
                }
                PathSegment::Wildcard => match node {
                    Value::Array(arr) => {
                        let remaining = MAX_JSONPATH_RESULTS.saturating_sub(next.len());
                        next.extend(arr.iter().take(remaining));
                    }
                    Value::Object(map) => {
                        let remaining = MAX_JSONPATH_RESULTS.saturating_sub(next.len());
                        next.extend(map.values().take(remaining));
                    }
                    _ => {}
                },
                PathSegment::Slice { start, end, step } => {
                    if let Some(arr) = node.as_array() {
                        eval_slice(arr, *start, *end, *step, &mut next);
                    }
                }
                PathSegment::RecursiveChild(key) => {
                    collect_recursive_child(node, key, &mut next, depth);
                }
                PathSegment::RecursiveWildcard => {
                    collect_recursive_all(node, &mut next, depth);
                }
                PathSegment::Filter(expr) => match node {
                    Value::Array(arr) => {
                        for item in arr {
                            if next.len() >= MAX_JSONPATH_RESULTS {
                                break;
                            }
                            if eval_filter_bounded(item, expr, depth + 1) {
                                next.push(item);
                            }
                        }
                    }
                    Value::Object(map) => {
                        for item in map.values() {
                            if next.len() >= MAX_JSONPATH_RESULTS {
                                break;
                            }
                            if eval_filter_bounded(item, expr, depth + 1) {
                                next.push(item);
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }

    current
}

fn resolve_index(idx: isize, len: usize) -> Option<usize> {
    if idx >= 0 {
        usize::try_from(idx).ok().filter(|&i| i < len)
    } else {
        let abs = idx.unsigned_abs();
        len.checked_sub(abs)
    }
}

fn eval_slice<'a>(
    arr: &'a [Value],
    start: Option<isize>,
    end: Option<isize>,
    step: isize,
    out: &mut Vec<&'a Value>,
) {
    if step == 0 || arr.is_empty() || out.len() >= MAX_JSONPATH_RESULTS {
        return;
    }
    let len = arr.len() as isize;
    let norm = |idx: isize| {
        if idx < 0 {
            len.saturating_add(idx)
        } else {
            idx
        }
    };

    if step > 0 {
        let s = start.map_or(0, norm).clamp(0, len);
        let e = end.map_or(len, norm).clamp(0, len);
        let mut i = s;
        while i < e && out.len() < MAX_JSONPATH_RESULTS {
            if let Ok(u) = usize::try_from(i)
                && let Some(v) = arr.get(u)
            {
                out.push(v);
            }
            i = match i.checked_add(step) {
                Some(n) => n,
                None => break,
            };
        }
    } else {
        let s = start.map_or(len - 1, norm).clamp(-1, len - 1);
        let e = end.map_or(-1, norm).clamp(-1, len - 1);
        let mut i = s;
        while i > e && out.len() < MAX_JSONPATH_RESULTS {
            if let Ok(u) = usize::try_from(i)
                && let Some(v) = arr.get(u)
            {
                out.push(v);
            }
            i = match i.checked_add(step) {
                Some(n) => n,
                None => break,
            };
        }
    }
}

fn collect_recursive_child<'a>(node: &'a Value, key: &str, out: &mut Vec<&'a Value>, depth: usize) {
    if depth >= MAX_JSONPATH_DEPTH || out.len() >= MAX_JSONPATH_RESULTS {
        return;
    }
    match node {
        Value::Object(map) => {
            if let Some(v) = map.get(key) {
                if out.len() >= MAX_JSONPATH_RESULTS {
                    return;
                }
                out.push(v);
            }
            for v in map.values() {
                if out.len() >= MAX_JSONPATH_RESULTS {
                    return;
                }
                collect_recursive_child(v, key, out, depth + 1);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                if out.len() >= MAX_JSONPATH_RESULTS {
                    return;
                }
                collect_recursive_child(v, key, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn collect_recursive_all<'a>(node: &'a Value, out: &mut Vec<&'a Value>, depth: usize) {
    if depth >= MAX_JSONPATH_DEPTH || out.len() >= MAX_JSONPATH_RESULTS {
        return;
    }
    match node {
        Value::Object(map) => {
            for v in map.values() {
                if out.len() >= MAX_JSONPATH_RESULTS {
                    return;
                }
                out.push(v);
                collect_recursive_all(v, out, depth + 1);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                if out.len() >= MAX_JSONPATH_RESULTS {
                    return;
                }
                out.push(v);
                collect_recursive_all(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn eval_filter_bounded(item: &Value, expr: &FilterExpr, depth: usize) -> bool {
    if depth >= MAX_JSONPATH_DEPTH {
        return false;
    }
    match expr {
        FilterExpr::And(l, r) => {
            eval_filter_bounded(item, l, depth + 1) && eval_filter_bounded(item, r, depth + 1)
        }
        FilterExpr::Or(l, r) => {
            eval_filter_bounded(item, l, depth + 1) || eval_filter_bounded(item, r, depth + 1)
        }
        FilterExpr::Not(inner) => !eval_filter_bounded(item, inner, depth + 1),
        FilterExpr::Exists(segs) => !eval_segments_bounded(item, segs, depth + 1).is_empty(),
        FilterExpr::Compare { path, op, literal } => {
            let hits = eval_segments_bounded(item, path, depth + 1);
            let Some(val) = hits.first().copied() else {
                return false;
            };
            compare_value(val, *op, literal)
        }
    }
}

fn compare_value(val: &Value, op: CmpOp, lit: &FilterLiteral) -> bool {
    match (val, lit) {
        (Value::String(s), FilterLiteral::Str(rhs)) => match op {
            CmpOp::Eq => s == rhs,
            CmpOp::Ne => s != rhs,
            CmpOp::Lt => s < rhs,
            CmpOp::Le => s <= rhs,
            CmpOp::Gt => s > rhs,
            CmpOp::Ge => s >= rhs,
        },
        (Value::Number(n), FilterLiteral::Num(rhs)) => {
            let Some(lhs) = n.as_f64() else {
                return false;
            };
            match op {
                CmpOp::Eq => (lhs - rhs).abs() < f64::EPSILON,
                CmpOp::Ne => (lhs - rhs).abs() >= f64::EPSILON,
                CmpOp::Lt => lhs < *rhs,
                CmpOp::Le => lhs <= *rhs,
                CmpOp::Gt => lhs > *rhs,
                CmpOp::Ge => lhs >= *rhs,
            }
        }
        (Value::Bool(b), FilterLiteral::Bool(rhs)) => match op {
            CmpOp::Eq => b == rhs,
            CmpOp::Ne => b != rhs,
            _ => false,
        },
        (Value::Null, FilterLiteral::Null) => matches!(op, CmpOp::Eq),
        (_, FilterLiteral::Null) => matches!(op, CmpOp::Ne),
        _ => matches!(op, CmpOp::Ne),
    }
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            depth: 0,
        }
    }

    fn enter_depth(&mut self) -> Result<(), JsonPathError> {
        if self.depth >= MAX_JSONPATH_DEPTH {
            return Err(self.err("JSONPath expression exceeds maximum nesting depth"));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn matches_keyword(&self, kw: &str) -> bool {
        let rest = self.rest();
        if !rest.starts_with(kw) {
            return false;
        }
        match rest[kw.len()..].chars().next() {
            None => true,
            Some(c) => !(c.is_alphanumeric() || c == '_' || c == '-'),
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn err(&self, msg: impl Into<String>) -> JsonPathError {
        JsonPathError {
            message: msg.into(),
            position: self.pos,
        }
    }

    fn parse_segments(&mut self, stop_chars: &[char]) -> Result<Vec<PathSegment>, JsonPathError> {
        let mut segs = Vec::new();
        while let Some(c) = self.peek() {
            if stop_chars.contains(&c) {
                break;
            }
            match c {
                '.' => {
                    self.pos += 1;
                    if self.peek() == Some('.') {
                        self.pos += 1;
                        if self.peek() == Some('*') {
                            self.pos += 1;
                            segs.push(PathSegment::RecursiveWildcard);
                        } else if self.peek() == Some('[') {
                            self.pos += 1;
                            self.skip_ws();
                            if self.peek() == Some('*') {
                                self.pos += 1;
                                self.skip_ws();
                                self.expect_char(']')?;
                                segs.push(PathSegment::RecursiveWildcard);
                            } else {
                                let key = self.parse_quoted_string()?;
                                self.skip_ws();
                                self.expect_char(']')?;
                                segs.push(PathSegment::RecursiveChild(key));
                            }
                        } else {
                            let ident = self.parse_ident()?;
                            segs.push(PathSegment::RecursiveChild(ident));
                        }
                    } else if self.peek() == Some('*') {
                        self.pos += 1;
                        segs.push(PathSegment::Wildcard);
                    } else {
                        let ident = self.parse_ident()?;
                        segs.push(PathSegment::Child(ident));
                    }
                }
                '[' => {
                    self.pos += 1;
                    self.skip_ws();
                    let seg = self.parse_bracket_selector()?;
                    self.skip_ws();
                    self.expect_char(']')?;
                    segs.push(seg);
                }
                _ => {
                    return Err(self.err(format!("unexpected character '{c}'")));
                }
            }
        }
        Ok(segs)
    }

    fn parse_bracket_selector(&mut self) -> Result<PathSegment, JsonPathError> {
        match self.peek() {
            Some('*') => {
                self.pos += 1;
                Ok(PathSegment::Wildcard)
            }
            Some('\'') | Some('"') => {
                let s = self.parse_quoted_string()?;
                Ok(PathSegment::Child(s))
            }
            Some('?') => {
                self.pos += 1;
                self.skip_ws();
                self.enter_depth()?;
                let expr = self.parse_filter_or();
                self.leave_depth();
                Ok(PathSegment::Filter(expr?))
            }
            Some(_) => self.parse_index_or_slice(),
            None => Err(self.err("unterminated '[' selector")),
        }
    }

    fn parse_index_or_slice(&mut self) -> Result<PathSegment, JsonPathError> {
        let start_pos = self.pos;
        let first = self.try_parse_isize();
        self.skip_ws();
        if self.peek() == Some(':') {
            self.pos += 1;
            self.skip_ws();
            let second = self.try_parse_isize();
            self.skip_ws();
            let step = if self.peek() == Some(':') {
                self.pos += 1;
                self.skip_ws();
                self.try_parse_isize().unwrap_or(1)
            } else {
                1
            };
            Ok(PathSegment::Slice {
                start: first,
                end: second,
                step,
            })
        } else if let Some(idx) = first {
            Ok(PathSegment::Index(idx))
        } else {
            self.pos = start_pos;
            Err(self.err("expected array index, slice, wildcard, or quoted key"))
        }
    }

    fn parse_filter_or(&mut self) -> Result<FilterExpr, JsonPathError> {
        let mut lhs = self.parse_filter_and()?;
        loop {
            self.skip_ws();
            if self.rest().starts_with("||") {
                self.pos += 2;
                self.skip_ws();
                let rhs = self.parse_filter_and()?;
                lhs = FilterExpr::Or(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_filter_and(&mut self) -> Result<FilterExpr, JsonPathError> {
        let mut lhs = self.parse_filter_atom()?;
        loop {
            self.skip_ws();
            if self.rest().starts_with("&&") {
                self.pos += 2;
                self.skip_ws();
                let rhs = self.parse_filter_atom()?;
                lhs = FilterExpr::And(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_filter_atom(&mut self) -> Result<FilterExpr, JsonPathError> {
        self.skip_ws();
        if self.peek() == Some('!') {
            self.pos += 1;
            self.enter_depth()?;
            let inner = self.parse_filter_atom();
            self.leave_depth();
            return Ok(FilterExpr::Not(Box::new(inner?)));
        }
        if self.peek() == Some('(') {
            self.pos += 1;
            self.enter_depth()?;
            let inner = self.parse_filter_or();
            self.leave_depth();
            let inner = inner?;
            self.skip_ws();
            self.expect_char(')')?;
            return Ok(inner);
        }
        if self.peek() != Some('@') {
            return Err(self.err("filter predicate must begin with '@'"));
        }
        self.pos += 1;
        let path = self.parse_segments(&[' ', '\t', ')', ']', '=', '!', '<', '>', '&', '|'])?;
        self.skip_ws();

        let op = if self.rest().starts_with("==") {
            self.pos += 2;
            Some(CmpOp::Eq)
        } else if self.rest().starts_with("!=") {
            self.pos += 2;
            Some(CmpOp::Ne)
        } else if self.rest().starts_with("<=") {
            self.pos += 2;
            Some(CmpOp::Le)
        } else if self.rest().starts_with(">=") {
            self.pos += 2;
            Some(CmpOp::Ge)
        } else if self.rest().starts_with('<') {
            self.pos += 1;
            Some(CmpOp::Lt)
        } else if self.rest().starts_with('>') {
            self.pos += 1;
            Some(CmpOp::Gt)
        } else {
            None
        };

        if let Some(cmp_op) = op {
            self.skip_ws();
            let literal = self.parse_filter_literal()?;
            Ok(FilterExpr::Compare {
                path,
                op: cmp_op,
                literal,
            })
        } else {
            Ok(FilterExpr::Exists(path))
        }
    }

    fn parse_filter_literal(&mut self) -> Result<FilterLiteral, JsonPathError> {
        match self.peek() {
            Some('\'') | Some('"') => Ok(FilterLiteral::Str(self.parse_quoted_string()?)),
            _ if self.matches_keyword("true") => {
                self.pos += 4;
                Ok(FilterLiteral::Bool(true))
            }
            _ if self.matches_keyword("false") => {
                self.pos += 5;
                Ok(FilterLiteral::Bool(false))
            }
            _ if self.matches_keyword("null") => {
                self.pos += 4;
                Ok(FilterLiteral::Null)
            }
            _ => {
                let start = self.pos;
                if self.peek() == Some('-') {
                    self.pos += 1;
                }
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() || c == '.' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let raw = &self.src[start..self.pos];
                let num: f64 = raw
                    .parse()
                    .map_err(|_| self.err(format!("invalid literal '{raw}'")))?;
                Ok(FilterLiteral::Num(num))
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, JsonPathError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected field identifier"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_quoted_string(&mut self) -> Result<String, JsonPathError> {
        let quote = self
            .peek()
            .filter(|c| *c == '\'' || *c == '"')
            .ok_or_else(|| self.err("expected quoted string"))?;
        self.pos += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.pos += c.len_utf8();
            if c == '\\' {
                if let Some(esc) = self.peek() {
                    self.pos += esc.len_utf8();
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        other => out.push(other),
                    }
                }
            } else if c == quote {
                return Ok(out);
            } else {
                out.push(c);
            }
        }
        Err(self.err("unterminated quoted string"))
    }

    fn try_parse_isize(&mut self) -> Option<isize> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            self.pos = start;
            return None;
        }
        self.src[start..self.pos].parse::<isize>().ok()
    }

    fn expect_char(&mut self, expected: char) -> Result<(), JsonPathError> {
        if self.peek() == Some(expected) {
            self.pos += expected.len_utf8();
            Ok(())
        } else {
            Err(self.err(format!("expected '{expected}'")))
        }
    }
}

fn parse_jsonpath(expression: &str) -> Result<Vec<PathSegment>, JsonPathError> {
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return Err(JsonPathError {
            message: "empty JSONPath expression".to_owned(),
            position: 0,
        });
    }
    let mut parser = Parser::new(trimmed);
    // Accept both RFC 9535 `$.spec...` and kubectl shorthand `.spec...`
    if parser.peek() == Some('$') {
        parser.pos += 1;
    } else if parser.peek() != Some('.') && parser.peek() != Some('[') {
        return Err(parser.err("JSONPath expression must start with '$' or '.'"));
    }
    let segs = parser.parse_segments(&[])?;
    if parser.pos < trimmed.len() {
        return Err(parser.err("unexpected trailing characters in JSONPath"));
    }
    Ok(segs)
}

// =========================================================================
// 3. Event Burst Histogram Bucketing (F-10.6)
// =========================================================================

/// Single time bucket in an [`EventBurstHistogram`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventBurstBucket {
    pub start_epoch_ms: i64,
    pub end_epoch_ms: i64,
    pub normal_count: u32,
    pub warning_count: u32,
    pub total_count: u32,
    pub top_reasons: Vec<(String, u32)>,
}

/// Bucketed Kubernetes Event frequency histogram with burst anomaly detection (`F-10.6`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventBurstHistogram {
    pub bucket_width_ms: i64,
    pub buckets: Vec<EventBurstBucket>,
    pub total_normal: u32,
    pub total_warning: u32,
    pub peak_bucket_index: Option<usize>,
    pub burst_detected: bool,
}

/// Computes an Event Burst Histogram over `window_ms` divided into `bucket_count` equal buckets.
#[must_use]
pub fn compute_event_burst_histogram(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    warnings_only: bool,
    window_ms: i64,
    bucket_count: usize,
    now_epoch_ms: i64,
) -> EventBurstHistogram {
    let n_buckets = bucket_count.clamp(1, 240);
    let n_buckets_i64 = n_buckets as i64;
    let effective_window = window_ms.max(n_buckets_i64.saturating_mul(1_000));
    let bucket_width_ms = (effective_window / n_buckets_i64).max(1);
    let total_span_ms = bucket_width_ms.saturating_mul(n_buckets_i64);
    let start_window = now_epoch_ms.saturating_sub(total_span_ms);

    let mut buckets: Vec<EventBurstBucket> = (0..n_buckets)
        .map(|i| {
            let b_start = start_window.saturating_add((i as i64).saturating_mul(bucket_width_ms));
            EventBurstBucket {
                start_epoch_ms: b_start,
                end_epoch_ms: b_start.saturating_add(bucket_width_ms),
                ..EventBurstBucket::default()
            }
        })
        .collect();
    let mut reason_counts: Vec<BTreeMap<String, u32>> = vec![BTreeMap::new(); n_buckets];

    let mut total_normal = 0u32;
    let mut total_warning = 0u32;

    for ev in resources_of_kind(snapshot, "Event") {
        if let Some(ns_filter) = namespace
            && ev.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }
        let j = ev.summary_json.as_ref();
        let ev_type = j.and_then(|v| json_str(v, &["type"])).unwrap_or("Normal");
        let is_warning = ev_type.eq_ignore_ascii_case("Warning");
        if warnings_only && !is_warning {
            continue;
        }
        let reason = j
            .and_then(|v| json_str(v, &["reason"]))
            .unwrap_or("Event")
            .to_owned();
        let count = j
            .and_then(|v| {
                v.pointer("/series/count")
                    .filter(|val| !val.is_null())
                    .or_else(|| v.get("count"))
                    .and_then(Value::as_u64)
            })
            .map(|c| u32::try_from(c).unwrap_or(u32::MAX))
            .filter(|&c| c > 0)
            .unwrap_or(1);
        let ts = j
            .and_then(|v| {
                json_str(v, &["eventTime"])
                    .or_else(|| json_str(v, &["lastTimestamp"]))
                    .or_else(|| json_str(v, &["firstTimestamp"]))
            })
            .and_then(parse_rfc3339_epoch_ms)
            .unwrap_or(ev.created_at_epoch_ms);

        if ts < start_window || ts > now_epoch_ms {
            continue;
        }
        let raw_idx =
            usize::try_from(ts.saturating_sub(start_window) / bucket_width_ms).unwrap_or(0);
        let idx = raw_idx.min(n_buckets - 1);

        if is_warning {
            buckets[idx].warning_count = buckets[idx].warning_count.saturating_add(count);
            total_warning = total_warning.saturating_add(count);
        } else {
            buckets[idx].normal_count = buckets[idx].normal_count.saturating_add(count);
            total_normal = total_normal.saturating_add(count);
        }
        buckets[idx].total_count = buckets[idx].total_count.saturating_add(count);
        let entry = reason_counts[idx].entry(reason).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    let mut peak_idx = None;
    let mut peak_val = 0u32;
    let total_all = total_normal.saturating_add(total_warning);

    for (idx, bucket) in buckets.iter_mut().enumerate() {
        let mut reasons: Vec<(String, u32)> = reason_counts[idx].clone().into_iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        reasons.truncate(3);
        bucket.top_reasons = reasons;

        if bucket.total_count > peak_val {
            peak_val = bucket.total_count;
            peak_idx = Some(idx);
        }
    }

    let avg = f64::from(total_all) / (n_buckets as f64);
    let burst_detected = peak_val >= 3 && (f64::from(peak_val) >= avg * 3.0);

    EventBurstHistogram {
        bucket_width_ms,
        buckets,
        total_normal,
        total_warning,
        peak_bucket_index: peak_idx,
        burst_detected,
    }
}

/// Helper converting an [`EventBurstHistogram`] to a lightweight JSON payload for exports.
#[must_use]
pub fn event_histogram_to_json(hist: &EventBurstHistogram) -> Value {
    json!({
        "bucket_width_ms": hist.bucket_width_ms,
        "total_normal": hist.total_normal,
        "total_warning": hist.total_warning,
        "peak_bucket_index": hist.peak_bucket_index,
        "burst_detected": hist.burst_detected,
        "buckets": hist.buckets.iter().map(|b| json!({
            "start_epoch_ms": b.start_epoch_ms,
            "end_epoch_ms": b.end_epoch_ms,
            "normal_count": b.normal_count,
            "warning_count": b.warning_count,
            "total_count": b.total_count,
            "top_reasons": b.top_reasons,
        })).collect::<Vec<_>>(),
    })
}

// =========================================================================
// 4. Cross-Cluster Global Search (F-20.8)
// =========================================================================

/// Searches across all provided [`ClusterSnapshot`]s and all cached resource kinds using
/// [`ColumnFilterExpr`] + fast case-insensitive substring matching across name, namespace, kind,
/// labels, annotations, container images, IPs, node, and status (`F-20.8`).
///
/// Results are deterministically ranked and bounded by `query.limit` (defaults to `200`).
#[must_use]
pub fn global_search_snapshots(
    snapshots: &[&ClusterSnapshot],
    query: &GlobalSearchQuery,
) -> Vec<GlobalSearchHit> {
    let trimmed = query.expr.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let limit = if query.limit == 0 {
        DEFAULT_GLOBAL_SEARCH_LIMIT
    } else {
        query.limit
    };

    let parsed = ColumnFilterExpr::parse(trimmed);
    let mut scored_hits: Vec<(u8, GlobalSearchHit)> = Vec::new();

    for snap in snapshots {
        if !query.cluster_ids.is_empty() && !query.cluster_ids.iter().any(|c| c == &snap.cluster_id)
        {
            continue;
        }
        let now_ms = snap.captured_at_epoch_ms;

        for rec in all_resources(snap) {
            let matched_fields = match &parsed {
                Ok(ColumnFilterExpr::MatchAll) => continue,
                Ok(expr) => evaluate_global_search_expr(expr, rec, trimmed, now_ms),
                Err(_) => {
                    // Graceful fallback while typing partial filter/regex expressions.
                    match_record_substring(rec, trimmed)
                }
            };

            if matched_fields.is_empty() {
                continue;
            }

            let rank = compute_hit_rank(rec, trimmed, &matched_fields);
            scored_hits.push((
                rank,
                GlobalSearchHit {
                    cluster_id: snap.cluster_id.clone(),
                    key: rec.key.clone(),
                    status: rec.status_phase.clone(),
                    health: rec.health,
                    matched_fields,
                },
            ));
        }
    }

    // Sort best match rank first, then deterministically by cluster, kind, namespace, name.
    scored_hits.sort_by(|(ra, ha), (rb, hb)| {
        ra.cmp(rb)
            .then_with(|| ha.cluster_id.cmp(&hb.cluster_id))
            .then_with(|| ha.key.kind.kind.cmp(&hb.key.kind.kind))
            .then_with(|| ha.key.namespace.cmp(&hb.key.namespace))
            .then_with(|| ha.key.name.cmp(&hb.key.name))
    });

    scored_hits
        .into_iter()
        .take(limit)
        .map(|(_, hit)| hit)
        .collect()
}

fn match_record_substring(rec: &ResourceRecord, pattern: &str) -> Vec<String> {
    let needle = pattern.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }

    let mut fields = Vec::new();

    if rec.key.name.to_ascii_lowercase().contains(&needle) {
        fields.push("name".to_owned());
    }
    if rec
        .key
        .namespace
        .as_deref()
        .is_some_and(|ns| ns.to_ascii_lowercase().contains(&needle))
    {
        fields.push("namespace".to_owned());
    }
    if rec.key.kind.kind.to_ascii_lowercase().contains(&needle)
        || rec.key.kind.plural.to_ascii_lowercase().contains(&needle)
        || rec
            .key
            .kind
            .short_names
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&needle))
    {
        fields.push("kind".to_owned());
    }
    if rec.status_phase.to_ascii_lowercase().contains(&needle) {
        fields.push("status".to_owned());
    }
    if rec
        .node_name
        .as_deref()
        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
    {
        fields.push("node".to_owned());
    }
    if record_matches_ip(rec, &needle) {
        fields.push("ip".to_owned());
    }
    if rec.labels.iter().any(|(k, v)| {
        k.to_ascii_lowercase().contains(&needle)
            || v.to_ascii_lowercase().contains(&needle)
            || format!("{k}={v}").to_ascii_lowercase().contains(&needle)
    }) {
        fields.push("labels".to_owned());
    }
    if rec.annotations.iter().any(|(k, v)| {
        k.to_ascii_lowercase().contains(&needle) || v.to_ascii_lowercase().contains(&needle)
    }) {
        fields.push("annotations".to_owned());
    }
    if record_matches_image(rec, &needle) {
        fields.push("image".to_owned());
    }
    if rec.extra_columns.iter().any(|(k, v)| {
        k.to_ascii_lowercase().contains(&needle) || v.to_ascii_lowercase().contains(&needle)
    }) {
        fields.push("extra".to_owned());
    }

    fields
}

fn record_matches_ip(rec: &ResourceRecord, needle_lower: &str) -> bool {
    if rec
        .pod_ip
        .as_deref()
        .is_some_and(|ip| ip.to_ascii_lowercase().contains(needle_lower))
    {
        return true;
    }
    let Some(j) = rec.summary_json.as_ref() else {
        return false;
    };
    for path in [
        &["status", "podIP"][..],
        &["status", "hostIP"][..],
        &["spec", "clusterIP"][..],
    ] {
        if json_str(j, path).is_some_and(|s| s.to_ascii_lowercase().contains(needle_lower)) {
            return true;
        }
    }
    if let Some(arr) = json_at(j, &["spec", "externalIPs"]).and_then(Value::as_array)
        && arr.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.to_ascii_lowercase().contains(needle_lower))
        })
    {
        return true;
    }
    if let Some(arr) = json_at(j, &["status", "loadBalancer", "ingress"]).and_then(Value::as_array)
        && arr.iter().any(|v| {
            v.get("ip")
                .or_else(|| v.get("hostname"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.to_ascii_lowercase().contains(needle_lower))
        })
    {
        return true;
    }
    if let Some(arr) = json_at(j, &["status", "addresses"]).and_then(Value::as_array)
        && arr.iter().any(|v| {
            v.get("address")
                .and_then(Value::as_str)
                .is_some_and(|s| s.to_ascii_lowercase().contains(needle_lower))
        })
    {
        return true;
    }
    false
}

fn record_matches_image(rec: &ResourceRecord, needle_lower: &str) -> bool {
    let Some(spec) = extract_pod_spec(rec) else {
        return false;
    };
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(arr) = spec.get(field).and_then(Value::as_array)
            && arr.iter().any(|c| {
                c.get("image")
                    .and_then(Value::as_str)
                    .is_some_and(|img| img.to_ascii_lowercase().contains(needle_lower))
            })
        {
            return true;
        }
    }
    false
}

fn compute_hit_rank(rec: &ResourceRecord, query: &str, matched_fields: &[String]) -> u8 {
    let q = query.trim().to_ascii_lowercase();
    if rec.key.name.eq_ignore_ascii_case(&q) {
        return 0;
    }
    if matched_fields.iter().any(|f| f == "name") {
        return 1;
    }
    if matched_fields.iter().any(|f| f == "image" || f == "ip") {
        return 2;
    }
    if matched_fields.iter().any(|f| f == "labels" || f == "kind") {
        return 3;
    }
    4
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::new();
    items.retain(|item| seen.insert(item.clone()));
}

fn evaluate_global_search_expr(
    expr: &ColumnFilterExpr,
    rec: &ResourceRecord,
    raw_query: &str,
    now_ms: i64,
) -> Vec<String> {
    match expr {
        ColumnFilterExpr::MatchAll => Vec::new(),
        ColumnFilterExpr::FreeText {
            pattern,
            negated: false,
        } => match_record_substring(rec, pattern),
        ColumnFilterExpr::FreeText {
            pattern,
            negated: true,
        } => {
            if match_record_substring(rec, pattern).is_empty() {
                vec!["expr".to_owned()]
            } else {
                Vec::new()
            }
        }
        ColumnFilterExpr::Predicate { column, op, value } if !is_known_filter_column(column) => {
            // Image tags (e.g. `acme/checkout:v4.2`) or `host:port` tokens parse as a
            // colon predicate against an unknown column; treat as fast substring search
            // both standalone and inside compound `And(...)` / `Or(...)` queries.
            let token = match op {
                clustivo_types::FilterOp::Eq | clustivo_types::FilterOp::Neq => {
                    format!("{column}={value}")
                }
                _ => format!("{column}:{value}"),
            };
            let negated = matches!(
                op,
                clustivo_types::FilterOp::Neq | clustivo_types::FilterOp::NotContains
            );
            let hits = match_record_substring(rec, &token);
            if negated {
                if hits.is_empty() {
                    vec!["expr".to_owned()]
                } else {
                    Vec::new()
                }
            } else if !hits.is_empty() {
                hits
            } else if !raw_query.contains(' ') {
                match_record_substring(rec, raw_query)
            } else {
                Vec::new()
            }
        }
        ColumnFilterExpr::And(children) => {
            if children.is_empty() {
                return Vec::new();
            }
            let mut combined = Vec::new();
            for child in children {
                let child_hits = evaluate_global_search_expr(child, rec, raw_query, now_ms);
                if child_hits.is_empty() {
                    return Vec::new();
                }
                combined.extend(child_hits);
            }
            dedup_preserve_order(&mut combined);
            combined
        }
        ColumnFilterExpr::Or(children) => {
            let mut combined = Vec::new();
            for child in children {
                let child_hits = evaluate_global_search_expr(child, rec, raw_query, now_ms);
                combined.extend(child_hits);
            }
            dedup_preserve_order(&mut combined);
            combined
        }
        _ => {
            if let Some(chips) = expr.evaluate(rec, &[], now_ms) {
                let mut fields: Vec<String> = chips.into_iter().map(|(col, _)| col).collect();
                if fields.is_empty() {
                    fields.push("expr".to_owned());
                }
                dedup_preserve_order(&mut fields);
                fields
            } else {
                Vec::new()
            }
        }
    }
}

fn is_known_filter_column(col: &str) -> bool {
    let lower = col.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "name"
            | "ns"
            | "namespace"
            | "phase"
            | "status"
            | "state"
            | "restart"
            | "restarts"
            | "node"
            | "nodename"
            | "node_name"
            | "ip"
            | "podip"
            | "pod_ip"
            | "cpu"
            | "cpu_usage"
            | "mem"
            | "memory"
            | "mem_usage"
            | "age"
            | "created"
            | "kind"
            | "cluster"
            | "health"
            | "label"
            | "labels"
            | "annotation"
            | "annotations"
            | "image"
            | "ready"
    ) {
        return true;
    }
    for prefix in ["label.", "labels.", "annotation.", "annotations."] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
        {
            return true;
        }
    }
    false
}

/// Projects declarative [`CustomViewColumnDef`] columns against a [`ResourceRecord`] using
/// [`eval_jsonpath`] with `Text`, `Number`, and `Duration` formatting (`F-21.5`).
#[must_use]
pub fn project_custom_view_columns(
    rec: &ResourceRecord,
    defs: &[CustomViewColumnDef],
) -> Vec<(String, String)> {
    let doc = synthesize_record_json(rec);
    defs.iter()
        .map(|def| {
            let value = match eval_jsonpath(&doc, &def.jsonpath) {
                Ok(hits) if !hits.is_empty() => hits
                    .into_iter()
                    .map(|v| format_custom_column_value(v, def.format_hint))
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => "-".to_owned(),
            };
            (def.header.clone(), value)
        })
        .collect()
}

fn format_custom_column_value(val: &Value, hint: CustomColumnFormatHint) -> String {
    match hint {
        CustomColumnFormatHint::Text => format_json_scalar(val),
        CustomColumnFormatHint::Number => {
            if let Some(n) = val.as_i64() {
                n.to_string()
            } else if let Some(u) = val.as_u64() {
                u.to_string()
            } else if let Some(f) = val.as_f64() {
                if (f.fract()).abs() < f64::EPSILON {
                    format!("{f:.0}")
                } else {
                    format!("{f:.2}")
                }
            } else {
                format_json_scalar(val)
            }
        }
        CustomColumnFormatHint::Duration => {
            if let Some(secs) = val.as_u64() {
                format_duration_compact(secs)
            } else if let Some(s) = val.as_str() {
                s.to_owned()
            } else {
                format_json_scalar(val)
            }
        }
    }
}

fn format_duration_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Summary breakdown of a sweep result set by Kind and Namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepBreakdown {
    pub by_kind: BTreeMap<String, usize>,
    pub by_namespace: BTreeMap<String, usize>,
}

/// Computes `by_kind` and `by_namespace` counts over swept [`ResourceRecord`]s.
#[must_use]
pub fn summarize_sweep_breakdown(records: &[ResourceRecord]) -> SweepBreakdown {
    let mut b = SweepBreakdown::default();
    for rec in records {
        *b.by_kind.entry(rec.key.kind.kind.clone()).or_insert(0) += 1;
        let ns = rec.key.namespace.as_deref().unwrap_or("_cluster");
        *b.by_namespace.entry(ns.to_owned()).or_insert(0) += 1;
    }
    b
}

/// Returns buckets from `hist` whose total event count is a spike (`>= 2x` average and `>= 5`).
#[must_use]
pub fn detect_event_burst_spikes(hist: &EventBurstHistogram) -> Vec<EventBurstBucket> {
    if hist.buckets.is_empty() {
        return Vec::new();
    }
    let total_events = hist.total_normal.saturating_add(hist.total_warning);
    let avg = total_events as f64 / hist.buckets.len() as f64;
    let threshold = (avg * 2.0).max(5.0);
    hist.buckets
        .iter()
        .filter(|b| b.total_count as f64 >= threshold)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_breakdown_and_event_spike_detection_work() {
        let hist = EventBurstHistogram {
            bucket_width_ms: 60_000,
            total_normal: 3,
            total_warning: 9,
            peak_bucket_index: Some(1),
            burst_detected: true,
            buckets: vec![
                EventBurstBucket {
                    start_epoch_ms: 0,
                    end_epoch_ms: 60_000,
                    total_count: 1,
                    warning_count: 0,
                    normal_count: 1,
                    top_reasons: Vec::new(),
                },
                EventBurstBucket {
                    start_epoch_ms: 60_000,
                    end_epoch_ms: 120_000,
                    total_count: 10,
                    warning_count: 9,
                    normal_count: 1,
                    top_reasons: Vec::new(),
                },
                EventBurstBucket {
                    start_epoch_ms: 120_000,
                    end_epoch_ms: 180_000,
                    total_count: 1,
                    warning_count: 0,
                    normal_count: 1,
                    top_reasons: Vec::new(),
                },
            ],
        };
        let spikes = detect_event_burst_spikes(&hist);
        assert_eq!(spikes.len(), 1);
        assert_eq!(spikes[0].total_count, 10);
    }
}

//! Column-aware Property Filter DSL parser and evaluator.
//!
//! Supports:
//! - Column comparisons: `status = Running`, `status != Running`, `restarts > 0`, `age < 1h`,
//!   `cpu >= 500m`, `mem < 1Gi`, `node : worker-1`, `image !: latest`, `name ~ /^api-/`
//! - Label selectors: `-l app=api,tier!=db,canary`
//! - Free-text & regex search: `nginx`, `!kube-system`, `/^prod-.*$/`, `!/debug/`
//! - Boolean composition: implicit AND, `&&` / `and`, `||` / `or`, parentheses `(...)`
//! - Hidden-column match reporting so tables can render match chips beside Name without truncating.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::quantity::{CpuMillicores, MemoryBytes};
use crate::resource::ResourceRecord;

/// Maximum parenthesis nesting depth permitted in [`ColumnFilterExpr::parse`].
const MAX_FILTER_DEPTH: usize = 64;

/// Maximum number of compiled case-insensitive regexes cached per thread.
const MAX_REGEX_CACHE_ENTRIES: usize = 128;

thread_local! {
    static CASE_INSENSITIVE_REGEX_CACHE: RefCell<HashMap<String, Regex>> =
        RefCell::new(HashMap::new());
}

/// Comparison operator for a column predicate in [`ColumnFilterExpr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Eq,
    Neq,
    Contains,
    NotContains,
    Regex,
    NotRegex,
    Gt,
    Ge,
    Lt,
    Le,
}

/// Lexer token for the Property Filter DSL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterToken {
    LParen,
    RParen,
    And,
    Or,
    Not,
    LabelFlag,
    Op(FilterOp),
    Regex(String),
    Word(String),
}

/// Parse error emitted by [`ColumnFilterExpr::parse`].
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum FilterParseError {
    #[error("unterminated string literal at byte {0}")]
    UnterminatedString(usize),
    #[error("unterminated regex literal at byte {0}")]
    UnterminatedRegex(usize),
    #[error("invalid regex `{pattern}`: {reason}")]
    InvalidRegex { pattern: String, reason: String },
    #[error("unexpected token: {0}")]
    UnexpectedToken(String),
    #[error("expected value after operator `{0}`")]
    MissingValue(String),
    #[error("unclosed parenthesis")]
    UnclosedParen,
}

/// Parsed Property Filter DSL AST.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ColumnFilterExpr {
    #[default]
    MatchAll,
    LabelSelector(String),
    FreeText {
        pattern: String,
        negated: bool,
    },
    FreeRegex {
        pattern: String,
        negated: bool,
    },
    Predicate {
        column: String,
        op: FilterOp,
        value: String,
    },
    And(Vec<ColumnFilterExpr>),
    Or(Vec<ColumnFilterExpr>),
}

impl ColumnFilterExpr {
    /// Parses a user filter query into a [`ColumnFilterExpr`] AST.
    pub fn parse(input: &str) -> Result<Self, FilterParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(Self::MatchAll);
        }
        let tokens = tokenize(trimmed)?;
        if tokens.is_empty() {
            return Ok(Self::MatchAll);
        }
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            depth: 0,
        };
        let expr = parser.parse_or()?;
        if let Some(tok) = parser.peek() {
            return Err(FilterParseError::UnexpectedToken(format!("{tok:?}")));
        }
        Ok(expr)
    }

    /// Evaluates this filter against `record`.
    ///
    /// Returns:
    /// - `None` if `record` does not match.
    /// - `Some(hidden_matches)` if `record` matches, where `hidden_matches` lists `(column, value)`
    ///   pairs that matched on columns **not** present in `visible_cols` (for rendering hidden-column
    ///   match chips beside the Name cell).
    #[must_use]
    pub fn evaluate(
        &self,
        record: &ResourceRecord,
        visible_cols: &[&str],
        now_epoch_ms: i64,
    ) -> Option<Vec<(String, String)>> {
        let mut hidden = Vec::new();
        if self.eval_inner(record, visible_cols, now_epoch_ms, &mut hidden) {
            Some(hidden)
        } else {
            None
        }
    }

    fn eval_inner(
        &self,
        record: &ResourceRecord,
        visible_cols: &[&str],
        now_epoch_ms: i64,
        hidden: &mut Vec<(String, String)>,
    ) -> bool {
        match self {
            Self::MatchAll => true,
            Self::LabelSelector(selector) => {
                let matched = eval_label_selector(selector, record);
                if matched && !is_col_visible("labels", visible_cols) {
                    push_unique_chip(hidden, "labels", selector);
                }
                matched
            }
            Self::FreeText { pattern, negated } => {
                let found = find_free_text_match(record, pattern, visible_cols);
                match (*negated, found) {
                    (false, Some(hit)) => {
                        if let Some((col, val)) = hit {
                            push_unique_chip(hidden, &col, &val);
                        }
                        true
                    }
                    (false, None) => false,
                    (true, Some(_)) => false,
                    (true, None) => true,
                }
            }
            Self::FreeRegex { pattern, negated } => {
                let Ok(re) = get_or_compile_case_insensitive_regex(pattern) else {
                    return false;
                };
                let found = find_free_regex_match(record, &re, visible_cols);
                match (*negated, found) {
                    (false, Some(hit)) => {
                        if let Some((col, val)) = hit {
                            push_unique_chip(hidden, &col, &val);
                        }
                        true
                    }
                    (false, None) => false,
                    (true, Some(_)) => false,
                    (true, None) => true,
                }
            }
            Self::Predicate { column, op, value } => {
                let matched = eval_predicate(column, *op, value, record, now_epoch_ms);
                if matched
                    && !matches!(
                        op,
                        FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
                    )
                    && !is_col_visible(column, visible_cols)
                    && let Some(actual) = extract_column_text(record, column, now_epoch_ms)
                {
                    push_unique_chip(hidden, column, &actual);
                }
                matched
            }
            Self::And(items) => {
                let mut local_hidden = Vec::new();
                for item in items {
                    if !item.eval_inner(record, visible_cols, now_epoch_ms, &mut local_hidden) {
                        return false;
                    }
                }
                for (k, v) in local_hidden {
                    push_unique_chip(hidden, &k, &v);
                }
                true
            }
            Self::Or(items) => {
                for item in items {
                    let mut branch_hidden = Vec::new();
                    if item.eval_inner(record, visible_cols, now_epoch_ms, &mut branch_hidden) {
                        for (k, v) in branch_hidden {
                            push_unique_chip(hidden, &k, &v);
                        }
                        return true;
                    }
                }
                false
            }
        }
    }
}

fn push_unique_chip(hidden: &mut Vec<(String, String)>, col: &str, val: &str) {
    if !hidden
        .iter()
        .any(|(c, v)| c.eq_ignore_ascii_case(col) && v == val)
    {
        hidden.push((col.to_owned(), val.to_owned()));
    }
}

fn is_col_visible(col: &str, visible_cols: &[&str]) -> bool {
    let norm = normalize_column_name(col);
    visible_cols
        .iter()
        .any(|v| normalize_column_name(v) == norm)
}

fn normalize_column_name(col: &str) -> Cow<'_, str> {
    let trimmed = col.trim();
    if trimmed.eq_ignore_ascii_case("ns") || trimmed.eq_ignore_ascii_case("namespace") {
        Cow::Borrowed("namespace")
    } else if trimmed.eq_ignore_ascii_case("phase")
        || trimmed.eq_ignore_ascii_case("status")
        || trimmed.eq_ignore_ascii_case("state")
    {
        Cow::Borrowed("status")
    } else if trimmed.eq_ignore_ascii_case("restart") || trimmed.eq_ignore_ascii_case("restarts") {
        Cow::Borrowed("restarts")
    } else if trimmed.eq_ignore_ascii_case("node")
        || trimmed.eq_ignore_ascii_case("nodename")
        || trimmed.eq_ignore_ascii_case("node_name")
    {
        Cow::Borrowed("node")
    } else if trimmed.eq_ignore_ascii_case("ip")
        || trimmed.eq_ignore_ascii_case("podip")
        || trimmed.eq_ignore_ascii_case("pod_ip")
    {
        Cow::Borrowed("ip")
    } else if trimmed.eq_ignore_ascii_case("cpu") || trimmed.eq_ignore_ascii_case("cpu_usage") {
        Cow::Borrowed("cpu")
    } else if trimmed.eq_ignore_ascii_case("mem")
        || trimmed.eq_ignore_ascii_case("memory")
        || trimmed.eq_ignore_ascii_case("mem_usage")
    {
        Cow::Borrowed("memory")
    } else if trimmed.eq_ignore_ascii_case("age") || trimmed.eq_ignore_ascii_case("created") {
        Cow::Borrowed("age")
    } else if trimmed.eq_ignore_ascii_case("kind") {
        Cow::Borrowed("kind")
    } else if trimmed.eq_ignore_ascii_case("cluster") {
        Cow::Borrowed("cluster")
    } else if trimmed.eq_ignore_ascii_case("health") {
        Cow::Borrowed("health")
    } else if trimmed.eq_ignore_ascii_case("label") || trimmed.eq_ignore_ascii_case("labels") {
        Cow::Borrowed("labels")
    } else if trimmed.eq_ignore_ascii_case("annotation")
        || trimmed.eq_ignore_ascii_case("annotations")
    {
        Cow::Borrowed("annotations")
    } else if trimmed.eq_ignore_ascii_case("image") || trimmed.eq_ignore_ascii_case("images") {
        Cow::Borrowed("image")
    } else if trimmed.eq_ignore_ascii_case("sa")
        || trimmed.eq_ignore_ascii_case("serviceaccount")
        || trimmed.eq_ignore_ascii_case("service_account")
    {
        Cow::Borrowed("serviceaccount")
    } else if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let first = n[0];
    let max_start = h.len() - n.len();
    for start in 0..=max_start {
        if h[start].eq_ignore_ascii_case(&first)
            && h[start + 1..start + n.len()]
                .iter()
                .zip(&n[1..])
                .all(|(&hb, &nb)| hb.eq_ignore_ascii_case(&nb))
        {
            return true;
        }
    }
    false
}

fn cmp_ascii_ci(a: &str, b: &str) -> std::cmp::Ordering {
    for (ab, bb) in a.bytes().zip(b.bytes()) {
        let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn eq_concat_ascii_ci(k: &str, sep: u8, v: &str, target: &str) -> bool {
    let kb = k.as_bytes();
    let vb = v.as_bytes();
    let tb = target.as_bytes();
    if kb.len() + 1 + vb.len() != tb.len() {
        return false;
    }
    tb[kb.len()] == sep
        && tb[..kb.len()].eq_ignore_ascii_case(kb)
        && tb[kb.len() + 1..].eq_ignore_ascii_case(vb)
}

fn contains_concat_ascii_ci(k: &str, sep: u8, v: &str, needle: &str) -> bool {
    let kb = k.as_bytes();
    let vb = v.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let total = kb.len() + 1 + vb.len();
    if nb.len() > total {
        return false;
    }
    let byte_at = |idx: usize| -> u8 {
        if idx < kb.len() {
            kb[idx]
        } else if idx == kb.len() {
            sep
        } else {
            vb[idx - kb.len() - 1]
        }
    };
    let first = nb[0];
    let max_start = total - nb.len();
    for start in 0..=max_start {
        if byte_at(start).eq_ignore_ascii_case(&first) {
            let mut ok = true;
            for (offset, &nbyte) in nb[1..].iter().enumerate() {
                if !byte_at(start + 1 + offset).eq_ignore_ascii_case(&nbyte) {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        }
    }
    false
}

fn build_case_insensitive_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .build()
}

fn get_or_compile_case_insensitive_regex(pattern: &str) -> Result<Regex, regex::Error> {
    if let Some(re) =
        CASE_INSENSITIVE_REGEX_CACHE.with(|cache| cache.borrow().get(pattern).cloned())
    {
        return Ok(re);
    }
    let compiled = build_case_insensitive_regex(pattern)?;
    CASE_INSENSITIVE_REGEX_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_REGEX_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(pattern.to_owned(), compiled.clone());
    });
    Ok(compiled)
}

/// Evaluates a case-sensitive regex match with a strict compiled-size limit.
pub fn is_regex_match_bounded(
    pattern: &str,
    text: &str,
    size_limit: usize,
) -> Result<bool, String> {
    let re = RegexBuilder::new(pattern)
        .size_limit(size_limit)
        .build()
        .map_err(|err| err.to_string())?;
    Ok(re.is_match(text))
}

/// Splits a Kubernetes label selector on top-level commas (outside `(...)` sets).
fn split_selector_clauses(selector: &str) -> Vec<&str> {
    let mut clauses = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in selector.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                clauses.push(&selector[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    clauses.push(&selector[start..]);
    clauses
}

/// Evaluates standard Kubernetes equality and set-based label selector clauses
/// (`app=api,tier!=db,canary,!debug,env in (prod,staging),zone notin (us-west)`).
fn eval_label_selector(selector: &str, record: &ResourceRecord) -> bool {
    for raw_clause in split_selector_clauses(selector) {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some(paren_idx) = clause.find('(')
            && clause.ends_with(')')
        {
            let prefix = clause[..paren_idx].trim();
            let inner = &clause[paren_idx + 1..clause.len() - 1];
            let mut parts = prefix.split_whitespace();
            if let (Some(key), Some(op), None) = (parts.next(), parts.next(), parts.next())
                && (op == "in" || op == "notin")
            {
                let values: Vec<&str> = inner
                    .split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .collect();
                let present_in_set = record
                    .labels
                    .get(key)
                    .is_some_and(|actual| values.contains(&actual.as_str()));
                if (op == "in" && !present_in_set) || (op == "notin" && present_in_set) {
                    return false;
                }
                continue;
            }
        }
        if let Some((k, v)) = clause.split_once("!=") {
            let key = k.trim();
            let expected = v.trim();
            if record.labels.get(key).map(String::as_str) == Some(expected) {
                return false;
            }
        } else if let Some((k, v)) = clause.split_once("==").or_else(|| clause.split_once('=')) {
            let key = k.trim();
            let expected = v.trim();
            if record.labels.get(key).map(String::as_str) != Some(expected) {
                return false;
            }
        } else if let Some(neg_key) = clause.strip_prefix('!') {
            if record.labels.contains_key(neg_key.trim()) {
                return false;
            }
        } else if !record.labels.contains_key(clause) {
            return false;
        }
    }
    true
}

/// Returns `Some(None)` if matched on a visible column, `Some(Some((col, val)))` if matched only on
/// a hidden column, or `None` if no column matched.
fn find_free_text_match(
    record: &ResourceRecord,
    needle: &str,
    visible_cols: &[&str],
) -> Option<Option<(String, String)>> {
    find_matching_column(record, visible_cols, |val| contains_ascii_ci(val, needle))
}

fn find_free_regex_match(
    record: &ResourceRecord,
    re: &Regex,
    visible_cols: &[&str],
) -> Option<Option<(String, String)>> {
    find_matching_column(record, visible_cols, |val| re.is_match(val))
}

fn find_matching_column(
    record: &ResourceRecord,
    visible_cols: &[&str],
    predicate: impl Fn(&str) -> bool,
) -> Option<Option<(String, String)>> {
    let mut hidden_hit: Option<(String, String)> = None;
    let mut check = |col: &str, is_label: bool, val: &str| -> bool {
        if !predicate(val) {
            return false;
        }
        let visible = if is_label {
            visible_cols.iter().any(|v| {
                let tv = v.trim();
                tv.get(..6)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("label."))
                    && tv[6..].eq_ignore_ascii_case(col)
            })
        } else {
            is_col_visible(col, visible_cols)
        };
        if visible {
            return true;
        }
        if hidden_hit.is_none() {
            let owned_col = if is_label {
                format!("label.{col}")
            } else {
                col.to_owned()
            };
            hidden_hit = Some((owned_col, val.to_owned()));
        }
        false
    };

    if check("name", false, &record.key.name) {
        return Some(None);
    }
    if let Some(ns) = &record.key.namespace
        && check("namespace", false, ns)
    {
        return Some(None);
    }
    if check("status", false, effective_status(record)) {
        return Some(None);
    }
    if check("kind", false, &record.key.kind.kind) {
        return Some(None);
    }
    if check("cluster", false, &record.key.cluster_id.0) {
        return Some(None);
    }
    if let Some(node) = &record.node_name
        && check("node", false, node)
    {
        return Some(None);
    }
    if let Some(ip) = &record.pod_ip
        && check("ip", false, ip)
    {
        return Some(None);
    }
    for (k, v) in &record.extra_columns {
        if check(k, false, v) {
            return Some(None);
        }
    }
    for (k, v) in &record.labels {
        if check(k, true, v) {
            return Some(None);
        }
    }
    hidden_hit.map(Some)
}

fn effective_status(record: &ResourceRecord) -> &str {
    if let Some(derived) = &record.derived_pod_health
        && !derived.worst_state.is_empty()
    {
        return &derived.worst_state;
    }
    &record.status_phase
}

fn extract_pod_spec_from_summary(record: &ResourceRecord) -> Option<&serde_json::Value> {
    let json = record.summary_json.as_deref()?;
    match record.key.kind.kind.as_str() {
        "Pod" => json.get("spec"),
        "Deployment"
        | "ReplicaSet"
        | "StatefulSet"
        | "DaemonSet"
        | "Job"
        | "ReplicationController" => json.pointer("/spec/template/spec"),
        "CronJob" => json.pointer("/spec/jobTemplate/spec/template/spec"),
        _ => json
            .pointer("/spec/template/spec")
            .or_else(|| json.pointer("/spec/jobTemplate/spec/template/spec"))
            .or_else(|| json.get("spec")),
    }
}

fn extract_record_images(record: &ResourceRecord) -> Vec<String> {
    let mut images = Vec::new();
    if let Some(spec) = extract_pod_spec_from_summary(record) {
        for field in ["containers", "initContainers", "ephemeralContainers"] {
            if let Some(arr) = spec.get(field).and_then(serde_json::Value::as_array) {
                for container in arr {
                    if let Some(img) = container.get("image").and_then(serde_json::Value::as_str) {
                        let trimmed = img.trim();
                        if !trimmed.is_empty() && !images.iter().any(|existing| existing == trimmed)
                        {
                            images.push(trimmed.to_owned());
                        }
                    }
                }
            }
        }
    }
    for (k, v) in &record.extra_columns {
        if k.eq_ignore_ascii_case("image") || k.eq_ignore_ascii_case("images") {
            for part in v.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() && !images.iter().any(|existing| existing == trimmed) {
                    images.push(trimmed.to_owned());
                }
            }
        }
    }
    images
}

fn extract_record_service_account(record: &ResourceRecord) -> Option<String> {
    if let Some(spec) = extract_pod_spec_from_summary(record) {
        for field in ["serviceAccountName", "serviceAccount"] {
            if let Some(sa) = spec
                .get(field)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(sa.to_owned());
            }
        }
    }
    record
        .extra_columns
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("sa")
                || k.eq_ignore_ascii_case("serviceaccount")
                || k.eq_ignore_ascii_case("service_account")
        })
        .map(|(_, v)| v.clone())
}

fn extract_column_text(record: &ResourceRecord, column: &str, now_epoch_ms: i64) -> Option<String> {
    if let Some(label_key) = column
        .strip_prefix("label.")
        .or_else(|| column.strip_prefix("labels."))
    {
        return record.labels.get(label_key).cloned();
    }
    if let Some(ann_key) = column
        .strip_prefix("annotation.")
        .or_else(|| column.strip_prefix("annotations."))
    {
        return record.annotations.get(ann_key).cloned();
    }
    match normalize_column_name(column).as_ref() {
        "name" => Some(record.key.name.clone()),
        "namespace" => record.key.namespace.clone(),
        "status" => Some(effective_status(record).to_owned()),
        "health" => Some(format!("{:?}", record.health)),
        "kind" => Some(record.key.kind.kind.clone()),
        "cluster" => Some(record.key.cluster_id.0.clone()),
        "restarts" => record.restarts.map(|r| r.to_string()),
        "node" => record.node_name.clone(),
        "ip" => record.pod_ip.clone(),
        "ready" => record.ready_ratio.map(|(r, t)| format!("{r}/{t}")),
        "cpu" => record.cpu_usage_m.map(|m| CpuMillicores(m).format_human()),
        "memory" => record
            .mem_usage_bytes
            .map(|b| MemoryBytes(b).format_binary()),
        "image" => {
            let imgs = extract_record_images(record);
            (!imgs.is_empty()).then(|| imgs.join(", "))
        }
        "serviceaccount" => extract_record_service_account(record),
        "labels" => (!record.labels.is_empty()).then(|| {
            record
                .labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        }),
        "annotations" => (!record.annotations.is_empty()).then(|| {
            record
                .annotations
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        }),
        "age" => {
            let secs = now_epoch_ms
                .saturating_sub(record.created_at_epoch_ms)
                .max(0)
                / 1000;
            Some(format_duration_short(secs as u64))
        }
        other => record
            .extra_columns
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(other) || k.eq_ignore_ascii_case(column))
            .map(|(_, v)| v.clone()),
    }
}

fn eval_str_predicate(actual: &str, op: FilterOp, value: &str) -> bool {
    eval_str_predicate_with_num(actual, op, value, value.parse::<f64>().ok())
}

fn eval_str_predicate_with_num(
    actual: &str,
    op: FilterOp,
    value: &str,
    value_num: Option<f64>,
) -> bool {
    match op {
        FilterOp::Eq => actual.eq_ignore_ascii_case(value),
        FilterOp::Neq => !actual.eq_ignore_ascii_case(value),
        FilterOp::Contains => contains_ascii_ci(actual, value),
        FilterOp::NotContains => !contains_ascii_ci(actual, value),
        FilterOp::Regex => get_or_compile_case_insensitive_regex(value)
            .map(|re| re.is_match(actual))
            .unwrap_or(false),
        FilterOp::NotRegex => get_or_compile_case_insensitive_regex(value)
            .map(|re| !re.is_match(actual))
            .unwrap_or(false),
        FilterOp::Gt | FilterOp::Ge | FilterOp::Lt | FilterOp::Le => {
            if let (Ok(a), Some(b)) = (actual.parse::<f64>(), value_num) {
                match op {
                    FilterOp::Gt => a > b,
                    FilterOp::Ge => a >= b,
                    FilterOp::Lt => a < b,
                    FilterOp::Le => a <= b,
                    _ => false,
                }
            } else {
                let ord = cmp_ascii_ci(actual, value);
                match op {
                    FilterOp::Gt => ord == std::cmp::Ordering::Greater,
                    FilterOp::Ge => ord != std::cmp::Ordering::Less,
                    FilterOp::Lt => ord == std::cmp::Ordering::Less,
                    FilterOp::Le => ord != std::cmp::Ordering::Greater,
                    _ => false,
                }
            }
        }
    }
}

fn eval_map_predicate(
    map: &std::collections::BTreeMap<String, String>,
    op: FilterOp,
    value: &str,
) -> bool {
    if map.is_empty() {
        return matches!(
            op,
            FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
        );
    }
    let value_num = if matches!(
        op,
        FilterOp::Gt | FilterOp::Ge | FilterOp::Lt | FilterOp::Le
    ) {
        value.parse::<f64>().ok()
    } else {
        None
    };
    let mut kv_buf = String::new();
    let mut entry_matches = |k: &str, v: &str, pos_op: FilterOp| match pos_op {
        FilterOp::Eq => {
            k.eq_ignore_ascii_case(value)
                || v.eq_ignore_ascii_case(value)
                || eq_concat_ascii_ci(k, b'=', v, value)
        }
        FilterOp::Contains => {
            contains_ascii_ci(k, value)
                || contains_ascii_ci(v, value)
                || contains_concat_ascii_ci(k, b'=', v, value)
        }
        other => {
            if eval_str_predicate_with_num(k, other, value, value_num)
                || eval_str_predicate_with_num(v, other, value, value_num)
            {
                return true;
            }
            kv_buf.clear();
            kv_buf.reserve(k.len() + 1 + v.len());
            kv_buf.push_str(k);
            kv_buf.push('=');
            kv_buf.push_str(v);
            eval_str_predicate_with_num(&kv_buf, other, value, value_num)
        }
    };
    match op {
        FilterOp::Neq => !map.iter().any(|(k, v)| entry_matches(k, v, FilterOp::Eq)),
        FilterOp::NotContains => !map
            .iter()
            .any(|(k, v)| entry_matches(k, v, FilterOp::Contains)),
        FilterOp::NotRegex => !map
            .iter()
            .any(|(k, v)| entry_matches(k, v, FilterOp::Regex)),
        other => map.iter().any(|(k, v)| entry_matches(k, v, other)),
    }
}

fn eval_predicate(
    column: &str,
    op: FilterOp,
    value: &str,
    record: &ResourceRecord,
    now_epoch_ms: i64,
) -> bool {
    let norm = normalize_column_name(column);

    // Numeric / duration / quantity fast paths for ordering operators or exact numeric equality.
    // Invalid literals on these typed columns fail evaluation instead of falling back to string order.
    if matches!(
        op,
        FilterOp::Gt | FilterOp::Ge | FilterOp::Lt | FilterOp::Le | FilterOp::Eq | FilterOp::Neq
    ) {
        match norm.as_ref() {
            "restarts" => {
                let Ok(target) = value.parse::<u32>() else {
                    return false;
                };
                return match record.restarts {
                    Some(actual) => compare_ord(actual, target, op),
                    None => op == FilterOp::Neq,
                };
            }
            "age" => {
                let Some(target_secs) = parse_duration_secs(value) else {
                    return false;
                };
                let actual_secs = now_epoch_ms
                    .saturating_sub(record.created_at_epoch_ms)
                    .max(0) as u64
                    / 1000;
                return compare_ord(actual_secs, target_secs, op);
            }
            "cpu" => {
                let Ok(target) = CpuMillicores::parse_k8s(value) else {
                    return false;
                };
                return match record.cpu_usage_m {
                    Some(actual) => compare_ord(actual, target.as_millicores(), op),
                    None => op == FilterOp::Neq,
                };
            }
            "memory" => {
                let Ok(target) = MemoryBytes::parse_k8s(value) else {
                    return false;
                };
                return match record.mem_usage_bytes {
                    Some(actual) => compare_ord(actual, target.as_bytes(), op),
                    None => op == FilterOp::Neq,
                };
            }
            _ => {}
        }
    }

    // Multi-valued columns: container/init/ephemeral images and bare labels/annotations maps.
    let is_prefixed_meta = column.starts_with("label.")
        || column.starts_with("labels.")
        || column.starts_with("annotation.")
        || column.starts_with("annotations.");
    if !is_prefixed_meta {
        match norm.as_ref() {
            "image" => {
                let imgs = extract_record_images(record);
                if imgs.is_empty() {
                    return matches!(
                        op,
                        FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
                    );
                }
                return if matches!(
                    op,
                    FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
                ) {
                    imgs.iter().all(|img| eval_str_predicate(img, op, value))
                } else {
                    imgs.iter().any(|img| eval_str_predicate(img, op, value))
                };
            }
            "labels" => return eval_map_predicate(&record.labels, op, value),
            "annotations" => return eval_map_predicate(&record.annotations, op, value),
            _ => {}
        }
    }

    // Zero-allocation fast path for borrowed string columns and single-map label/annotation keys.
    if let Some(label_key) = column
        .strip_prefix("label.")
        .or_else(|| column.strip_prefix("labels."))
    {
        return match record.labels.get(label_key) {
            Some(actual) => eval_str_predicate(actual, op, value),
            None => matches!(
                op,
                FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
            ),
        };
    }
    if let Some(ann_key) = column
        .strip_prefix("annotation.")
        .or_else(|| column.strip_prefix("annotations."))
    {
        return match record.annotations.get(ann_key) {
            Some(actual) => eval_str_predicate(actual, op, value),
            None => matches!(
                op,
                FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
            ),
        };
    }
    let borrowed: Option<&str> = match norm.as_ref() {
        "name" => Some(record.key.name.as_str()),
        "namespace" => record.key.namespace.as_deref(),
        "status" => Some(effective_status(record)),
        "kind" => Some(record.key.kind.kind.as_str()),
        "cluster" => Some(record.key.cluster_id.0.as_str()),
        "node" => record.node_name.as_deref(),
        "ip" => record.pod_ip.as_deref(),
        "health" | "restarts" | "ready" | "cpu" | "memory" | "age" | "image" | "labels"
        | "annotations" | "serviceaccount" => None,
        other => {
            return match record
                .extra_columns
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(other) || k.eq_ignore_ascii_case(column))
            {
                Some((_, actual)) => eval_str_predicate(actual, op, value),
                None => matches!(
                    op,
                    FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
                ),
            };
        }
    };
    if let Some(actual) = borrowed {
        return eval_str_predicate(actual, op, value);
    }
    if matches!(norm.as_ref(), "namespace" | "node" | "ip") {
        return matches!(
            op,
            FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
        );
    }

    let Some(actual) = extract_column_text(record, column, now_epoch_ms) else {
        return matches!(
            op,
            FilterOp::Neq | FilterOp::NotContains | FilterOp::NotRegex
        );
    };

    eval_str_predicate(&actual, op, value)
}

fn compare_ord<T: Ord>(a: T, b: T, op: FilterOp) -> bool {
    match op {
        FilterOp::Eq => a == b,
        FilterOp::Neq => a != b,
        FilterOp::Gt => a > b,
        FilterOp::Ge => a >= b,
        FilterOp::Lt => a < b,
        FilterOp::Le => a <= b,
        _ => false,
    }
}

/// Parses short Kubernetes-style durations (`"30s"`, `"15m"`, `"2h"`, `"7d"`, `"1h30m"`).
#[must_use]
pub fn parse_duration_secs(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total = 0u64;
    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == num_start {
            return None;
        }
        let amount: u64 = s[num_start..idx].parse().ok()?;
        let unit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let mult = match unit {
            "s" | "sec" | "secs" => 1u64,
            "m" | "min" | "mins" => 60u64,
            "h" | "hr" | "hrs" => 3600u64,
            "d" | "day" | "days" => 86_400u64,
            "w" => 604_800u64,
            _ => return None,
        };
        total = total.checked_add(amount.checked_mul(mult)?)?;
    }
    Some(total)
}

fn format_duration_short(secs: u64) -> String {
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

fn read_quoted_string(input: &str, start_pos: usize) -> Result<(String, usize), FilterParseError> {
    let bytes = input.as_bytes();
    let quote = bytes[start_pos];
    let mut i = start_pos + 1;
    let mut buf = String::new();
    let mut closed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if let Some(esc) = input[i + 1..].chars().next() {
                buf.push(esc);
                i += 1 + esc.len_utf8();
            } else {
                break;
            }
        } else if bytes[i] == quote {
            i += 1;
            closed = true;
            break;
        } else if let Some(ch) = input[i..].chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if !closed {
        return Err(FilterParseError::UnterminatedString(start_pos));
    }
    Ok((buf, i))
}

fn match_set_op_keyword(s: &str) -> Option<usize> {
    for kw in ["notin", "in"] {
        if let Some(rest) = s.strip_prefix(kw)
            && (rest.starts_with('(') || rest.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            return Some(kw.len());
        }
    }
    None
}

fn read_unquoted_label_selector(
    input: &str,
    start: usize,
) -> Result<(String, usize), FilterParseError> {
    let bytes = input.as_bytes();
    let mut i = start;
    loop {
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'('
            && bytes[i] != b')'
        {
            let ch = input[i..].chars().next().unwrap_or('\0');
            i += ch.len_utf8();
        }
        // Check if followed by a set-based selector (`in (...)` or `notin (...)`).
        let mut ws = i;
        while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
            ws += 1;
        }
        if ws > i
            && let Some(kw_len) = match_set_op_keyword(&input[ws..])
        {
            let mut after_kw = ws + kw_len;
            while after_kw < bytes.len() && bytes[after_kw].is_ascii_whitespace() {
                after_kw += 1;
            }
            if after_kw < bytes.len() && bytes[after_kw] == b'(' {
                let mut depth = 0usize;
                let mut j = after_kw;
                while j < bytes.len() {
                    if bytes[j] == b'(' {
                        depth += 1;
                        j += 1;
                    } else if bytes[j] == b')' {
                        depth -= 1;
                        j += 1;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        let ch = input[j..].chars().next().unwrap_or('\0');
                        j += ch.len_utf8();
                    }
                }
                if depth != 0 {
                    return Err(FilterParseError::UnclosedParen);
                }
                i = j;
                // Continue if comma-chained with another label selector clause.
                let mut next = i;
                while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == b',' {
                    i = next + 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    continue;
                }
                break;
            }
        }
        break;
    }
    Ok((input[start..i].to_owned(), i))
}

fn tokenize(input: &str) -> Result<Vec<FilterToken>, FilterParseError> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let after_op = matches!(out.last(), Some(FilterToken::Op(_)));
        let b = bytes[i];
        match b {
            b'(' => {
                out.push(FilterToken::LParen);
                i += 1;
            }
            b')' => {
                out.push(FilterToken::RParen);
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                out.push(FilterToken::And);
                i += 2;
            }
            b'&' => {
                return Err(FilterParseError::UnexpectedToken("&".to_owned()));
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                out.push(FilterToken::Or);
                i += 2;
            }
            b'|' => {
                return Err(FilterParseError::UnexpectedToken("|".to_owned()));
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(FilterToken::Op(FilterOp::Neq));
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                out.push(FilterToken::Op(FilterOp::NotContains));
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'~' => {
                out.push(FilterToken::Op(FilterOp::NotRegex));
                i += 2;
            }
            b'!' => {
                out.push(FilterToken::Not);
                i += 1;
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                } else {
                    i += 1;
                }
                out.push(FilterToken::Op(FilterOp::Eq));
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(FilterToken::Op(FilterOp::Ge));
                    i += 2;
                } else {
                    out.push(FilterToken::Op(FilterOp::Gt));
                    i += 1;
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(FilterToken::Op(FilterOp::Le));
                    i += 2;
                } else {
                    out.push(FilterToken::Op(FilterOp::Lt));
                    i += 1;
                }
            }
            b':' if !after_op => {
                out.push(FilterToken::Op(FilterOp::Contains));
                i += 1;
            }
            b'~' => {
                out.push(FilterToken::Op(FilterOp::Regex));
                i += 1;
            }
            b'"' | b'\'' => {
                let (buf, next_i) = read_quoted_string(input, i)?;
                i = next_i;
                out.push(FilterToken::Word(buf));
            }
            b'/' => {
                let start_pos = i;
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                        buf.push('/');
                        i += 2;
                    } else if bytes[i] == b'/' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        let ch = input[i..].chars().next().unwrap_or('\0');
                        buf.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(FilterParseError::UnterminatedRegex(start_pos));
                }
                // Validate regex at parse time
                get_or_compile_case_insensitive_regex(&buf).map_err(|e| {
                    FilterParseError::InvalidRegex {
                        pattern: buf.clone(),
                        reason: e.to_string(),
                    }
                })?;
                out.push(FilterToken::Regex(buf));
            }
            _ => {
                let start = i;
                // Check for `-l` label selector flag followed by selector payload
                if b == b'-'
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'l'
                    && (i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace())
                {
                    out.push(FilterToken::LabelFlag);
                    i += 2;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err(FilterParseError::MissingValue("-l".to_owned()));
                    }
                    let sel = if bytes[i] == b'"' || bytes[i] == b'\'' {
                        let (quoted, next_i) = read_quoted_string(input, i)?;
                        i = next_i;
                        quoted
                    } else {
                        let (unquoted, next_i) = read_unquoted_label_selector(input, i)?;
                        i = next_i;
                        unquoted
                    };
                    if sel.trim().is_empty() {
                        return Err(FilterParseError::MissingValue("-l".to_owned()));
                    }
                    out.push(FilterToken::Word(sel));
                    continue;
                }

                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'(' | b')' | b'=' | b'>' | b'<' | b'~' | b'&' | b'|')
                        || (c == b'!'
                            && i + 1 < bytes.len()
                            && matches!(bytes[i + 1], b'=' | b':' | b'~'))
                        || (!after_op && c == b':' && i > start)
                    {
                        break;
                    }
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                }
                if i == start {
                    let bad = input[i..]
                        .chars()
                        .next()
                        .map_or_else(String::new, |c| c.to_string());
                    return Err(FilterParseError::UnexpectedToken(bad));
                }
                let word = &input[start..i];
                if !after_op && word.eq_ignore_ascii_case("and") {
                    out.push(FilterToken::And);
                } else if !after_op && word.eq_ignore_ascii_case("or") {
                    out.push(FilterToken::Or);
                } else {
                    out.push(FilterToken::Word(word.to_owned()));
                }
            }
        }
    }

    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [FilterToken],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a FilterToken> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&'a FilterToken> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<&'a FilterToken> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<ColumnFilterExpr, FilterParseError> {
        let mut left = self.parse_and()?;
        let mut branches = Vec::new();
        while matches!(self.peek(), Some(FilterToken::Or)) {
            self.next();
            let rhs = self.parse_and()?;
            if branches.is_empty() {
                branches.push(left);
                left = ColumnFilterExpr::MatchAll;
            }
            branches.push(rhs);
        }
        if branches.is_empty() {
            Ok(left)
        } else {
            Ok(ColumnFilterExpr::Or(branches))
        }
    }

    fn parse_and(&mut self) -> Result<ColumnFilterExpr, FilterParseError> {
        let mut items = vec![self.parse_atom()?];
        while let Some(tok) = self.peek() {
            match tok {
                FilterToken::And => {
                    self.next();
                    items.push(self.parse_atom()?);
                }
                FilterToken::Or | FilterToken::RParen => break,
                _ => {
                    // Implicit AND between adjacent terms
                    items.push(self.parse_atom()?);
                }
            }
        }
        if items.len() == 1 {
            Ok(items.remove(0))
        } else {
            Ok(ColumnFilterExpr::And(items))
        }
    }

    fn parse_atom(&mut self) -> Result<ColumnFilterExpr, FilterParseError> {
        match self.peek() {
            Some(FilterToken::LParen) => {
                if self.depth >= MAX_FILTER_DEPTH {
                    return Err(FilterParseError::UnexpectedToken(format!(
                        "filter nesting depth exceeds maximum of {MAX_FILTER_DEPTH}"
                    )));
                }
                self.next();
                self.depth += 1;
                let inner_res = self.parse_or();
                self.depth -= 1;
                let inner = inner_res?;
                if !matches!(self.next(), Some(FilterToken::RParen)) {
                    return Err(FilterParseError::UnclosedParen);
                }
                Ok(inner)
            }
            Some(FilterToken::LabelFlag) => {
                self.next();
                match self.next() {
                    Some(FilterToken::Word(sel)) => {
                        Ok(ColumnFilterExpr::LabelSelector(sel.clone()))
                    }
                    _ => Err(FilterParseError::MissingValue("-l".to_owned())),
                }
            }
            Some(FilterToken::Not) => {
                self.next();
                match self.next() {
                    Some(FilterToken::Regex(pat)) => Ok(ColumnFilterExpr::FreeRegex {
                        pattern: pat.clone(),
                        negated: true,
                    }),
                    Some(FilterToken::Word(word)) => Ok(ColumnFilterExpr::FreeText {
                        pattern: word.clone(),
                        negated: true,
                    }),
                    other => Err(FilterParseError::UnexpectedToken(format!("{other:?}"))),
                }
            }
            Some(FilterToken::Regex(pat)) => {
                let pat = pat.clone();
                self.next();
                Ok(ColumnFilterExpr::FreeRegex {
                    pattern: pat,
                    negated: false,
                })
            }
            Some(FilterToken::Word(_)) => {
                if let Some(&FilterToken::Op(op)) = self.peek_at(1) {
                    let Some(FilterToken::Word(col)) = self.next() else {
                        unreachable!();
                    };
                    let col = col.clone();
                    self.next(); // consume op
                    let value = match self.next() {
                        Some(FilterToken::Word(v)) => v.clone(),
                        Some(FilterToken::Regex(v)) => v.clone(),
                        _ => return Err(FilterParseError::MissingValue(format!("{op:?}"))),
                    };
                    if matches!(op, FilterOp::Regex | FilterOp::NotRegex) {
                        get_or_compile_case_insensitive_regex(&value).map_err(|e| {
                            FilterParseError::InvalidRegex {
                                pattern: value.clone(),
                                reason: e.to_string(),
                            }
                        })?;
                    } else if matches!(
                        op,
                        FilterOp::Gt
                            | FilterOp::Ge
                            | FilterOp::Lt
                            | FilterOp::Le
                            | FilterOp::Eq
                            | FilterOp::Neq
                    ) {
                        match normalize_column_name(&col).as_ref() {
                            "age" if parse_duration_secs(&value).is_none() => {
                                return Err(FilterParseError::UnexpectedToken(format!(
                                    "invalid duration `{value}` for `{col}`"
                                )));
                            }
                            "cpu" if CpuMillicores::parse_k8s(&value).is_err() => {
                                return Err(FilterParseError::UnexpectedToken(format!(
                                    "invalid CPU quantity `{value}` for `{col}`"
                                )));
                            }
                            "memory" if MemoryBytes::parse_k8s(&value).is_err() => {
                                return Err(FilterParseError::UnexpectedToken(format!(
                                    "invalid memory quantity `{value}` for `{col}`"
                                )));
                            }
                            "restarts" if value.parse::<u32>().is_err() => {
                                return Err(FilterParseError::UnexpectedToken(format!(
                                    "invalid integer `{value}` for `{col}`"
                                )));
                            }
                            _ => {}
                        }
                    }
                    Ok(ColumnFilterExpr::Predicate {
                        column: col,
                        op,
                        value,
                    })
                } else {
                    let Some(FilterToken::Word(word)) = self.next() else {
                        unreachable!();
                    };
                    Ok(ColumnFilterExpr::FreeText {
                        pattern: word.clone(),
                        negated: false,
                    })
                }
            }
            other => Err(FilterParseError::UnexpectedToken(format!("{other:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::identity::{ClusterId, ObjectKey, ResourceKindRef, ResourceUid};
    use crate::resource::HealthLevel;

    fn sample_pod(now_ms: i64) -> ResourceRecord {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "api".to_owned());
        labels.insert("tier".to_owned(), "backend".to_owned());
        let mut extra = BTreeMap::new();
        extra.insert("image".to_owned(), "ghcr.io/clustivo/api:v1.2.3".to_owned());

        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::from("prod-us-east"),
                kind: ResourceKindRef::pod(),
                namespace: Some("payments".to_owned()),
                name: "api-server-7f9b".to_owned(),
                uid: ResourceUid::from("uid-1"),
            },
            resource_version: "42".to_owned(),
            created_at_epoch_ms: now_ms - 1800 * 1000, // 30m old
            labels,
            annotations: BTreeMap::new(),
            owner_uids: Vec::new(),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            derived_pod_health: None,
            restarts: Some(3),
            node_name: Some("worker-node-01".to_owned()),
            pod_ip: Some("10.244.1.18".to_owned()),
            ready_ratio: Some((1, 1)),
            cpu_usage_m: Some(750),
            cpu_request_m: Some(500),
            cpu_limit_m: Some(1000),
            mem_usage_bytes: Some(512 * 1024 * 1024),
            mem_request_bytes: Some(256 * 1024 * 1024),
            mem_limit_bytes: Some(1024 * 1024 * 1024),
            extra_columns: extra,
            summary_json: None,
        }
    }

    #[test]
    fn parses_and_evaluates_property_predicates() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        let vis = ["name", "namespace", "status", "restarts", "age"];

        let f = ColumnFilterExpr::parse("status = Running restarts > 0 age < 1h").unwrap();
        assert_eq!(f.evaluate(&pod, &vis, now), Some(vec![]));

        let fail = ColumnFilterExpr::parse("status = Pending || restarts > 10").unwrap();
        assert_eq!(fail.evaluate(&pod, &vis, now), None);

        let qty = ColumnFilterExpr::parse("cpu >= 500m mem < 1Gi").unwrap();
        let hidden = qty.evaluate(&pod, &vis, now).unwrap();
        assert!(hidden.iter().any(|(c, _)| c == "cpu"));
        assert!(hidden.iter().any(|(c, _)| c == "mem"));
    }

    #[test]
    fn evaluates_hidden_column_chips_for_free_text_and_predicates() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        let vis = ["name", "status"];

        let f = ColumnFilterExpr::parse("node : worker-node").unwrap();
        let chips = f.evaluate(&pod, &vis, now).unwrap();
        assert_eq!(
            chips,
            vec![("node".to_owned(), "worker-node-01".to_owned())]
        );

        let free = ColumnFilterExpr::parse("10.244.1.18").unwrap();
        let chips = free.evaluate(&pod, &vis, now).unwrap();
        assert_eq!(chips, vec![("ip".to_owned(), "10.244.1.18".to_owned())]);
    }

    #[test]
    fn evaluates_label_selector_regex_and_negation() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        let vis = ["name", "status"];

        let lbl = ColumnFilterExpr::parse("-l app=api,tier!=db,app").unwrap();
        assert!(lbl.evaluate(&pod, &vis, now).is_some());

        let lbl_fail = ColumnFilterExpr::parse("-l app=web").unwrap();
        assert!(lbl_fail.evaluate(&pod, &vis, now).is_none());

        let re = ColumnFilterExpr::parse("/^api-server-[0-9a-f]+$/ !kube-system").unwrap();
        assert!(re.evaluate(&pod, &vis, now).is_some());

        let neg_re = ColumnFilterExpr::parse("!/api-server/").unwrap();
        assert!(neg_re.evaluate(&pod, &vis, now).is_none());

        let col_re = ColumnFilterExpr::parse("image ~ /clustivo\\/api:v1/").unwrap();
        assert!(col_re.evaluate(&pod, &vis, now).is_some());
    }

    #[test]
    fn handles_parentheses_or_and_errors() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        let vis = ["name", "status"];

        let expr =
            ColumnFilterExpr::parse("(status = Pending || status = Running) && !debug").unwrap();
        assert!(expr.evaluate(&pod, &vis, now).is_some());

        assert!(ColumnFilterExpr::parse("(status = Running").is_err());
        assert!(ColumnFilterExpr::parse("status =").is_err());
        assert!(ColumnFilterExpr::parse("/[unclosed/").is_err());
        assert!(ColumnFilterExpr::parse("\"unterminated").is_err());
    }

    #[test]
    fn rejects_bare_ampersand_and_pipe_without_infinite_loop() {
        for input in ["a | b", "a & b", "|", "&", "status = Pending |"] {
            let err = ColumnFilterExpr::parse(input)
                .expect_err(&format!("expected UnexpectedToken for `{input}`"));
            assert!(
                matches!(err, FilterParseError::UnexpectedToken(_)),
                "unexpected error for `{input}`: {err:?}"
            );
        }
    }

    #[test]
    fn handles_utf8_quoted_escapes_without_panicking() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        let vis = ["name", "status"];

        let expr1 = ColumnFilterExpr::parse("\"foo\\é\"").expect("parse utf8 escape");
        assert_eq!(
            expr1,
            ColumnFilterExpr::FreeText {
                pattern: "fooé".to_owned(),
                negated: false,
            }
        );
        assert!(expr1.evaluate(&pod, &vis, now).is_none());

        let expr2 = ColumnFilterExpr::parse("\"\\😀\"").expect("parse emoji escape");
        assert_eq!(
            expr2,
            ColumnFilterExpr::FreeText {
                pattern: "😀".to_owned(),
                negated: false,
            }
        );
    }

    #[test]
    fn supports_unquoted_colons_in_rhs_values_and_depth_limit_and_invalid_typed_literals() {
        let now = 1_750_000_000_000;
        let mut pod = sample_pod(now);
        let vis = ["name", "status"];

        let exact_img = ColumnFilterExpr::parse("image = ghcr.io/clustivo/api:v1.2.3")
            .expect("parse unquoted image tag");
        assert!(exact_img.evaluate(&pod, &vis, now).is_some());

        let contains_img =
            ColumnFilterExpr::parse("image : api:v1.2.3").expect("parse contains with colon");
        assert!(contains_img.evaluate(&pod, &vis, now).is_some());

        pod.pod_ip = Some("fe80::1".to_owned());
        let ipv6 = ColumnFilterExpr::parse("ip = fe80::1").expect("parse ipv6");
        assert!(ipv6.evaluate(&pod, &vis, now).is_some());

        pod.pod_ip = Some("::1".to_owned());
        let ipv6_loopback = ColumnFilterExpr::parse("ip = ::1").expect("parse ipv6 loopback");
        assert!(ipv6_loopback.evaluate(&pod, &vis, now).is_some());

        // Deeply nested parens must fail cleanly instead of overflowing stack.
        let deep = format!("{}status = Running{}", "(".repeat(500), ")".repeat(500));
        assert!(ColumnFilterExpr::parse(&deep).is_err());

        // Invalid duration / quantity / integer literals must be rejected at parse time
        // and never fall back to string comparison during evaluation.
        assert!(ColumnFilterExpr::parse("age > 2D").is_err());
        assert!(ColumnFilterExpr::parse("age > 1.5h").is_err());
        assert!(ColumnFilterExpr::parse("cpu >= bogus").is_err());
        assert!(ColumnFilterExpr::parse("mem < 10foo").is_err());
        assert!(ColumnFilterExpr::parse("restarts > nope").is_err());

        let manually_built = ColumnFilterExpr::Predicate {
            column: "age".to_owned(),
            op: FilterOp::Gt,
            value: "2D".to_owned(),
        };
        assert!(manually_built.evaluate(&pod, &vis, now).is_none());
    }

    #[test]
    fn evaluates_set_based_label_selectors() {
        let now = 1_750_000_000_000;
        let mut pod = sample_pod(now);
        pod.labels.insert("env".to_owned(), "prod".to_owned());
        let vis = ["name", "status"];

        let quoted = ColumnFilterExpr::parse("-l 'env in (prod,staging),tier notin (db,cache)'")
            .expect("parse quoted set selector");
        assert!(quoted.evaluate(&pod, &vis, now).is_some());

        let unquoted = ColumnFilterExpr::parse(
            "-l env in (prod,staging),tier notin (db,cache) status = Running",
        )
        .expect("parse unquoted set selector");
        assert!(unquoted.evaluate(&pod, &vis, now).is_some());

        let miss = ColumnFilterExpr::parse("-l 'env in (dev,qa)'").expect("parse non-matching set");
        assert!(miss.evaluate(&pod, &vis, now).is_none());

        let excluded =
            ColumnFilterExpr::parse("-l 'env notin (prod,staging)'").expect("parse excluded set");
        assert!(excluded.evaluate(&pod, &vis, now).is_none());
    }

    #[test]
    fn evaluates_image_across_containers_init_and_ephemeral_and_bare_labels_annotations() {
        let now = 1_750_000_000_000;
        let mut pod = sample_pod(now);
        pod.extra_columns.clear();
        pod.annotations
            .insert("prometheus.io/scrape".to_owned(), "true".to_owned());
        pod.annotations
            .insert("owner".to_owned(), "platform-team".to_owned());
        pod.summary_json = Some(std::sync::Arc::new(serde_json::json!({
            "spec": {
                "initContainers": [
                    { "name": "migrate", "image": "ghcr.io/acme/db-migrate:v2" }
                ],
                "containers": [
                    { "name": "web", "image": "nginx:1.27-alpine" },
                    { "name": "sidecar", "image": "envoyproxy/envoy:v1.30" }
                ],
                "ephemeralContainers": [
                    { "name": "dbg", "image": "busybox:latest" }
                ]
            }
        })));
        let vis = ["name", "status"];

        // Matches main, init, and ephemeral containers.
        assert!(
            ColumnFilterExpr::parse("image : nginx")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("image = ghcr.io/acme/db-migrate:v2")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("image : busybox")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        // Negation must fail if ANY container matches.
        assert!(
            ColumnFilterExpr::parse("image !: latest")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_none()
        );
        assert!(
            ColumnFilterExpr::parse("image !: redis")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );

        // Deployment pod template images also resolve.
        let mut deploy = sample_pod(now);
        deploy.key.kind = crate::identity::ResourceKindRef::deployment();
        deploy.extra_columns.clear();
        deploy.summary_json = Some(std::sync::Arc::new(serde_json::json!({
            "spec": {
                "template": {
                    "spec": {
                        "containers": [{ "name": "api", "image": "ghcr.io/acme/api:v3" }]
                    }
                }
            }
        })));
        assert!(
            ColumnFilterExpr::parse("image : acme/api:v3")
                .unwrap()
                .evaluate(&deploy, &vis, now)
                .is_some()
        );

        // Bare label/labels and annotation/annotations match any key, value, or key=value substring.
        assert!(
            ColumnFilterExpr::parse("label : backend")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("labels : \"app=api\"")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("labels !: canary")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("labels !: backend")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_none()
        );
        assert!(
            ColumnFilterExpr::parse("annotation : prometheus.io/scrape")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("annotations : platform-team")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_some()
        );
        assert!(
            ColumnFilterExpr::parse("annotations !: platform")
                .unwrap()
                .evaluate(&pod, &vis, now)
                .is_none()
        );
    }

    #[test]
    fn label_visibility_check_is_case_insensitive_and_trimmed() {
        let now = 1_750_000_000_000;
        let pod = sample_pod(now);
        // `app=api` matches free text; when visible as trimmed mixed-case `" Label.App "`,
        // it must NOT emit a hidden-column chip.
        let vis = ["name", " Label.App "];
        let chips = ColumnFilterExpr::parse("api")
            .unwrap()
            .evaluate(&pod, &vis, now)
            .expect("should match");
        assert!(
            chips.iter().all(|(c, _)| c != "label.app"),
            "expected label.app to be recognized as visible, got: {chips:?}"
        );

        let hidden_vis = ["name"];
        let hidden_chips = ColumnFilterExpr::parse("backend")
            .unwrap()
            .evaluate(&pod, &hidden_vis, now)
            .expect("should match label.tier");
        assert!(
            hidden_chips
                .iter()
                .any(|(c, v)| c == "label.tier" && v == "backend")
        );
    }
}

//! Client-side CRD OpenAPI v3 form schema IR and bounded regex validator (`P1-2`).
//!
//! Pure Layer 0 DTOs and ReDoS-bounded regex matching shared between `clustivo-analysis`
//! (form builder & validator) and `clustivo-gui` (dynamic CRD form renderer).

use std::cell::RefCell;
use std::collections::HashMap;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// Maximum pattern byte length allowed in [`validate_bounded_regex`].
pub const MAX_OPENAPI_REGEX_LEN: usize = 256;
/// Maximum compiled regex and DFA memory budget (`64 KiB`) in [`validate_bounded_regex`].
pub const MAX_OPENAPI_REGEX_SIZE_BYTES: usize = 64 * 1024;
/// Maximum number of compiled OpenAPI regexes cached per thread.
const MAX_OPENAPI_REGEX_CACHE_ENTRIES: usize = 128;

thread_local! {
    static OPENAPI_REGEX_CACHE: RefCell<HashMap<String, Regex>> =
        RefCell::new(HashMap::new());
}

/// Widget / data type for a single node inside an [`OpenApiFormSchema`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpenApiFormFieldKind {
    String,
    Integer,
    Number,
    Boolean,
    Enum {
        options: Vec<String>,
    },
    StringArray,
    Object {
        children: Vec<OpenApiFormFieldNode>,
    },
    ObjectArray {
        item_fields: Vec<OpenApiFormFieldNode>,
    },
    KeyValueMap,
    RawJson,
}

/// Single editable field descriptor derived from a Kubernetes OpenAPI v3 schema.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenApiFormFieldNode {
    /// JSON path segments relative to resource root (e.g. `["spec", "replicas"]`).
    pub path: Vec<String>,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default)]
    pub int_or_string: bool,
    pub field_kind: OpenApiFormFieldKind,
}

/// Bounded, cycle-safe form schema IR for rendering structured CRD editors in the Inspector.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OpenApiFormSchema {
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source_spec: String,
    #[serde(default)]
    pub fields: Vec<OpenApiFormFieldNode>,
    /// `true` when schema depth or field count limits truncated expansion.
    #[serde(default)]
    pub truncated: bool,
}

/// Evaluates an untrusted OpenAPI `pattern` regex against `value` with strict length and
/// memory bounds to prevent ReDoS / memory exhaustion.
///
/// Enforces:
/// - `pattern.len() <= 256`
/// - `RegexBuilder::size_limit(64 * 1024)`
/// - `RegexBuilder::dfa_size_limit(64 * 1024)`
pub fn validate_bounded_regex(pattern: &str, value: &str) -> Result<bool, String> {
    if pattern.len() > MAX_OPENAPI_REGEX_LEN {
        return Err(format!(
            "regex pattern exceeds maximum length of {MAX_OPENAPI_REGEX_LEN} bytes"
        ));
    }
    let hit =
        OPENAPI_REGEX_CACHE.with(|cache| cache.borrow().get(pattern).map(|re| re.is_match(value)));
    if let Some(matched) = hit {
        return Ok(matched);
    }
    let compiled = RegexBuilder::new(pattern)
        .size_limit(MAX_OPENAPI_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_OPENAPI_REGEX_SIZE_BYTES)
        .build()
        .map_err(|err| format!("invalid regex pattern: {err}"))?;
    let matched = compiled.is_match(value);
    OPENAPI_REGEX_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_OPENAPI_REGEX_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(pattern.to_owned(), compiled);
    });
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_bounded_regex_matches_and_enforces_limits() {
        assert_eq!(validate_bounded_regex("^[a-z0-9-]+$", "my-crd-1"), Ok(true));
        assert_eq!(
            validate_bounded_regex("^[a-z0-9-]+$", "BAD_NAME"),
            Ok(false)
        );
        assert!(validate_bounded_regex("[unclosed", "abc").is_err());

        let too_long = "a".repeat(MAX_OPENAPI_REGEX_LEN + 1);
        assert!(validate_bounded_regex(&too_long, "a").is_err());

        // Pathological repetition exceeding 64 KiB compiled NFA budget must fail closed.
        let huge = "a{1000}{1000}";
        assert!(validate_bounded_regex(huge, "aaa").is_err());

        // Repeated calls hit the bounded thread-local cache and eviction keeps size bounded.
        assert_eq!(
            validate_bounded_regex("^[a-z0-9-]+$", "cache-hit"),
            Ok(true)
        );
        for i in 0..(MAX_OPENAPI_REGEX_CACHE_ENTRIES + 8) {
            let pat = format!("^schema-{i}$");
            let val = format!("schema-{i}");
            assert_eq!(validate_bounded_regex(&pat, &val), Ok(true));
        }
        OPENAPI_REGEX_CACHE.with(|cache| {
            assert!(cache.borrow().len() <= MAX_OPENAPI_REGEX_CACHE_ENTRIES);
        });
    }

    #[test]
    fn openapi_form_schema_serde_round_trip() {
        let schema = OpenApiFormSchema {
            api_version: "example.io/v1".to_owned(),
            kind: "Widget".to_owned(),
            description: "Demo CRD".to_owned(),
            source_spec: "openapi/v3".to_owned(),
            truncated: false,
            fields: vec![OpenApiFormFieldNode {
                path: vec!["spec".to_owned()],
                key: "spec".to_owned(),
                title: Some("Spec".to_owned()),
                description: "Widget spec".to_owned(),
                required: true,
                deprecated: false,
                default_value: None,
                minimum: None,
                maximum: None,
                pattern: None,
                format: None,
                int_or_string: false,
                field_kind: OpenApiFormFieldKind::Object {
                    children: vec![OpenApiFormFieldNode {
                        path: vec!["spec".to_owned(), "mode".to_owned()],
                        key: "mode".to_owned(),
                        title: None,
                        description: "Operating mode".to_owned(),
                        required: false,
                        deprecated: false,
                        default_value: Some(serde_json::json!("fast")),
                        minimum: None,
                        maximum: None,
                        pattern: Some("^(fast|safe)$".to_owned()),
                        format: None,
                        int_or_string: false,
                        field_kind: OpenApiFormFieldKind::Enum {
                            options: vec!["fast".to_owned(), "safe".to_owned()],
                        },
                    }],
                },
            }],
        };

        let json = serde_json::to_string(&schema).expect("serialize");
        let back: OpenApiFormSchema = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(schema, back);
    }
}

//! Pure-Rust Helm `values.schema.json` dynamic form schema extractor and lightweight validator (`F-12.5`).

use std::collections::{BTreeSet, HashSet};

use clustivo_types::{AppError, ErrorKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum JSON Schema nesting depth guarding against cyclic `$ref` or deeply nested payloads.
const MAX_SCHEMA_DEPTH: usize = 16;

/// Maximum total [`SchemaFieldDescriptor`] nodes extracted from a single `values.schema.json`.
const MAX_SCHEMA_FIELDS: usize = 2_000;

/// Maximum compiled NFA/DFA size (`1 MiB`) for JSON Schema `pattern` regular expressions.
const MAX_SCHEMA_REGEX_BYTES: usize = 1 << 20;

/// Strongly-typed UI control kind derived from a JSON Schema property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFieldType {
    String,
    Number,
    Integer,
    Boolean,
    Enum,
    Object,
    Array,
}

/// Validation constraints extracted from a JSON Schema node.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SchemaConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    #[serde(default)]
    pub unique_items: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Form field descriptor produced from a single property in `values.schema.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SchemaFieldDescriptor {
    pub key: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub field_type: SchemaFieldType,
    pub required: bool,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
    #[serde(default)]
    pub constraints: SchemaConstraints,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SchemaFieldDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_schema: Option<Box<SchemaFieldDescriptor>>,
}

/// Root form schema extracted from a Helm chart's `values.schema.json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HelmValuesFormSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub fields: Vec<SchemaFieldDescriptor>,
}

/// Parses a raw `values.schema.json` string into a [`HelmValuesFormSchema`].
pub fn extract_values_form_schema_from_str(
    json_str: &str,
) -> Result<HelmValuesFormSchema, AppError> {
    let value: Value = serde_json::from_str(json_str).map_err(|err| {
        AppError::new(
            ErrorKind::Helm,
            format!("invalid values.schema.json: {err}"),
        )
    })?;
    extract_values_form_schema(&value)
}

/// Extracts strongly-typed form field descriptors from a parsed JSON Schema document.
pub fn extract_values_form_schema(root: &Value) -> Result<HelmValuesFormSchema, AppError> {
    if !root.is_object() {
        return Err(AppError::validation(
            "values.schema.json root must be a JSON object",
        ));
    }
    let mut visited = HashSet::new();
    let mut field_count = 0usize;
    let (resolved, _pushed, cycle_detected) = resolve_ref(root, root, 0, &mut visited);
    visited.insert("#".to_owned());

    let title = resolved
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let description = resolved
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let fields = if cycle_detected {
        Vec::new()
    } else {
        extract_object_properties(root, resolved, "", 0, &mut visited, &mut field_count)
    };

    Ok(HelmValuesFormSchema {
        title,
        description,
        fields,
    })
}

/// Validates a candidate Helm values JSON object against an extracted [`HelmValuesFormSchema`].
///
/// Returns human-readable validation error strings (empty when valid).
#[must_use]
pub fn validate_values_against_schema(
    schema: &HelmValuesFormSchema,
    values: &Value,
) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(obj) = values.as_object() else {
        if !schema.fields.is_empty() {
            errors.push("root values must be a YAML/JSON object".to_owned());
        }
        return errors;
    };
    for field in &schema.fields {
        match obj.get(&field.key) {
            Some(val) => validate_field(field, val, &mut errors),
            None => {
                if field.required {
                    errors.push(format!("missing required field `{}`", field.path));
                }
            }
        }
    }
    errors
}

fn extract_object_properties<'a>(
    root: &'a Value,
    schema: &'a Value,
    parent_path: &str,
    depth: usize,
    visited: &mut HashSet<String>,
    field_count: &mut usize,
) -> Vec<SchemaFieldDescriptor> {
    if depth >= MAX_SCHEMA_DEPTH || *field_count >= MAX_SCHEMA_FIELDS {
        return Vec::new();
    }
    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (key, prop_val) in props {
        if *field_count >= MAX_SCHEMA_FIELDS {
            break;
        }
        let path = if parent_path.is_empty() {
            key.clone()
        } else {
            format!("{parent_path}.{key}")
        };
        out.push(extract_field(
            root,
            key,
            &path,
            prop_val,
            required.contains(key.as_str()),
            depth + 1,
            visited,
            field_count,
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn extract_field<'a>(
    root: &'a Value,
    key: &str,
    path: &str,
    raw_schema: &'a Value,
    required: bool,
    depth: usize,
    visited: &mut HashSet<String>,
    field_count: &mut usize,
) -> SchemaFieldDescriptor {
    *field_count = field_count.saturating_add(1);
    let (schema, pushed_refs, cycle_detected) = resolve_ref(root, raw_schema, depth, visited);
    let constraints = extract_constraints(schema);
    let field_type = infer_field_type(schema, &constraints);
    let nullable = is_nullable(schema) || is_nullable(raw_schema);
    let title = schema
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let description = schema
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let default_value = schema.get("default").cloned();

    let can_recurse =
        !cycle_detected && depth < MAX_SCHEMA_DEPTH && *field_count < MAX_SCHEMA_FIELDS;

    let children = if field_type == SchemaFieldType::Object && can_recurse {
        extract_object_properties(root, schema, path, depth, visited, field_count)
    } else {
        Vec::new()
    };

    let item_schema = if field_type == SchemaFieldType::Array && can_recurse {
        schema
            .get("items")
            .filter(|v| v.is_object())
            .and_then(|items| {
                if *field_count >= MAX_SCHEMA_FIELDS {
                    return None;
                }
                let item_path = format!("{path}[]");
                Some(Box::new(extract_field(
                    root,
                    "items",
                    &item_path,
                    items,
                    false,
                    depth + 1,
                    visited,
                    field_count,
                )))
            })
    } else {
        None
    };

    for ref_str in pushed_refs {
        visited.remove(&ref_str);
    }

    SchemaFieldDescriptor {
        key: key.to_owned(),
        path: path.to_owned(),
        title,
        description,
        field_type,
        required,
        nullable,
        default_value,
        constraints,
        children,
        item_schema,
    }
}

fn resolve_ref<'a>(
    root: &'a Value,
    schema: &'a Value,
    depth: usize,
    visited: &mut HashSet<String>,
) -> (&'a Value, Vec<String>, bool) {
    let mut current = schema;
    let mut pushed = Vec::new();
    let mut cur_depth = depth;
    while cur_depth < MAX_SCHEMA_DEPTH {
        let Some(ref_str) = current.get("$ref").and_then(Value::as_str) else {
            return (current, pushed, false);
        };
        if visited.contains(ref_str) {
            let preview = ref_str
                .strip_prefix('#')
                .and_then(|pointer| root.pointer(pointer))
                .unwrap_or(current);
            return (preview, pushed, true);
        }
        let Some(pointer) = ref_str.strip_prefix('#') else {
            return (current, pushed, false);
        };
        let Some(target) = root.pointer(pointer) else {
            return (current, pushed, false);
        };
        visited.insert(ref_str.to_owned());
        pushed.push(ref_str.to_owned());
        current = target;
        cur_depth += 1;
    }
    (current, pushed, true)
}

fn is_nullable(schema: &Value) -> bool {
    if schema.get("nullable").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    match schema.get("type") {
        Some(Value::String(s)) => s == "null",
        Some(Value::Array(arr)) => arr.iter().any(|item| item.as_str() == Some("null")),
        _ => false,
    }
}

fn infer_field_type(schema: &Value, constraints: &SchemaConstraints) -> SchemaFieldType {
    if !constraints.enum_values.is_empty() {
        return SchemaFieldType::Enum;
    }
    let raw_type = schema.get("type").and_then(|t| {
        if let Some(s) = t.as_str() {
            Some(s)
        } else if let Some(arr) = t.as_array() {
            arr.iter().filter_map(Value::as_str).find(|s| *s != "null")
        } else {
            None
        }
    });

    match raw_type {
        Some("integer") => SchemaFieldType::Integer,
        Some("number") => SchemaFieldType::Number,
        Some("boolean") => SchemaFieldType::Boolean,
        Some("array") => SchemaFieldType::Array,
        Some("object") => SchemaFieldType::Object,
        Some("string") => SchemaFieldType::String,
        _ => {
            if schema.get("properties").is_some_and(Value::is_object) {
                SchemaFieldType::Object
            } else if schema.get("items").is_some() {
                SchemaFieldType::Array
            } else {
                SchemaFieldType::String
            }
        }
    }
}

fn extract_constraints(schema: &Value) -> SchemaConstraints {
    let minimum = schema.get("minimum").and_then(Value::as_f64);
    let maximum = schema.get("maximum").and_then(Value::as_f64);
    let exclusive_minimum = schema.get("exclusiveMinimum").and_then(Value::as_f64);
    let exclusive_maximum = schema.get("exclusiveMaximum").and_then(Value::as_f64);
    let min_length = schema
        .get("minLength")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let max_length = schema
        .get("maxLength")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let pattern = schema
        .get("pattern")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let min_items = schema
        .get("minItems")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let max_items = schema
        .get("maxItems")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let unique_items = schema
        .get("uniqueItems")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let enum_values = schema
        .get("enum")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let format = schema
        .get("format")
        .and_then(Value::as_str)
        .map(str::to_owned);

    SchemaConstraints {
        minimum,
        maximum,
        exclusive_minimum,
        exclusive_maximum,
        min_length,
        max_length,
        pattern,
        min_items,
        max_items,
        unique_items,
        enum_values,
        format,
    }
}

fn validate_field(field: &SchemaFieldDescriptor, val: &Value, errors: &mut Vec<String>) {
    if val.is_null() && field.nullable {
        return;
    }
    let c = &field.constraints;
    match field.field_type {
        SchemaFieldType::Enum => {
            if !c.enum_values.contains(val) {
                errors.push(format!(
                    "field `{}` value `{val}` is not one of allowed enum values",
                    field.path
                ));
            }
        }
        SchemaFieldType::String => {
            let Some(s) = val.as_str() else {
                errors.push(format!("field `{}` must be a string", field.path));
                return;
            };
            let len = s.chars().count();
            if let Some(min) = c.min_length
                && len < min
            {
                errors.push(format!(
                    "field `{}` length {len} is less than minLength {min}",
                    field.path
                ));
            }
            if let Some(max) = c.max_length
                && len > max
            {
                errors.push(format!(
                    "field `{}` length {len} exceeds maxLength {max}",
                    field.path
                ));
            }
            if let Some(pattern) = &c.pattern {
                match clustivo_types::filter::is_regex_match_bounded(
                    pattern,
                    s,
                    MAX_SCHEMA_REGEX_BYTES,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        errors.push(format!(
                            "field `{}` value `{s}` does not match pattern `{pattern}`",
                            field.path
                        ));
                    }
                    Err(err) => {
                        errors.push(format!(
                            "field `{}` has invalid or oversized pattern `{pattern}`: {err}",
                            field.path
                        ));
                    }
                }
            }
        }
        SchemaFieldType::Integer => {
            let Some(num) = val
                .as_i64()
                .map(|i| i as f64)
                .or_else(|| val.as_u64().map(|u| u as f64))
            else {
                errors.push(format!("field `{}` must be an integer", field.path));
                return;
            };
            validate_numeric_bounds(&field.path, num, c, errors);
        }
        SchemaFieldType::Number => {
            let Some(num) = val.as_f64() else {
                errors.push(format!("field `{}` must be a number", field.path));
                return;
            };
            validate_numeric_bounds(&field.path, num, c, errors);
        }
        SchemaFieldType::Boolean => {
            if !val.is_boolean() {
                errors.push(format!("field `{}` must be a boolean", field.path));
            }
        }
        SchemaFieldType::Object => {
            let Some(obj) = val.as_object() else {
                errors.push(format!("field `{}` must be an object", field.path));
                return;
            };
            for child in &field.children {
                match obj.get(&child.key) {
                    Some(child_val) => validate_field(child, child_val, errors),
                    None => {
                        if child.required {
                            errors.push(format!("missing required field `{}`", child.path));
                        }
                    }
                }
            }
        }
        SchemaFieldType::Array => {
            let Some(arr) = val.as_array() else {
                errors.push(format!("field `{}` must be an array", field.path));
                return;
            };
            if let Some(min) = c.min_items
                && arr.len() < min
            {
                errors.push(format!(
                    "field `{}` has {} item(s), fewer than minItems {min}",
                    field.path,
                    arr.len()
                ));
            }
            if let Some(max) = c.max_items
                && arr.len() > max
            {
                errors.push(format!(
                    "field `{}` has {} item(s), exceeding maxItems {max}",
                    field.path,
                    arr.len()
                ));
            }
            if c.unique_items {
                let mut seen = Vec::with_capacity(arr.len());
                for item in arr {
                    if seen.contains(&item) {
                        errors.push(format!(
                            "field `{}` requires unique items (duplicate `{item}`)",
                            field.path
                        ));
                        break;
                    }
                    seen.push(item);
                }
            }
            if let Some(item_schema) = &field.item_schema {
                for item in arr {
                    validate_field(item_schema, item, errors);
                }
            }
        }
    }
}

fn validate_numeric_bounds(path: &str, num: f64, c: &SchemaConstraints, errors: &mut Vec<String>) {
    if let Some(min) = c.minimum
        && num < min
    {
        errors.push(format!(
            "field `{path}` value {num} is less than minimum {min}"
        ));
    }
    if let Some(max) = c.maximum
        && num > max
    {
        errors.push(format!("field `{path}` value {num} exceeds maximum {max}"));
    }
    if let Some(ex_min) = c.exclusive_minimum
        && num <= ex_min
    {
        errors.push(format!(
            "field `{path}` value {num} must be greater than {ex_min}"
        ));
    }
    if let Some(ex_max) = c.exclusive_maximum
        && num >= ex_max
    {
        errors.push(format!(
            "field `{path}` value {num} must be less than {ex_max}"
        ));
    }
}

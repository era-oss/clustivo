//! Pure-Rust Helm `values.schema.json` dynamic form schema extractor and lightweight validator (`F-12.5`).

use std::collections::BTreeSet;

use clustivo_types::{AppError, ErrorKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum JSON Schema nesting depth guarding against cyclic `$ref` or deeply nested payloads.
const MAX_SCHEMA_DEPTH: usize = 16;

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
    let resolved = resolve_ref(root, root, 0);
    let title = resolved
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let description = resolved
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let fields = extract_object_properties(root, resolved, "", 0);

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
) -> Vec<SchemaFieldDescriptor> {
    if depth >= MAX_SCHEMA_DEPTH {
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

    props
        .iter()
        .map(|(key, prop_val)| {
            let path = if parent_path.is_empty() {
                key.clone()
            } else {
                format!("{parent_path}.{key}")
            };
            extract_field(
                root,
                key,
                &path,
                prop_val,
                required.contains(key.as_str()),
                depth + 1,
            )
        })
        .collect()
}

fn extract_field<'a>(
    root: &'a Value,
    key: &str,
    path: &str,
    raw_schema: &'a Value,
    required: bool,
    depth: usize,
) -> SchemaFieldDescriptor {
    let schema = resolve_ref(root, raw_schema, depth);
    let constraints = extract_constraints(schema);
    let field_type = infer_field_type(schema, &constraints);
    let title = schema
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let description = schema
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let default_value = schema.get("default").cloned();

    let children = if field_type == SchemaFieldType::Object && depth < MAX_SCHEMA_DEPTH {
        extract_object_properties(root, schema, path, depth)
    } else {
        Vec::new()
    };

    let item_schema = if field_type == SchemaFieldType::Array && depth < MAX_SCHEMA_DEPTH {
        schema.get("items").filter(|v| v.is_object()).map(|items| {
            let item_path = format!("{path}[]");
            Box::new(extract_field(
                root,
                "items",
                &item_path,
                items,
                false,
                depth + 1,
            ))
        })
    } else {
        None
    };

    SchemaFieldDescriptor {
        key: key.to_owned(),
        path: path.to_owned(),
        title,
        description,
        field_type,
        required,
        default_value,
        constraints,
        children,
        item_schema,
    }
}

fn resolve_ref<'a>(root: &'a Value, schema: &'a Value, depth: usize) -> &'a Value {
    if depth >= MAX_SCHEMA_DEPTH {
        return schema;
    }
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str)
        && let Some(pointer) = ref_str.strip_prefix('#')
        && let Some(target) = root.pointer(pointer)
    {
        return resolve_ref(root, target, depth + 1);
    }
    schema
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

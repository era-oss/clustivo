//! Pure in-memory client-side CRD OpenAPI v3 form schema builder, JSON path accessor/mutator,
//! and value validator (`P1-2`).
//!
//! Zero I/O, zero `tokio`. Reuses Layer 0 [`clustivo_types::validate_bounded_regex`] for
//! ReDoS-bounded `pattern` validation and explicitly excludes `Secret` resources so secret
//! payloads stay masked on `InspectorTab::Secrets`.

use std::collections::{BTreeMap, HashSet};

use clustivo_types::{
    OpenApiFieldDoc, OpenApiFormFieldKind, OpenApiFormFieldNode, OpenApiFormSchema,
    OpenApiSchemaDoc, validate_bounded_regex,
};
use serde_json::Value;

/// Maximum object/array nesting depth expanded into form nodes.
pub const MAX_FORM_DEPTH: usize = 6;

/// Maximum total form field nodes emitted for a single schema.
pub const MAX_FORM_FIELDS: usize = 256;

/// Server-owned `metadata.*` fields excluded from editable CRD forms.
const SERVER_OWNED_METADATA_FIELDS: &[&str] = &[
    "managedFields",
    "uid",
    "resourceVersion",
    "creationTimestamp",
    "generation",
];

const SECRET_EXCLUDED_REASON: &str =
    "Secret resources are excluded from generic OpenAPI form rendering; use the masked Secrets tab";

/// Returns `true` when `kind` must never be rendered through the generic OpenAPI form builder.
#[must_use]
pub fn is_excluded_form_kind(kind: &str) -> bool {
    kind.trim().eq_ignore_ascii_case("Secret")
}

fn is_server_owned_field(parent_path: &[String], key: &str) -> bool {
    if parent_path.is_empty() && key == "status" {
        return true;
    }
    parent_path.len() == 1
        && parent_path[0] == "metadata"
        && SERVER_OWNED_METADATA_FIELDS.contains(&key)
}

fn excluded_secret_schema(api_version: &str, kind: &str, source_spec: &str) -> OpenApiFormSchema {
    OpenApiFormSchema {
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        description: SECRET_EXCLUDED_REASON.to_owned(),
        source_spec: source_spec.to_owned(),
        fields: Vec::new(),
        truncated: false,
    }
}

/// Parses a Kubernetes CRD OpenAPI v3 `openAPIV3Schema` or bundled schema JSON into a bounded,
/// cycle-safe [`OpenApiFormSchema`] IR ready for GUI form rendering.
///
/// Explicitly returns an empty schema for `kind == "Secret"` and skips server-owned fields
/// (`status`, `metadata.managedFields`, `metadata.uid`, `metadata.resourceVersion`,
/// `metadata.creationTimestamp`, `metadata.generation`).
#[must_use]
pub fn build_openapi_form_schema(
    api_version: &str,
    kind: &str,
    schema_json: &Value,
    source_spec: &str,
) -> OpenApiFormSchema {
    if is_excluded_form_kind(kind) {
        return excluded_secret_schema(api_version, kind, source_spec);
    }

    // Support direct schema objects as well as `{ "schema": ..., "components": ... }` bundles.
    let root_schema = if schema_json.get("properties").is_none()
        && schema_json.get("type").is_none()
        && schema_json.get("allOf").is_none()
        && schema_json.get("$ref").is_none()
        && let Some(inner) = schema_json.get("schema").filter(|v| v.is_object())
    {
        inner
    } else {
        schema_json
    };

    let mut ctx = FormBuilderCtx {
        ref_root: schema_json,
        field_count: 0,
        truncated: false,
    };
    let mut visited_refs = HashSet::new();
    let merged = merge_schema_node(root_schema, &mut ctx, &mut visited_refs, 0);

    let fields = build_object_children(
        &merged.properties,
        &merged.required,
        &[],
        &mut ctx,
        0,
        &mut visited_refs,
    );

    OpenApiFormSchema {
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        description: merged.description,
        source_spec: source_spec.to_owned(),
        fields,
        truncated: ctx.truncated,
    }
}

/// Builds an [`OpenApiFormSchema`] from an [`OpenApiSchemaDoc`], preferring `raw_schema_json`
/// when present and falling back to `doc.fields` otherwise.
#[must_use]
pub fn build_openapi_form_schema_from_doc(doc: &OpenApiSchemaDoc) -> OpenApiFormSchema {
    if is_excluded_form_kind(&doc.kind) {
        return excluded_secret_schema(&doc.api_version, &doc.kind, &doc.source_spec);
    }

    if let Some(raw) = doc.raw_schema_json.as_ref() {
        let mut schema =
            build_openapi_form_schema(&doc.api_version, &doc.kind, raw, &doc.source_spec);
        if schema.description.is_empty() && !doc.description.is_empty() {
            schema.description.clone_from(&doc.description);
        }
        return schema;
    }

    let mut field_count = 0usize;
    let mut truncated = false;
    let fields = convert_field_docs(&doc.fields, &[], 0, &mut field_count, &mut truncated);
    OpenApiFormSchema {
        api_version: doc.api_version.clone(),
        kind: doc.kind.clone(),
        description: doc.description.clone(),
        source_spec: doc.source_spec.clone(),
        fields,
        truncated,
    }
}

/// Reads a value at a nested JSON path (e.g. `["spec", "replicas"]`) from `root`.
#[must_use]
pub fn get_json_value_at_path<'a>(root: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut current = root;
    for segment in path {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

/// Sets or removes a value at a nested JSON path in `root`, creating intermediate objects as
/// needed while preserving all untouched sibling fields (e.g. `metadata`, `status`).
///
/// Passing `value = None` removes the leaf key if all parent objects exist.
/// An empty `path` is a no-op to avoid accidentally wiping the manifest root.
pub fn set_json_value_at_path(root: &mut Value, path: &[String], value: Option<Value>) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };

    match value {
        Some(new_val) => {
            if !root.is_object() {
                return;
            }
            let mut current = root;
            for segment in parents {
                let Some(map) = current.as_object_mut() else {
                    return;
                };
                if matches!(map.get(segment), None | Some(Value::Null)) {
                    map.insert(segment.clone(), Value::Object(serde_json::Map::new()));
                }
                let Some(next) = map.get_mut(segment) else {
                    return;
                };
                if !next.is_object() {
                    return;
                }
                current = next;
            }
            if let Some(map) = current.as_object_mut() {
                map.insert(last.clone(), new_val);
            }
        }
        None => {
            let mut current = root;
            for segment in parents {
                let Some(next) = current.as_object_mut().and_then(|m| m.get_mut(segment)) else {
                    return;
                };
                current = next;
            }
            if let Some(map) = current.as_object_mut() {
                map.remove(last);
            }
        }
    }
}

/// Validates manifest field values against `schema` constraints (`required`, type checks,
/// `minimum`/`maximum`, `enum`, `int_or_string`, and bounded regex `pattern`).
///
/// Returns `(field_path, error_message)` pairs. Refuses `Secret` schemas explicitly.
#[must_use]
pub fn validate_openapi_form_values(
    schema: &OpenApiFormSchema,
    doc: &Value,
) -> Vec<(String, String)> {
    if is_excluded_form_kind(&schema.kind) {
        return vec![("kind".to_owned(), SECRET_EXCLUDED_REASON.to_owned())];
    }

    let mut errors = Vec::new();
    validate_fields_recursive(&schema.fields, doc, "", &mut errors);
    errors
}

struct FormBuilderCtx<'a> {
    ref_root: &'a Value,
    field_count: usize,
    truncated: bool,
}

impl FormBuilderCtx<'_> {
    fn try_reserve_field(&mut self) -> bool {
        if self.field_count >= MAX_FORM_FIELDS {
            self.truncated = true;
            return false;
        }
        self.field_count += 1;
        true
    }
}

#[derive(Default)]
struct MergedSchema<'a> {
    schema_type: Option<String>,
    title: Option<String>,
    description: String,
    deprecated: bool,
    default_value: Option<Value>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    pattern: Option<String>,
    format: Option<String>,
    int_or_string: bool,
    preserve_unknown_fields: bool,
    enum_options: Option<Vec<String>>,
    properties: BTreeMap<String, &'a Value>,
    required: HashSet<String>,
    items: Option<&'a Value>,
    has_additional_properties: bool,
}

fn unescape_json_pointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

fn resolve_local_ref<'a>(ref_root: &'a Value, ref_str: &str) -> Option<&'a Value> {
    let pointer = ref_str.strip_prefix("#/")?;
    let mut current = ref_root;
    for raw_seg in pointer.split('/') {
        let seg = unescape_json_pointer_token(raw_seg);
        current = current.as_object()?.get(&seg)?;
    }
    Some(current)
}

fn merge_schema_node<'a>(
    node: &'a Value,
    ctx: &mut FormBuilderCtx<'a>,
    visited_refs: &mut HashSet<String>,
    depth: usize,
) -> MergedSchema<'a> {
    let mut out = MergedSchema::default();
    let Some(obj) = node.as_object() else {
        return out;
    };

    if depth > MAX_FORM_DEPTH {
        ctx.truncated = true;
        return out;
    }

    // Resolve `$ref` first (branch-scoped cycle guard so shared non-cyclic siblings expand).
    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        if visited_refs.contains(ref_str) {
            ctx.truncated = true;
            return out;
        }
        if let Some(target) = resolve_local_ref(ctx.ref_root, ref_str) {
            visited_refs.insert(ref_str.to_owned());
            out = merge_schema_node(target, ctx, visited_refs, depth + 1);
            visited_refs.remove(ref_str);
        }
    }

    // Merge `allOf` entries (commonly used in K8s OpenAPI v3 for `$ref` + `description`).
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            let sub_merged = merge_schema_node(sub, ctx, visited_refs, depth + 1);
            apply_merged_defaults(&mut out, sub_merged);
        }
    }

    // Local properties override referenced/allOf metadata.
    if let Some(t) = obj.get("type").and_then(Value::as_str) {
        out.schema_type = Some(t.to_owned());
    }
    if let Some(title) = obj.get("title").and_then(Value::as_str) {
        out.title = Some(title.to_owned());
    }
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        out.description = desc.to_owned();
    }
    if let Some(dep) = obj.get("deprecated").and_then(Value::as_bool) {
        out.deprecated = dep;
    }
    if let Some(def) = obj.get("default") {
        out.default_value = Some(def.clone());
    }
    if let Some(min) = obj.get("minimum").and_then(Value::as_f64) {
        out.minimum = Some(min);
    }
    if let Some(max) = obj.get("maximum").and_then(Value::as_f64) {
        out.maximum = Some(max);
    }
    if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
        out.pattern = Some(pat.to_owned());
    }
    if let Some(fmt) = obj.get("format").and_then(Value::as_str) {
        out.format = Some(fmt.to_owned());
    }
    if obj
        .get("x-kubernetes-int-or-string")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.int_or_string = true;
    }
    if obj
        .get("x-kubernetes-preserve-unknown-fields")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.preserve_unknown_fields = true;
    }
    if let Some(enum_arr) = obj.get("enum").and_then(Value::as_array) {
        let options: Vec<String> = enum_arr.iter().filter_map(json_scalar_to_string).collect();
        if !options.is_empty() {
            out.enum_options = Some(options);
        }
    }
    if let Some(req_arr) = obj.get("required").and_then(Value::as_array) {
        for item in req_arr {
            if let Some(name) = item.as_str() {
                out.required.insert(name.to_owned());
            }
        }
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            out.properties.insert(k.clone(), v);
        }
    }
    if let Some(items) = obj.get("items") {
        out.items = Some(items);
    }
    if let Some(addl) = obj.get("additionalProperties")
        && (addl.is_object() || addl.as_bool() == Some(true))
    {
        out.has_additional_properties = true;
    }

    out
}

fn apply_merged_defaults<'a>(dst: &mut MergedSchema<'a>, src: MergedSchema<'a>) {
    if dst.schema_type.is_none() {
        dst.schema_type = src.schema_type;
    }
    if dst.title.is_none() {
        dst.title = src.title;
    }
    if dst.description.is_empty() && !src.description.is_empty() {
        dst.description = src.description;
    }
    dst.deprecated |= src.deprecated;
    if dst.default_value.is_none() {
        dst.default_value = src.default_value;
    }
    if dst.minimum.is_none() {
        dst.minimum = src.minimum;
    }
    if dst.maximum.is_none() {
        dst.maximum = src.maximum;
    }
    if dst.pattern.is_none() {
        dst.pattern = src.pattern;
    }
    if dst.format.is_none() {
        dst.format = src.format;
    }
    dst.int_or_string |= src.int_or_string;
    dst.preserve_unknown_fields |= src.preserve_unknown_fields;
    if dst.enum_options.is_none() {
        dst.enum_options = src.enum_options;
    }
    for (k, v) in src.properties {
        dst.properties.entry(k).or_insert(v);
    }
    dst.required.extend(src.required);
    if dst.items.is_none() {
        dst.items = src.items;
    }
    dst.has_additional_properties |= src.has_additional_properties;
}

fn build_object_children<'a>(
    properties: &BTreeMap<String, &'a Value>,
    required_set: &HashSet<String>,
    parent_path: &[String],
    ctx: &mut FormBuilderCtx<'a>,
    depth: usize,
    visited_refs: &mut HashSet<String>,
) -> Vec<OpenApiFormFieldNode> {
    let mut nodes = Vec::new();
    for (key, prop_val) in properties {
        if is_server_owned_field(parent_path, key) {
            continue;
        }
        if !ctx.try_reserve_field() {
            break;
        }
        let mut path = parent_path.to_vec();
        path.push(key.clone());
        let required = required_set.contains(key);
        let node = build_field_node(key, path, required, prop_val, ctx, depth, visited_refs);
        nodes.push(node);
    }
    nodes
}

fn build_field_node<'a>(
    key: &str,
    path: Vec<String>,
    required: bool,
    prop_val: &'a Value,
    ctx: &mut FormBuilderCtx<'a>,
    depth: usize,
    visited_refs: &mut HashSet<String>,
) -> OpenApiFormFieldNode {
    let merged = merge_schema_node(prop_val, ctx, visited_refs, depth);
    let field_kind = resolve_field_kind(&merged, &path, ctx, depth, visited_refs);

    OpenApiFormFieldNode {
        path,
        key: key.to_owned(),
        title: merged.title,
        description: merged.description,
        required,
        deprecated: merged.deprecated,
        default_value: merged.default_value,
        minimum: merged.minimum,
        maximum: merged.maximum,
        pattern: merged.pattern,
        format: merged.format,
        int_or_string: merged.int_or_string,
        field_kind,
    }
}

fn resolve_field_kind<'a>(
    merged: &MergedSchema<'a>,
    path: &[String],
    ctx: &mut FormBuilderCtx<'a>,
    depth: usize,
    visited_refs: &mut HashSet<String>,
) -> OpenApiFormFieldKind {
    if merged.int_or_string {
        return OpenApiFormFieldKind::String;
    }
    if let Some(options) = &merged.enum_options {
        return OpenApiFormFieldKind::Enum {
            options: options.clone(),
        };
    }

    match merged.schema_type.as_deref() {
        Some("string") => OpenApiFormFieldKind::String,
        Some("integer") => OpenApiFormFieldKind::Integer,
        Some("number") => OpenApiFormFieldKind::Number,
        Some("boolean") => OpenApiFormFieldKind::Boolean,
        Some("array") => resolve_array_kind(merged.items, ctx, depth, visited_refs),
        Some("object") => resolve_object_kind(merged, path, ctx, depth, visited_refs),
        _ => {
            if !merged.properties.is_empty() || merged.has_additional_properties {
                resolve_object_kind(merged, path, ctx, depth, visited_refs)
            } else if merged.items.is_some() {
                resolve_array_kind(merged.items, ctx, depth, visited_refs)
            } else {
                OpenApiFormFieldKind::RawJson
            }
        }
    }
}

fn resolve_array_kind<'a>(
    items: Option<&'a Value>,
    ctx: &mut FormBuilderCtx<'a>,
    depth: usize,
    visited_refs: &mut HashSet<String>,
) -> OpenApiFormFieldKind {
    let Some(item_schema) = items else {
        return OpenApiFormFieldKind::StringArray;
    };
    let item_merged = merge_schema_node(item_schema, ctx, visited_refs, depth + 1);
    if !item_merged.properties.is_empty() {
        if depth + 1 >= MAX_FORM_DEPTH {
            ctx.truncated = true;
            return OpenApiFormFieldKind::RawJson;
        }
        // Item field paths are relative to each element object inside the array.
        let item_fields = build_object_children(
            &item_merged.properties,
            &item_merged.required,
            &[],
            ctx,
            depth + 1,
            visited_refs,
        );
        OpenApiFormFieldKind::ObjectArray { item_fields }
    } else if matches!(item_merged.schema_type.as_deref(), Some("string") | None)
        && !item_merged.has_additional_properties
    {
        OpenApiFormFieldKind::StringArray
    } else {
        OpenApiFormFieldKind::RawJson
    }
}

fn resolve_object_kind<'a>(
    merged: &MergedSchema<'a>,
    path: &[String],
    ctx: &mut FormBuilderCtx<'a>,
    depth: usize,
    visited_refs: &mut HashSet<String>,
) -> OpenApiFormFieldKind {
    if !merged.properties.is_empty() {
        if depth + 1 >= MAX_FORM_DEPTH {
            ctx.truncated = true;
            return OpenApiFormFieldKind::RawJson;
        }
        let children = build_object_children(
            &merged.properties,
            &merged.required,
            path,
            ctx,
            depth + 1,
            visited_refs,
        );
        OpenApiFormFieldKind::Object { children }
    } else if merged.has_additional_properties {
        OpenApiFormFieldKind::KeyValueMap
    } else {
        let _ = merged.preserve_unknown_fields;
        OpenApiFormFieldKind::RawJson
    }
}

fn convert_field_docs(
    docs: &[OpenApiFieldDoc],
    parent_path: &[String],
    depth: usize,
    field_count: &mut usize,
    truncated: &mut bool,
) -> Vec<OpenApiFormFieldNode> {
    let mut nodes = Vec::new();
    for doc in docs {
        if is_server_owned_field(parent_path, &doc.name) {
            continue;
        }
        if *field_count >= MAX_FORM_FIELDS {
            *truncated = true;
            break;
        }
        *field_count += 1;

        let mut path = parent_path.to_vec();
        path.push(doc.name.clone());

        let field_kind = if !doc.enum_values.is_empty() {
            OpenApiFormFieldKind::Enum {
                options: doc.enum_values.clone(),
            }
        } else if !doc.children.is_empty() {
            if depth + 1 >= MAX_FORM_DEPTH {
                *truncated = true;
                OpenApiFormFieldKind::RawJson
            } else if doc.field_type.starts_with("[]") {
                let item_fields =
                    convert_field_docs(&doc.children, &[], depth + 1, field_count, truncated);
                OpenApiFormFieldKind::ObjectArray { item_fields }
            } else {
                let children =
                    convert_field_docs(&doc.children, &path, depth + 1, field_count, truncated);
                OpenApiFormFieldKind::Object { children }
            }
        } else {
            let lower = doc.field_type.trim().to_ascii_lowercase();
            match lower.as_str() {
                "string" | "intstr" | "int-or-string" | "integer/string" => {
                    OpenApiFormFieldKind::String
                }
                "integer" | "int" | "int32" | "int64" => OpenApiFormFieldKind::Integer,
                "number" | "float" | "double" => OpenApiFormFieldKind::Number,
                "boolean" | "bool" => OpenApiFormFieldKind::Boolean,
                s if s.starts_with("map[") => OpenApiFormFieldKind::KeyValueMap,
                "[]integer" | "[]int" | "[]int32" | "[]int64" | "[]number" | "[]float"
                | "[]double" | "[]boolean" | "[]bool" => OpenApiFormFieldKind::RawJson,
                s if s.starts_with("[]") => OpenApiFormFieldKind::StringArray,
                _ => OpenApiFormFieldKind::RawJson,
            }
        };

        nodes.push(OpenApiFormFieldNode {
            path,
            key: doc.name.clone(),
            title: None,
            description: doc.description.clone(),
            required: doc.required,
            deprecated: doc.deprecated,
            default_value: None,
            minimum: None,
            maximum: None,
            pattern: None,
            format: None,
            int_or_string: doc.field_type.eq_ignore_ascii_case("intstr")
                || doc.field_type.eq_ignore_ascii_case("int-or-string")
                || doc.field_type.eq_ignore_ascii_case("integer/string"),
            field_kind,
        });
    }
    nodes
}

fn format_field_path(prefix: &str, path: &[String]) -> String {
    let joined = path.join(".");
    if prefix.is_empty() {
        joined
    } else if joined.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}.{joined}")
    }
}

fn validate_fields_recursive(
    fields: &[OpenApiFormFieldNode],
    root: &Value,
    prefix: &str,
    errors: &mut Vec<(String, String)>,
) {
    for node in fields {
        let full_path = format_field_path(prefix, &node.path);
        let value = get_json_value_at_path(root, &node.path);

        let Some(val) = value.filter(|v| !v.is_null()) else {
            if node.required {
                errors.push((full_path, "required field is missing".to_owned()));
            }
            continue;
        };

        if node.int_or_string {
            match val {
                Value::String(s) => {
                    if let Some(pat) = node.pattern.as_deref() {
                        check_pattern(&full_path, pat, s, errors);
                    }
                    if let Ok(parsed) = s.parse::<f64>() {
                        check_numeric_bounds(&full_path, parsed, node, errors);
                    }
                }
                Value::Number(n) if n.is_i64() || n.is_u64() => {
                    if let Some(f) = n.as_f64() {
                        check_numeric_bounds(&full_path, f, node, errors);
                    }
                }
                _ => {
                    errors.push((full_path, "expected integer or string".to_owned()));
                }
            }
            continue;
        }

        match &node.field_kind {
            OpenApiFormFieldKind::String => match val.as_str() {
                Some(s) => {
                    if let Some(pat) = node.pattern.as_deref() {
                        check_pattern(&full_path, pat, s, errors);
                    }
                }
                None => errors.push((full_path, "expected string".to_owned())),
            },
            OpenApiFormFieldKind::Integer => match val.as_number() {
                Some(n) if n.is_i64() || n.is_u64() => {
                    if let Some(f) = n.as_f64() {
                        check_numeric_bounds(&full_path, f, node, errors);
                    }
                }
                _ => errors.push((full_path, "expected integer".to_owned())),
            },
            OpenApiFormFieldKind::Number => match val.as_f64() {
                Some(f) => check_numeric_bounds(&full_path, f, node, errors),
                None => errors.push((full_path, "expected number".to_owned())),
            },
            OpenApiFormFieldKind::Boolean => {
                if !val.is_boolean() {
                    errors.push((full_path, "expected boolean".to_owned()));
                }
            }
            OpenApiFormFieldKind::Enum { options } => match json_scalar_to_string(val) {
                Some(s) if options.iter().any(|opt| opt == &s) => {}
                Some(s) => errors.push((
                    full_path,
                    format!(
                        "value `{s}` is not in allowed enum values: {}",
                        options.join(", ")
                    ),
                )),
                None => errors.push((full_path, "expected scalar enum value".to_owned())),
            },
            OpenApiFormFieldKind::StringArray => match val.as_array() {
                Some(arr) => {
                    for (idx, item) in arr.iter().enumerate() {
                        if !item.is_string() {
                            errors.push((
                                format!("{full_path}[{idx}]"),
                                "expected string item".to_owned(),
                            ));
                        }
                    }
                }
                None => errors.push((full_path, "expected array".to_owned())),
            },
            OpenApiFormFieldKind::Object { children } => {
                if !val.is_object() {
                    errors.push((full_path, "expected object".to_owned()));
                } else {
                    validate_fields_recursive(children, root, prefix, errors);
                }
            }
            OpenApiFormFieldKind::ObjectArray { item_fields } => match val.as_array() {
                Some(arr) => {
                    for (idx, item) in arr.iter().enumerate() {
                        let item_prefix = format!("{full_path}[{idx}]");
                        if !item.is_object() {
                            errors.push((item_prefix, "expected object item".to_owned()));
                        } else {
                            validate_fields_recursive(item_fields, item, &item_prefix, errors);
                        }
                    }
                }
                None => errors.push((full_path, "expected array".to_owned())),
            },
            OpenApiFormFieldKind::KeyValueMap => {
                if !val.is_object() {
                    errors.push((full_path, "expected key-value object map".to_owned()));
                }
            }
            OpenApiFormFieldKind::RawJson => {}
        }
    }
}

fn check_pattern(path: &str, pattern: &str, value: &str, errors: &mut Vec<(String, String)>) {
    match validate_bounded_regex(pattern, value) {
        Ok(true) => {}
        Ok(false) => errors.push((
            path.to_owned(),
            format!("value does not match pattern `{pattern}`"),
        )),
        Err(err) => errors.push((path.to_owned(), format!("invalid pattern: {err}"))),
    }
}

fn check_numeric_bounds(
    path: &str,
    value: f64,
    node: &OpenApiFormFieldNode,
    errors: &mut Vec<(String, String)>,
) {
    if let Some(min) = node.minimum
        && value < min
    {
        errors.push((
            path.to_owned(),
            format!("value {value} is below minimum {min}"),
        ));
    }
    if let Some(max) = node.maximum
        && value > max
    {
        errors.push((
            path.to_owned(),
            format!("value {value} exceeds maximum {max}"),
        ));
    }
}

fn json_scalar_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numeric_and_bool_arrays_map_to_raw_json_and_int_or_string_doc_is_supported() {
        let schema_json = json!({
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "ports": { "type": "array", "items": { "type": "integer" } },
                        "weights": { "type": "array", "items": { "type": "number" } },
                        "flags": { "type": "array", "items": { "type": "boolean" } }
                    }
                }
            }
        });
        let schema = build_openapi_form_schema("example.io/v1", "Widget", &schema_json, "crd");
        let spec_fields = match &schema.fields[0].field_kind {
            OpenApiFormFieldKind::Object { children } => children,
            other => panic!("expected Object, got {other:?}"),
        };
        for name in ["ports", "weights", "flags"] {
            let f = spec_fields.iter().find(|n| n.key == name).unwrap();
            assert_eq!(f.field_kind, OpenApiFormFieldKind::RawJson);
        }
        let doc_val = json!({ "spec": { "ports": [80, 443], "weights": [0.5], "flags": [true] } });
        assert!(validate_openapi_form_values(&schema, &doc_val).is_empty());

        let doc = OpenApiSchemaDoc {
            api_version: "example.io/v1".to_owned(),
            kind: "Widget".to_owned(),
            fields: vec![OpenApiFieldDoc {
                name: "targetPort".to_owned(),
                field_type: "int-or-string".to_owned(),
                ..OpenApiFieldDoc::default()
            }],
            ..OpenApiSchemaDoc::default()
        };
        let from_doc = build_openapi_form_schema_from_doc(&doc);
        assert!(from_doc.fields[0].int_or_string);
        assert_eq!(from_doc.fields[0].field_kind, OpenApiFormFieldKind::String);
    }
}

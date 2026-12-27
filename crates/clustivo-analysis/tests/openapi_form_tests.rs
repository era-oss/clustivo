use clustivo_analysis::{
    MAX_FORM_DEPTH, MAX_FORM_FIELDS, build_openapi_form_schema, build_openapi_form_schema_from_doc,
    get_json_value_at_path, is_excluded_form_kind, set_json_value_at_path,
    validate_openapi_form_values,
};
use clustivo_types::{
    ClusterId, OpenApiFieldDoc, OpenApiFormFieldKind, OpenApiFormFieldNode, OpenApiSchemaDoc,
};
use serde_json::{Value, json};

fn find_field<'a>(fields: &'a [OpenApiFormFieldNode], key: &str) -> &'a OpenApiFormFieldNode {
    fields
        .iter()
        .find(|f| f.key == key)
        .unwrap_or_else(|| panic!("missing field `{key}`"))
}

fn path_vec(segs: &[&str]) -> Vec<String> {
    segs.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn builds_nested_crd_schema_with_refs_allof_and_extensions() {
    let raw = json!({
        "schema": {
            "type": "object",
            "description": "Widget custom resource",
            "properties": {
                "metadata": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "uid": { "type": "string" },
                        "resourceVersion": { "type": "string" },
                        "managedFields": { "type": "array", "items": { "type": "object" } },
                        "creationTimestamp": { "type": "string" },
                        "generation": { "type": "integer" }
                    }
                },
                "status": {
                    "type": "object",
                    "properties": {
                        "phase": { "type": "string" }
                    }
                },
                "spec": {
                    "type": "object",
                    "required": ["name", "mode"],
                    "properties": {
                        "name": {
                            "type": "string",
                            "pattern": "^[a-z0-9-]+$",
                            "description": "DNS-safe widget name"
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["fast", "safe", "audit"],
                            "default": "safe"
                        },
                        "replicas": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 10,
                            "default": 2
                        },
                        "ratio": {
                            "type": "number",
                            "minimum": 0.0,
                            "maximum": 1.0
                        },
                        "enabled": {
                            "type": "boolean",
                            "default": true
                        },
                        "targetPort": {
                            "x-kubernetes-int-or-string": true,
                            "minimum": 1,
                            "maximum": 65535
                        },
                        "tags": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "labels": {
                            "type": "object",
                            "additionalProperties": { "type": "string" }
                        },
                        "primaryEndpoint": {
                            "description": "Primary endpoint",
                            "allOf": [{ "$ref": "#/components/schemas/Endpoint" }]
                        },
                        "fallbackEndpoint": {
                            "description": "Fallback endpoint (shared non-cyclic ref)",
                            "allOf": [{ "$ref": "#/components/schemas/Endpoint" }]
                        },
                        "routes": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["host"],
                                "properties": {
                                    "host": { "type": "string", "pattern": "^[a-z0-9.-]+$" },
                                    "weight": { "type": "integer", "minimum": 0, "maximum": 100 }
                                }
                            }
                        },
                        "legacyFlag": {
                            "type": "boolean",
                            "deprecated": true
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "Endpoint": {
                    "type": "object",
                    "required": ["url"],
                    "properties": {
                        "url": { "type": "string" },
                        "timeoutSeconds": { "type": "integer", "minimum": 1 }
                    }
                }
            }
        }
    });

    let schema = build_openapi_form_schema("example.io/v1", "Widget", &raw, "openapi/v3");
    assert_eq!(schema.api_version, "example.io/v1");
    assert_eq!(schema.kind, "Widget");
    assert_eq!(schema.description, "Widget custom resource");
    assert!(!schema.truncated);

    // Server-owned root and metadata fields must be skipped.
    assert!(schema.fields.iter().all(|f| f.key != "status"));
    let metadata = find_field(&schema.fields, "metadata");
    let OpenApiFormFieldKind::Object {
        children: meta_children,
    } = &metadata.field_kind
    else {
        panic!("metadata should be Object");
    };
    let meta_keys: Vec<&str> = meta_children.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(meta_keys, vec!["name"]);

    let spec = find_field(&schema.fields, "spec");
    let OpenApiFormFieldKind::Object { children } = &spec.field_kind else {
        panic!("spec should be Object");
    };

    let mode = find_field(children, "mode");
    assert!(mode.required);
    assert_eq!(mode.default_value, Some(json!("safe")));
    assert_eq!(
        mode.field_kind,
        OpenApiFormFieldKind::Enum {
            options: vec!["fast".to_owned(), "safe".to_owned(), "audit".to_owned()]
        }
    );

    let target_port = find_field(children, "targetPort");
    assert!(target_port.int_or_string);
    assert_eq!(target_port.field_kind, OpenApiFormFieldKind::String);

    assert_eq!(
        find_field(children, "tags").field_kind,
        OpenApiFormFieldKind::StringArray
    );
    assert_eq!(
        find_field(children, "labels").field_kind,
        OpenApiFormFieldKind::KeyValueMap
    );
    assert!(find_field(children, "legacyFlag").deprecated);

    // Shared non-cyclic sibling `$ref` must expand for BOTH primaryEndpoint and fallbackEndpoint.
    for ref_key in ["primaryEndpoint", "fallbackEndpoint"] {
        let ep = find_field(children, ref_key);
        let OpenApiFormFieldKind::Object {
            children: ep_children,
        } = &ep.field_kind
        else {
            panic!("{ref_key} should expand to Object");
        };
        assert!(find_field(ep_children, "url").required);
        assert_eq!(
            find_field(ep_children, "timeoutSeconds").field_kind,
            OpenApiFormFieldKind::Integer
        );
    }

    let routes = find_field(children, "routes");
    let OpenApiFormFieldKind::ObjectArray { item_fields } = &routes.field_kind else {
        panic!("routes should be ObjectArray");
    };
    let host = find_field(item_fields, "host");
    assert!(host.required);
    assert_eq!(host.path, path_vec(&["host"]));
}

#[test]
fn get_set_and_validate_manifest_values_including_pattern_redos_safety() {
    let raw = json!({
        "type": "object",
        "properties": {
            "spec": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "pattern": "^[a-z0-9-]+$" },
                    "mode": { "type": "string", "enum": ["dev", "prod"] },
                    "replicas": { "type": "integer", "minimum": 1, "maximum": 5 },
                    "enabled": { "type": "boolean" },
                    "port": { "x-kubernetes-int-or-string": true, "minimum": 1, "maximum": 65535 },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "annotations": { "type": "object", "additionalProperties": { "type": "string" } },
                    "routes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["host"],
                            "properties": {
                                "host": { "type": "string", "pattern": "^[a-z0-9.-]+$" }
                            }
                        }
                    },
                    "unsafePattern": {
                        "type": "string",
                        "pattern": "a{1000}{1000}"
                    },
                    "oversizedPattern": {
                        "type": "string",
                        "pattern": "x".repeat(300)
                    }
                }
            }
        }
    });

    let schema = build_openapi_form_schema("example.io/v1", "Widget", &raw, "openapi/v3");

    let mut manifest = json!({
        "apiVersion": "example.io/v1",
        "kind": "Widget",
        "metadata": { "name": "demo", "namespace": "default" },
        "status": { "ready": true }
    });

    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "name"]),
        Some(json!("widget-1")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "mode"]),
        Some(json!("prod")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "replicas"]),
        Some(json!(3)),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "enabled"]),
        Some(json!(true)),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "port"]),
        Some(json!("8080")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "tags"]),
        Some(json!(["alpha", "beta"])),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "annotations"]),
        Some(json!({ "team": "platform" })),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "routes"]),
        Some(json!([{ "host": "app.example.com" }])),
    );

    assert_eq!(
        get_json_value_at_path(&manifest, &path_vec(&["spec", "name"])),
        Some(&json!("widget-1"))
    );
    assert_eq!(
        get_json_value_at_path(&manifest, &path_vec(&["status", "ready"])),
        Some(&json!(true))
    );
    assert!(validate_openapi_form_values(&schema, &manifest).is_empty());

    // Mutate fields to invalid values and verify diagnostics.
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "name"]),
        Some(json!("BAD_NAME!")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "mode"]),
        Some(json!("staging")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "replicas"]),
        Some(json!(99)),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "routes"]),
        Some(json!([{ "host": "bad host!" }, {}])),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "unsafePattern"]),
        Some(json!("aaa")),
    );
    set_json_value_at_path(
        &mut manifest,
        &path_vec(&["spec", "oversizedPattern"]),
        Some(json!("x")),
    );

    let errors = validate_openapi_form_values(&schema, &manifest);
    let err_paths: Vec<&str> = errors.iter().map(|(p, _)| p.as_str()).collect();
    assert!(err_paths.contains(&"spec.name"));
    assert!(err_paths.contains(&"spec.mode"));
    assert!(err_paths.contains(&"spec.replicas"));
    assert!(err_paths.contains(&"spec.routes[0].host"));
    assert!(err_paths.contains(&"spec.routes[1].host"));
    assert!(err_paths.contains(&"spec.unsafePattern"));
    assert!(err_paths.contains(&"spec.oversizedPattern"));

    // Remove a leaf field without disturbing siblings.
    set_json_value_at_path(&mut manifest, &path_vec(&["spec", "mode"]), None);
    assert_eq!(
        get_json_value_at_path(&manifest, &path_vec(&["spec", "mode"])),
        None
    );
    assert_eq!(
        get_json_value_at_path(&manifest, &path_vec(&["spec", "replicas"])),
        Some(&json!(99))
    );
}

#[test]
fn secret_kind_is_explicitly_refused_in_builder_and_validator() {
    assert!(is_excluded_form_kind("Secret"));
    assert!(is_excluded_form_kind(" secret "));
    assert!(!is_excluded_form_kind("ConfigMap"));

    let raw = json!({
        "type": "object",
        "properties": {
            "data": { "type": "object", "additionalProperties": { "type": "string" } }
        }
    });
    let schema = build_openapi_form_schema("v1", "Secret", &raw, "openapi/v3");
    assert!(schema.fields.is_empty());
    assert!(schema.description.contains("Secrets"));

    let doc = OpenApiSchemaDoc {
        cluster_id: ClusterId::new("c1"),
        api_version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        description: "Secret holds sensitive data".to_owned(),
        fields: vec![OpenApiFieldDoc {
            name: "data".to_owned(),
            field_type: "map[string]string".to_owned(),
            description: "Secret data".to_owned(),
            required: false,
            deprecated: false,
            enum_values: Vec::new(),
            children: Vec::new(),
        }],
        source_spec: "builtin".to_owned(),
        raw_schema_json: Some(raw),
    };
    let from_doc = build_openapi_form_schema_from_doc(&doc);
    assert!(from_doc.fields.is_empty());

    let val_errors = validate_openapi_form_values(&schema, &json!({ "kind": "Secret" }));
    assert!(!val_errors.is_empty());
    assert_eq!(val_errors[0].0, "kind");
}

#[test]
fn enforces_depth_cycle_and_field_count_bounds() {
    // Self-referential recursive schema must terminate without overflowing stack.
    let cyclic = json!({
        "schema": { "$ref": "#/components/schemas/Node" },
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "next": { "$ref": "#/components/schemas/Node" }
                    }
                }
            }
        }
    });
    let cyclic_schema = build_openapi_form_schema("example.io/v1", "Node", &cyclic, "openapi/v3");
    assert!(cyclic_schema.truncated);
    assert!(!cyclic_schema.fields.is_empty());

    // Deep nesting beyond MAX_FORM_DEPTH must truncate cleanly.
    let mut deep = json!({ "type": "string" });
    for i in 0..=(MAX_FORM_DEPTH + 3) {
        deep = json!({
            "type": "object",
            "properties": {
                format!("l{i}"): deep
            }
        });
    }
    let deep_schema = build_openapi_form_schema("example.io/v1", "Deep", &deep, "openapi/v3");
    assert!(deep_schema.truncated);

    // Wide object exceeding MAX_FORM_FIELDS must cap emitted nodes.
    let mut props = serde_json::Map::new();
    for i in 0..(MAX_FORM_FIELDS + 40) {
        props.insert(format!("field_{i:03}"), json!({ "type": "string" }));
    }
    let wide = Value::Object(
        [
            ("type".to_owned(), json!("object")),
            ("properties".to_owned(), Value::Object(props)),
        ]
        .into_iter()
        .collect(),
    );
    let wide_schema = build_openapi_form_schema("example.io/v1", "Wide", &wide, "openapi/v3");
    assert!(wide_schema.truncated);
    assert_eq!(wide_schema.fields.len(), MAX_FORM_FIELDS);
}

#[test]
fn fallback_builder_uses_field_docs_when_raw_schema_absent() {
    let doc = OpenApiSchemaDoc {
        cluster_id: ClusterId::new("c1"),
        api_version: "example.io/v1".to_owned(),
        kind: "Cache".to_owned(),
        description: "Cache resource".to_owned(),
        source_spec: "builtin".to_owned(),
        raw_schema_json: None,
        fields: vec![
            OpenApiFieldDoc {
                name: "status".to_owned(),
                field_type: "object".to_owned(),
                description: "ignored".to_owned(),
                required: false,
                deprecated: false,
                enum_values: Vec::new(),
                children: Vec::new(),
            },
            OpenApiFieldDoc {
                name: "spec".to_owned(),
                field_type: "object".to_owned(),
                description: "Cache spec".to_owned(),
                required: true,
                deprecated: false,
                enum_values: Vec::new(),
                children: vec![
                    OpenApiFieldDoc {
                        name: "size".to_owned(),
                        field_type: "integer".to_owned(),
                        description: "Node count".to_owned(),
                        required: true,
                        deprecated: false,
                        enum_values: Vec::new(),
                        children: Vec::new(),
                    },
                    OpenApiFieldDoc {
                        name: "tier".to_owned(),
                        field_type: "string".to_owned(),
                        description: "Tier".to_owned(),
                        required: false,
                        deprecated: false,
                        enum_values: vec!["std".to_owned(), "pro".to_owned()],
                        children: Vec::new(),
                    },
                ],
            },
        ],
    };

    let schema = build_openapi_form_schema_from_doc(&doc);
    assert_eq!(schema.fields.len(), 1);
    let spec = find_field(&schema.fields, "spec");
    let OpenApiFormFieldKind::Object { children } = &spec.field_kind else {
        panic!("spec should be Object");
    };
    assert_eq!(
        find_field(children, "size").field_kind,
        OpenApiFormFieldKind::Integer
    );
    assert_eq!(
        find_field(children, "tier").field_kind,
        OpenApiFormFieldKind::Enum {
            options: vec!["std".to_owned(), "pro".to_owned()]
        }
    );
}

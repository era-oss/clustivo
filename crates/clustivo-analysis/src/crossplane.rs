//! Pure in-memory Crossplane Composition / Claim / XR / Function / Managed Resource DAG
//! builder, health/error propagation analyzer, orphan/stuck detector, and topological layout
//! engine (`:crossplane`).
//!
//! 100% pure-Rust, zero `tokio`, zero I/O per `AGENTS.md`.

use std::collections::{BTreeMap, HashMap, HashSet};

use clustivo_types::{
    ClusterId, CrossplaneCompositionSummary, CrossplaneCondition, CrossplaneEdge,
    CrossplaneEventRow, CrossplaneKpis, CrossplaneNode, CrossplaneNodeKind,
    CrossplanePackageSummary, CrossplanePipelineStep, CrossplaneRelationKind, CrossplaneReport,
    CrossplaneXrdSummary, HealthLevel, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str};

const NODE_W: f32 = 216.0;
const NODE_H: f32 = 74.0;
const LAYER_X_STEP: f32 = 264.0;
const LAYER_X_ORIGIN: f32 = 32.0;
const ROW_Y_STEP: f32 = 98.0;
const ROW_Y_ORIGIN: f32 = 56.0;

/// Inputs for pure Crossplane DAG analysis.
#[derive(Clone, Debug)]
pub struct CrossplaneAnalysisInput<'a> {
    pub cluster_id: &'a ClusterId,
    pub installed: bool,
    pub namespace: Option<&'a str>,
    pub now_epoch_ms: i64,
    pub xrds: &'a [Value],
    pub compositions: &'a [Value],
    pub providers: &'a [Value],
    pub functions: &'a [Value],
    pub provider_configs: &'a [Value],
    pub claims: &'a [Value],
    pub xrs: &'a [Value],
    pub managed_resources: &'a [Value],
    pub events: &'a [Value],
}

/// Analyzes raw Crossplane objects into a full positioned DAG report with error propagation,
/// cycle detection, orphan/stuck classification, and KPIs.
#[must_use]
pub fn analyze_crossplane_raw(input: &CrossplaneAnalysisInput<'_>) -> CrossplaneReport {
    let installed = input.installed
        || !input.xrds.is_empty()
        || !input.compositions.is_empty()
        || !input.providers.is_empty()
        || !input.functions.is_empty()
        || !input.claims.is_empty()
        || !input.xrs.is_empty()
        || !input.managed_resources.is_empty();

    let mut nodes: Vec<CrossplaneNode> = Vec::new();
    let mut node_idx_by_id: HashMap<String, usize> = HashMap::new();
    let mut edges: Vec<CrossplaneEdge> = Vec::new();
    let mut edge_seen: HashSet<(String, String, CrossplaneRelationKind)> = HashSet::new();

    let mut providers_out: Vec<CrossplanePackageSummary> = Vec::new();
    let mut functions_out: Vec<CrossplanePackageSummary> = Vec::new();
    let mut xrds_out: Vec<CrossplaneXrdSummary> = Vec::new();
    let mut compositions_out: Vec<CrossplaneCompositionSummary> = Vec::new();

    // Lookup indexes for graph resolution.
    let mut provider_node_by_name: HashMap<String, String> = HashMap::new();
    let mut provider_node_by_group_hint: HashMap<String, String> = HashMap::new();
    let mut function_node_by_name: HashMap<String, String> = HashMap::new();
    let mut function_health_by_name: HashMap<String, HealthLevel> = HashMap::new();
    let mut pc_node_by_name: HashMap<String, String> = HashMap::new();
    let mut comp_node_by_name: HashMap<String, String> = HashMap::new();
    let mut comp_steps_by_comp: HashMap<String, Vec<(String, String)>> = HashMap::new(); // comp -> [(step_name, step_node_id)]
    let mut xr_node_by_name: HashMap<String, String> = HashMap::new();
    let mut xr_node_by_gkn: HashMap<(String, String, String), String> = HashMap::new();
    let mut mr_node_by_gkn: HashMap<(String, String, String), String> = HashMap::new();
    let mut mr_node_by_name: HashMap<String, String> = HashMap::new();
    let mut xrd_by_xr_kind: HashMap<(String, String), String> = HashMap::new(); // (group, kind) -> xrd_name
    let mut xrd_by_claim_kind: HashMap<(String, String), String> = HashMap::new(); // (group, claim_kind) -> xrd_name
    let mut step_to_managed_targets: HashSet<String> = HashSet::new();

    let push_node = |node: CrossplaneNode,
                     nodes_vec: &mut Vec<CrossplaneNode>,
                     idx_map: &mut HashMap<String, usize>| {
        if let Some(&existing) = idx_map.get(&node.id) {
            existing
        } else {
            let idx = nodes_vec.len();
            idx_map.insert(node.id.clone(), idx);
            nodes_vec.push(node);
            idx
        }
    };

    let push_edge =
        |from: String,
         to: String,
         relation: CrossplaneRelationKind,
         label: Option<String>,
         edges_vec: &mut Vec<CrossplaneEdge>,
         seen: &mut HashSet<(String, String, CrossplaneRelationKind)>| {
            if from.is_empty() || to.is_empty() {
                return;
            }
            if seen.insert((from.clone(), to.clone(), relation)) {
                edges_vec.push(CrossplaneEdge {
                    from,
                    to,
                    relation,
                    label,
                    degraded: false,
                });
            }
        };

    // 1. Parse Providers (`pkg.crossplane.io`)
    for obj in input.providers {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "pkg.crossplane.io/v1");
        let conds = parse_conditions(obj);
        let installed_c = condition_bool(&conds, "Installed").unwrap_or(false);
        let healthy_c = condition_bool(&conds, "Healthy").unwrap_or(false);
        let health = package_health(installed_c, healthy_c);
        let pkg_image = json_str(obj, &["spec", "package"]).unwrap_or("").to_owned();
        let revision = json_str(obj, &["status", "currentRevision"]).map(str::to_owned);
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            "Provider",
            "providers",
            obj,
            false,
        );

        providers_out.push(CrossplanePackageSummary {
            kind: "Provider".to_owned(),
            name: name.clone(),
            package_image: pkg_image,
            installed: installed_c,
            healthy: healthy_c,
            revision,
            health,
            conditions: conds.clone(),
            key: Some(key.clone()),
        });

        let nid = format!("provider:{name}");
        provider_node_by_name.insert(name.clone(), nid.clone());
        for hint in provider_group_hints(&name) {
            provider_node_by_group_hint.insert(hint, nid.clone());
        }
        push_node(
            CrossplaneNode {
                id: nid,
                kind: CrossplaneNodeKind::Provider,
                api_version,
                resource_kind: "Provider".to_owned(),
                name: name.clone(),
                namespace: None,
                provider: Some(name),
                xrd_name: None,
                composition_name: None,
                ready: Some(healthy_c),
                synced: Some(installed_c),
                paused: is_paused(obj),
                orphaned: false,
                stuck: is_stuck(obj, Some(healthy_c), Some(installed_c)),
                health,
                propagated_error: first_unhealthy_condition_msg(&conds),
                conditions: conds,
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::Provider.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );
    }

    // 2. Parse Functions (`pkg.crossplane.io`)
    for obj in input.functions {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "pkg.crossplane.io/v1beta1");
        let conds = parse_conditions(obj);
        let installed_c = condition_bool(&conds, "Installed").unwrap_or(false);
        let healthy_c = condition_bool(&conds, "Healthy").unwrap_or(false);
        let health = package_health(installed_c, healthy_c);
        let pkg_image = json_str(obj, &["spec", "package"]).unwrap_or("").to_owned();
        let revision = json_str(obj, &["status", "currentRevision"]).map(str::to_owned);
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            "Function",
            "functions",
            obj,
            false,
        );

        functions_out.push(CrossplanePackageSummary {
            kind: "Function".to_owned(),
            name: name.clone(),
            package_image: pkg_image,
            installed: installed_c,
            healthy: healthy_c,
            revision,
            health,
            conditions: conds.clone(),
            key: Some(key.clone()),
        });

        let nid = format!("function:{name}");
        function_node_by_name.insert(name.clone(), nid.clone());
        function_health_by_name.insert(name.clone(), health);
        push_node(
            CrossplaneNode {
                id: nid,
                kind: CrossplaneNodeKind::Function,
                api_version,
                resource_kind: "Function".to_owned(),
                name,
                namespace: None,
                provider: None,
                xrd_name: None,
                composition_name: None,
                ready: Some(healthy_c),
                synced: Some(installed_c),
                paused: is_paused(obj),
                orphaned: false,
                stuck: is_stuck(obj, Some(healthy_c), Some(installed_c)),
                health,
                propagated_error: first_unhealthy_condition_msg(&conds),
                conditions: conds,
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::Function.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );
    }

    // 3. Parse XRDs (`CompositeResourceDefinition`)
    for obj in input.xrds {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "apiextensions.crossplane.io/v1");
        let group = json_str(obj, &["spec", "group"]).unwrap_or("").to_owned();
        let kind = json_str(obj, &["spec", "names", "kind"])
            .unwrap_or("")
            .to_owned();
        let plural = json_str(obj, &["spec", "names", "plural"])
            .unwrap_or("")
            .to_owned();
        let claim_kind = json_str(obj, &["spec", "claimNames", "kind"]).map(str::to_owned);
        let claim_plural = json_str(obj, &["spec", "claimNames", "plural"]).map(str::to_owned);
        let default_composition =
            json_str(obj, &["spec", "defaultCompositionRef", "name"]).map(str::to_owned);
        let conds = parse_conditions(obj);
        let established = condition_bool(&conds, "Established").unwrap_or(false);
        let offered = condition_bool(&conds, "Offered").unwrap_or(claim_kind.is_none());
        let health = if established && offered {
            HealthLevel::Healthy
        } else if established {
            HealthLevel::Warning
        } else {
            HealthLevel::Error
        };
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            "CompositeResourceDefinition",
            "compositeresourcedefinitions",
            obj,
            false,
        );
        if !group.is_empty() && !kind.is_empty() {
            xrd_by_xr_kind.insert((group.clone(), kind.clone()), name.clone());
        }
        if !group.is_empty()
            && let Some(ref ck) = claim_kind
            && !ck.is_empty()
        {
            xrd_by_claim_kind.insert((group.clone(), ck.clone()), name.clone());
        }
        xrds_out.push(CrossplaneXrdSummary {
            name,
            group,
            kind,
            plural,
            claim_kind,
            claim_plural,
            default_composition,
            established,
            offered,
            xr_count: 0,
            claim_count: 0,
            health,
            key: Some(key),
        });
    }

    // 4. Parse Compositions & Pipeline Steps
    for obj in input.compositions {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "apiextensions.crossplane.io/v1");
        let comp_type_av = json_str(obj, &["spec", "compositeTypeRef", "apiVersion"])
            .unwrap_or("")
            .to_owned();
        let comp_type_kind = json_str(obj, &["spec", "compositeTypeRef", "kind"])
            .unwrap_or("")
            .to_owned();
        let mode = json_str(obj, &["spec", "mode"])
            .unwrap_or_else(|| {
                if json_at(obj, &["spec", "pipeline"])
                    .and_then(Value::as_array)
                    .is_some()
                {
                    "Pipeline"
                } else {
                    "Resources"
                }
            })
            .to_owned();

        let key = build_object_key(
            input.cluster_id,
            &api_version,
            "Composition",
            "compositions",
            obj,
            false,
        );
        let comp_nid = format!("composition:{name}");
        comp_node_by_name.insert(name.clone(), comp_nid.clone());

        let mut steps = Vec::new();
        let mut comp_health = HealthLevel::Healthy;

        if let Some(pipeline) = json_at(obj, &["spec", "pipeline"]).and_then(Value::as_array) {
            for (idx, step) in pipeline.iter().enumerate() {
                let step_name = step
                    .get("step")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("step-{}", idx + 1));
                let func_ref = json_str(step, &["functionRef", "name"])
                    .unwrap_or("")
                    .to_owned();
                let input_summary = step
                    .get("input")
                    .map(|v| {
                        let k = v.get("kind").and_then(Value::as_str).unwrap_or("Input");
                        let count = v
                            .get("resources")
                            .and_then(Value::as_array)
                            .map(|a| format!(" ({} resources)", a.len()))
                            .unwrap_or_default();
                        format!("{k}{count}")
                    })
                    .unwrap_or_default();

                let fn_health = function_health_by_name.get(&func_ref).copied().unwrap_or(
                    if func_ref.is_empty() {
                        HealthLevel::Warning
                    } else {
                        HealthLevel::Unknown
                    },
                );
                if fn_health == HealthLevel::Error {
                    comp_health = HealthLevel::Error;
                } else if fn_health == HealthLevel::Warning && comp_health == HealthLevel::Healthy {
                    comp_health = HealthLevel::Warning;
                }

                let step_nid = format!("step:{name}:{step_name}");
                comp_steps_by_comp
                    .entry(name.clone())
                    .or_default()
                    .push((step_name.clone(), step_nid.clone()));

                push_node(
                    CrossplaneNode {
                        id: step_nid.clone(),
                        kind: CrossplaneNodeKind::PipelineStep,
                        api_version: api_version.clone(),
                        resource_kind: "PipelineStep".to_owned(),
                        name: step_name.clone(),
                        namespace: None,
                        provider: None,
                        xrd_name: None,
                        composition_name: Some(name.clone()),
                        ready: Some(fn_health == HealthLevel::Healthy),
                        synced: Some(true),
                        paused: false,
                        orphaned: !func_ref.is_empty()
                            && !function_node_by_name.contains_key(&func_ref),
                        stuck: false,
                        health: fn_health,
                        propagated_error: if !func_ref.is_empty()
                            && !function_node_by_name.contains_key(&func_ref)
                        {
                            Some(format!("Referenced Function `{func_ref}` not found"))
                        } else {
                            None
                        },
                        conditions: Vec::new(),
                        labels: BTreeMap::new(),
                        annotations: BTreeMap::new(),
                        key: Some(key.clone()),
                        w: NODE_W,
                        h: NODE_H,
                        layer: CrossplaneNodeKind::PipelineStep.default_layer(),
                        ..Default::default()
                    },
                    &mut nodes,
                    &mut node_idx_by_id,
                );

                push_edge(
                    comp_nid.clone(),
                    step_nid.clone(),
                    CrossplaneRelationKind::CompositionToStep,
                    Some(format!("#{}", idx + 1)),
                    &mut edges,
                    &mut edge_seen,
                );

                if let Some(fn_nid) = function_node_by_name.get(&func_ref) {
                    push_edge(
                        step_nid,
                        fn_nid.clone(),
                        CrossplaneRelationKind::StepToFunction,
                        Some(func_ref.clone()),
                        &mut edges,
                        &mut edge_seen,
                    );
                }

                steps.push(CrossplanePipelineStep {
                    step_name,
                    composition_name: name.clone(),
                    function_ref: func_ref,
                    input_summary,
                    mode: mode.clone(),
                    health: fn_health,
                });
            }
        }

        let resource_templates_count = json_at(obj, &["spec", "resources"])
            .and_then(Value::as_array)
            .map_or(0, Vec::len);

        push_node(
            CrossplaneNode {
                id: comp_nid,
                kind: CrossplaneNodeKind::Composition,
                api_version,
                resource_kind: "Composition".to_owned(),
                name: name.clone(),
                namespace: None,
                provider: None,
                xrd_name: xrd_by_xr_kind
                    .get(&(split_group(&comp_type_av), comp_type_kind.clone()))
                    .cloned(),
                composition_name: Some(name.clone()),
                ready: Some(comp_health != HealthLevel::Error),
                synced: Some(true),
                paused: is_paused(obj),
                orphaned: false,
                stuck: false,
                health: comp_health,
                propagated_error: None,
                conditions: parse_conditions(obj),
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key.clone()),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::Composition.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );

        compositions_out.push(CrossplaneCompositionSummary {
            name,
            composite_type_api_version: comp_type_av,
            composite_type_kind: comp_type_kind,
            mode,
            pipeline_steps: steps,
            resource_templates_count,
            xrs_using: 0,
            health: comp_health,
            key: Some(key),
        });
    }

    // 5. Parse ProviderConfigs
    for obj in input.provider_configs {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "aws.upbound.io/v1beta1");
        let group = split_group(&api_version);
        let conds = parse_conditions(obj);
        let nid = format!("providerconfig:{group}:{name}");
        pc_node_by_name.insert(name.clone(), nid.clone());

        let provider_hint = infer_provider_from_group(&group);
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            "ProviderConfig",
            "providerconfigs",
            obj,
            meta_namespace(obj).is_some(),
        );

        push_node(
            CrossplaneNode {
                id: nid.clone(),
                kind: CrossplaneNodeKind::ProviderConfig,
                api_version,
                resource_kind: "ProviderConfig".to_owned(),
                name: name.clone(),
                namespace: meta_namespace(obj),
                provider: provider_hint.clone(),
                xrd_name: None,
                composition_name: None,
                ready: condition_bool(&conds, "Ready").or(Some(true)),
                synced: condition_bool(&conds, "Synced").or(Some(true)),
                paused: is_paused(obj),
                orphaned: false,
                stuck: false,
                health: HealthLevel::Healthy,
                propagated_error: first_unhealthy_condition_msg(&conds),
                conditions: conds,
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::ProviderConfig.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );

        if let Some(hint) = provider_hint
            && let Some(prov_nid) = provider_node_by_group_hint.get(&hint)
        {
            push_edge(
                nid,
                prov_nid.clone(),
                CrossplaneRelationKind::ProviderConfigToProvider,
                None,
                &mut edges,
                &mut edge_seen,
            );
        }
    }

    // 6. Parse Composite Resources (XRs)
    let mut comp_usage_counts: HashMap<String, usize> = HashMap::new();
    let mut xrd_xr_counts: HashMap<String, usize> = HashMap::new();

    for obj in input.xrs {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "example.org/v1alpha1");
        let kind = str_field(obj, "kind", "CompositeResource");
        let group = split_group(&api_version);
        let ns = meta_namespace(obj);
        let conds = parse_conditions(obj);
        let ready = condition_bool(&conds, "Ready");
        let synced = condition_bool(&conds, "Synced");
        let paused = is_paused(obj);
        let health = resource_health(ready, synced, paused);

        let comp_name = json_str(obj, &["spec", "compositionRef", "name"]).map(str::to_owned);
        let xrd_name = xrd_by_xr_kind.get(&(group.clone(), kind.clone())).cloned();
        if let Some(xn) = &xrd_name {
            *xrd_xr_counts.entry(xn.clone()).or_insert(0) += 1;
        }
        let missing_comp = comp_name
            .as_deref()
            .is_some_and(|cn| !comp_node_by_name.contains_key(cn));
        if let Some(cn) = &comp_name {
            *comp_usage_counts.entry(cn.clone()).or_insert(0) += 1;
        }

        let plural = format!("{}s", kind.to_ascii_lowercase());
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            &kind,
            &plural,
            obj,
            ns.is_some(),
        );
        let nid = format!("xr:{group}/{kind}/{name}");
        xr_node_by_name.insert(name.clone(), nid.clone());
        xr_node_by_gkn.insert(
            (api_version.clone(), kind.clone(), name.clone()),
            nid.clone(),
        );

        push_node(
            CrossplaneNode {
                id: nid.clone(),
                kind: CrossplaneNodeKind::CompositeResource,
                api_version,
                resource_kind: kind,
                name: name.clone(),
                namespace: ns,
                provider: None,
                xrd_name,
                composition_name: comp_name.clone(),
                ready,
                synced,
                paused,
                orphaned: missing_comp,
                stuck: is_stuck(obj, ready, synced),
                health: if missing_comp {
                    HealthLevel::Error
                } else {
                    health
                },
                propagated_error: if missing_comp {
                    Some(format!(
                        "Referenced Composition `{}` not found",
                        comp_name.as_deref().unwrap_or("")
                    ))
                } else {
                    first_unhealthy_condition_msg(&conds)
                },
                conditions: conds,
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::CompositeResource.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );

        if let Some(cn) = comp_name
            && let Some(comp_nid) = comp_node_by_name.get(&cn)
        {
            push_edge(
                nid,
                comp_nid.clone(),
                CrossplaneRelationKind::XrToComposition,
                Some(cn),
                &mut edges,
                &mut edge_seen,
            );
        }
    }

    // 7. Parse Claims (namespaced)
    let mut xrd_claim_counts: HashMap<String, usize> = HashMap::new();
    for obj in input.claims {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let ns = meta_namespace(obj);
        if let Some(filter_ns) = input.namespace
            && !filter_ns.is_empty()
            && ns.as_deref() != Some(filter_ns)
        {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "example.org/v1alpha1");
        let kind = str_field(obj, "kind", "Claim");
        let group = split_group(&api_version);
        let conds = parse_conditions(obj);
        let ready = condition_bool(&conds, "Ready");
        let synced = condition_bool(&conds, "Synced");
        let paused = is_paused(obj);
        let health = resource_health(ready, synced, paused);

        let xr_ref_name = json_str(obj, &["spec", "resourceRef", "name"]).map(str::to_owned);
        let xr_ref_kind = json_str(obj, &["spec", "resourceRef", "kind"]).map(str::to_owned);
        let xr_ref_av = json_str(obj, &["spec", "resourceRef", "apiVersion"]).map(str::to_owned);
        let comp_name = json_str(obj, &["spec", "compositionRef", "name"]).map(str::to_owned);

        let xrd_name = xrd_by_claim_kind
            .get(&(group.clone(), kind.clone()))
            .cloned();
        if let Some(xn) = &xrd_name {
            *xrd_claim_counts.entry(xn.clone()).or_insert(0) += 1;
        }

        let target_xr_nid = xr_ref_name.as_ref().and_then(|rn| {
            xr_ref_av
                .as_ref()
                .zip(xr_ref_kind.as_ref())
                .and_then(|(av, rk)| {
                    xr_node_by_gkn
                        .get(&(av.clone(), rk.clone(), rn.clone()))
                        .cloned()
                })
                .or_else(|| xr_node_by_name.get(rn).cloned())
        });
        let orphaned = xr_ref_name.is_some() && target_xr_nid.is_none();

        let plural = format!("{}s", kind.to_ascii_lowercase());
        let key = build_object_key(input.cluster_id, &api_version, &kind, &plural, obj, true);
        let nid = format!(
            "claim:{}/{}/{}",
            ns.as_deref().unwrap_or("default"),
            kind,
            name
        );

        push_node(
            CrossplaneNode {
                id: nid.clone(),
                kind: CrossplaneNodeKind::Claim,
                api_version,
                resource_kind: kind,
                name,
                namespace: ns,
                provider: None,
                xrd_name,
                composition_name: comp_name,
                ready,
                synced,
                paused,
                orphaned,
                stuck: is_stuck(obj, ready, synced),
                health: if orphaned { HealthLevel::Error } else { health },
                propagated_error: if orphaned {
                    Some(format!(
                        "Bound XR `{}` not found",
                        xr_ref_name.as_deref().unwrap_or("")
                    ))
                } else {
                    first_unhealthy_condition_msg(&conds)
                },
                conditions: conds,
                labels: extract_string_map(obj, &["metadata", "labels"]),
                annotations: extract_string_map(obj, &["metadata", "annotations"]),
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::Claim.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );

        if let Some(xr_nid) = target_xr_nid {
            push_edge(
                nid,
                xr_nid,
                CrossplaneRelationKind::ClaimToXr,
                None,
                &mut edges,
                &mut edge_seen,
            );
        }
    }

    // 8. Parse Managed Resources and link from XRs / Pipeline Steps -> Managed -> ProviderConfig
    for obj in input.managed_resources {
        let name = meta_name(obj);
        if name.is_empty() {
            continue;
        }
        let api_version = str_field(obj, "apiVersion", "aws.upbound.io/v1beta1");
        let kind = str_field(obj, "kind", "ManagedResource");
        let group = split_group(&api_version);
        let ns = meta_namespace(obj);
        let conds = parse_conditions(obj);
        let ready = condition_bool(&conds, "Ready");
        let synced = condition_bool(&conds, "Synced");
        let paused = is_paused(obj);
        let labels = extract_string_map(obj, &["metadata", "labels"]);
        let annotations = extract_string_map(obj, &["metadata", "annotations"]);
        let composite_label = labels.get("crossplane.io/composite").cloned();
        let comp_res_name = annotations
            .get("crossplane.io/composition-resource-name")
            .cloned();
        let pc_name = json_str(obj, &["spec", "providerConfigRef", "name"]).map(str::to_owned);
        let provider_hint = infer_provider_from_group(&group);

        let missing_xr = composite_label
            .as_deref()
            .is_some_and(|xr_name| !xr_node_by_name.contains_key(xr_name));
        let missing_pc = pc_name
            .as_deref()
            .is_some_and(|pc| !pc_node_by_name.contains_key(pc));
        let orphaned = missing_xr || missing_pc;
        let base_health = resource_health(ready, synced, paused);
        let health = if orphaned && base_health == HealthLevel::Healthy {
            HealthLevel::Warning
        } else {
            base_health
        };

        let propagated_error = first_unhealthy_condition_msg(&conds).or_else(|| {
            if missing_xr {
                Some(format!(
                    "Orphaned: parent XR `{}` no longer exists",
                    composite_label.as_deref().unwrap_or("")
                ))
            } else if missing_pc {
                Some(format!(
                    "Missing ProviderConfig `{}`",
                    pc_name.as_deref().unwrap_or("")
                ))
            } else {
                None
            }
        });

        let plural = format!("{}s", kind.to_ascii_lowercase());
        let key = build_object_key(
            input.cluster_id,
            &api_version,
            &kind,
            &plural,
            obj,
            ns.is_some(),
        );
        let nid = format!("managed:{group}/{kind}/{name}");
        mr_node_by_gkn.insert(
            (api_version.clone(), kind.clone(), name.clone()),
            nid.clone(),
        );
        mr_node_by_name.insert(name.clone(), nid.clone());

        push_node(
            CrossplaneNode {
                id: nid.clone(),
                kind: CrossplaneNodeKind::ManagedResource,
                api_version,
                resource_kind: kind,
                name,
                namespace: ns,
                provider: provider_hint.clone(),
                xrd_name: None,
                composition_name: None,
                ready,
                synced,
                paused,
                orphaned,
                stuck: is_stuck(obj, ready, synced),
                health,
                propagated_error,
                conditions: conds,
                labels,
                annotations,
                key: Some(key),
                w: NODE_W,
                h: NODE_H,
                layer: CrossplaneNodeKind::ManagedResource.default_layer(),
                ..Default::default()
            },
            &mut nodes,
            &mut node_idx_by_id,
        );

        // Link Managed Resource -> ProviderConfig (or directly to Provider if no ProviderConfig).
        if let Some(pc) = &pc_name
            && let Some(pc_nid) = pc_node_by_name.get(pc)
        {
            push_edge(
                nid.clone(),
                pc_nid.clone(),
                CrossplaneRelationKind::ManagedToProviderConfig,
                None,
                &mut edges,
                &mut edge_seen,
            );
        } else if let Some(hint) = &provider_hint
            && let Some(prov_nid) = provider_node_by_group_hint.get(hint)
        {
            push_edge(
                nid.clone(),
                prov_nid.clone(),
                CrossplaneRelationKind::ProviderConfigToProvider,
                None,
                &mut edges,
                &mut edge_seen,
            );
        }

        // Link via `crossplane.io/composite` label from XR or Composition pipeline step.
        if let Some(xr_name) = &composite_label
            && let Some(xr_nid) = xr_node_by_name.get(xr_name)
        {
            let mut linked_via_step = false;
            if let Some(&xr_idx) = node_idx_by_id.get(xr_nid)
                && let Some(comp_name) = nodes[xr_idx].composition_name.clone()
                && let Some(steps) = comp_steps_by_comp.get(&comp_name)
                && let Some((_step_label, step_nid)) = steps.last()
            {
                push_edge(
                    step_nid.clone(),
                    nid.clone(),
                    CrossplaneRelationKind::StepToManaged,
                    comp_res_name.clone(),
                    &mut edges,
                    &mut edge_seen,
                );
                step_to_managed_targets.insert(nid.clone());
                linked_via_step = true;
            }
            if !linked_via_step {
                push_edge(
                    xr_nid.clone(),
                    nid.clone(),
                    CrossplaneRelationKind::XrToManaged,
                    comp_res_name,
                    &mut edges,
                    &mut edge_seen,
                );
            }
        }
    }

    // Also link explicit XR `spec.resourceRefs[]` (supports nested XRs and explicit refs).
    for obj in input.xrs {
        let name = meta_name(obj);
        let Some(xr_nid) = xr_node_by_name.get(&name).cloned() else {
            continue;
        };
        let Some(refs) = json_at(obj, &["spec", "resourceRefs"]).and_then(Value::as_array) else {
            continue;
        };
        for r in refs {
            let av = r.get("apiVersion").and_then(Value::as_str).unwrap_or("");
            let rk = r.get("kind").and_then(Value::as_str).unwrap_or("");
            let rn = r.get("name").and_then(Value::as_str).unwrap_or("");
            if rn.is_empty() {
                continue;
            }
            let target_nid = mr_node_by_gkn
                .get(&(av.to_owned(), rk.to_owned(), rn.to_owned()))
                .or_else(|| xr_node_by_gkn.get(&(av.to_owned(), rk.to_owned(), rn.to_owned())))
                .or_else(|| mr_node_by_name.get(rn))
                .or_else(|| xr_node_by_name.get(rn))
                .cloned();
            if let Some(tnid) = target_nid {
                // Only add direct XR -> Managed if not already reachable via StepToManaged.
                if !step_to_managed_targets.contains(&tnid) {
                    push_edge(
                        xr_nid.clone(),
                        tnid,
                        CrossplaneRelationKind::XrToManaged,
                        None,
                        &mut edges,
                        &mut edge_seen,
                    );
                }
            }
        }
    }

    // Update XRD & Composition usage counters.
    for xrd in &mut xrds_out {
        xrd.xr_count = xrd_xr_counts.get(&xrd.name).copied().unwrap_or(0);
        xrd.claim_count = xrd_claim_counts.get(&xrd.name).copied().unwrap_or(0);
    }
    for comp in &mut compositions_out {
        comp.xrs_using = comp_usage_counts.get(&comp.name).copied().unwrap_or(0);
    }

    // 9. Detect cycles using 3-color DFS (cycle-safe!).
    let cycle_warnings = detect_graph_cycles(&nodes, &edges);

    // 10. Propagate downstream readiness / sync / error messages bottom-up (child -> parent).
    propagate_errors_bottom_up(&mut nodes, &mut edges, &node_idx_by_id);

    // 11. Compute deterministic layered topological layout positions (x, y, w, h, layer).
    compute_topological_layout(&mut nodes, &edges, &node_idx_by_id);

    // 12. Collect orphaned, stuck, events, and KPIs.
    let orphaned_node_ids: Vec<String> = nodes
        .iter()
        .filter(|n| n.orphaned)
        .map(|n| n.id.clone())
        .collect();
    let stuck_node_ids: Vec<String> = nodes
        .iter()
        .filter(|n| n.stuck)
        .map(|n| n.id.clone())
        .collect();

    let node_names: HashSet<String> = nodes.iter().map(|n| n.name.clone()).collect();
    let events = parse_related_events(input.events, &node_names);

    let kpis = CrossplaneKpis {
        providers_total: providers_out.len(),
        providers_healthy: providers_out.iter().filter(|p| p.healthy).count(),
        functions_total: functions_out.len(),
        functions_healthy: functions_out.iter().filter(|f| f.healthy).count(),
        xrds_total: xrds_out.len(),
        compositions_total: compositions_out.len(),
        claims_total: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::Claim)
            .count(),
        claims_ready: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::Claim && n.ready == Some(true))
            .count(),
        xrs_total: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::CompositeResource)
            .count(),
        xrs_ready: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::CompositeResource && n.ready == Some(true))
            .count(),
        managed_total: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::ManagedResource)
            .count(),
        managed_ready: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::ManagedResource && n.ready == Some(true))
            .count(),
        managed_synced: nodes
            .iter()
            .filter(|n| n.kind == CrossplaneNodeKind::ManagedResource && n.synced == Some(true))
            .count(),
        orphaned_count: orphaned_node_ids.len(),
        stuck_count: stuck_node_ids.len(),
        paused_count: nodes.iter().filter(|n| n.paused).count(),
        cycle_warnings_count: cycle_warnings.len(),
    };

    CrossplaneReport {
        cluster_id: input.cluster_id.clone(),
        installed,
        namespace: input.namespace.map(str::to_owned),
        kpis,
        providers: providers_out,
        functions: functions_out,
        xrds: xrds_out,
        compositions: compositions_out,
        nodes,
        edges,
        orphaned_node_ids,
        stuck_node_ids,
        cycle_warnings,
        events,
        captured_at_epoch_ms: input.now_epoch_ms,
    }
}

/// Iterative 3-color DFS cycle detection over the directed Crossplane graph (stack-safe).
fn detect_graph_cycles(nodes: &[CrossplaneNode], edges: &[CrossplaneEdge]) -> Vec<String> {
    let idx_by_id: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for e in edges {
        if let (Some(&u), Some(&v)) = (idx_by_id.get(e.from.as_str()), idx_by_id.get(e.to.as_str()))
        {
            adj[u].push(v);
        }
    }
    // 0 = unvisited, 1 = visiting, 2 = done
    let mut state: Vec<u8> = vec![0; nodes.len()];
    let mut warnings = Vec::new();
    let mut seen_pairs: HashSet<(usize, usize)> = HashSet::new();
    let mut stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..nodes.len() {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        stack.push((start, 0));
        while let Some((u, next_i)) = stack.last_mut() {
            let u = *u;
            if *next_i >= adj[u].len() {
                state[u] = 2;
                stack.pop();
                continue;
            }
            let v = adj[u][*next_i];
            *next_i += 1;
            match state[v] {
                0 => {
                    state[v] = 1;
                    stack.push((v, 0));
                }
                1 if seen_pairs.insert((u, v)) => {
                    warnings.push(format!(
                        "Cycle detected in Crossplane DAG: {} -> {}",
                        nodes[u].id, nodes[v].id
                    ));
                }
                _ => {}
            }
        }
    }
    warnings
}

fn is_generic_parent_wait_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("creating")
        || lower.contains("waiting for composed")
        || lower.contains("unavailable")
        || lower.starts_with("ready = false")
}

/// Propagates downstream node failures (`Error` / `Warning` + root cause message) upwards
/// through reverse edges using bounded relaxation (immune to cycles).
fn propagate_errors_bottom_up(
    nodes: &mut [CrossplaneNode],
    edges: &mut [CrossplaneEdge],
    idx_by_id: &HashMap<String, usize>,
) {
    let max_passes = nodes.len().clamp(1, 16);
    for _ in 0..max_passes {
        let mut changed = false;
        for edge in edges.iter() {
            let (Some(&from_i), Some(&to_i)) = (idx_by_id.get(&edge.from), idx_by_id.get(&edge.to))
            else {
                continue;
            };
            if from_i == to_i {
                continue;
            }
            let child_health = nodes[to_i].health;
            if child_health == HealthLevel::Error {
                if nodes[from_i].health != HealthLevel::Error {
                    nodes[from_i].health = HealthLevel::Error;
                    changed = true;
                }
                let child_has_specific = nodes[to_i]
                    .propagated_error
                    .as_deref()
                    .is_some_and(|m| !is_generic_parent_wait_error(m));
                let parent_needs_root_cause = nodes[from_i]
                    .propagated_error
                    .as_deref()
                    .is_none_or(is_generic_parent_wait_error);
                if parent_needs_root_cause
                    && (child_has_specific || nodes[from_i].propagated_error.is_none())
                {
                    let msg = match nodes[to_i].propagated_error.as_deref() {
                        Some(m) if m.starts_with("Downstream ") => m.to_owned(),
                        Some(m) => format!(
                            "Downstream {} `{}`: {m}",
                            nodes[to_i].resource_kind, nodes[to_i].name
                        ),
                        None => format!(
                            "Downstream {} `{}` is not Ready/Synced",
                            nodes[to_i].resource_kind, nodes[to_i].name
                        ),
                    };
                    if nodes[from_i].propagated_error.as_deref() != Some(msg.as_str()) {
                        nodes[from_i].propagated_error = Some(msg);
                        changed = true;
                    }
                }
            } else if child_health == HealthLevel::Warning
                && nodes[from_i].health == HealthLevel::Healthy
            {
                nodes[from_i].health = HealthLevel::Warning;
                if nodes[from_i].propagated_error.is_none()
                    && let Some(m) = nodes[to_i].propagated_error.as_deref()
                {
                    nodes[from_i].propagated_error = Some(format!(
                        "Downstream {} `{}`: {m}",
                        nodes[to_i].resource_kind, nodes[to_i].name
                    ));
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Mark degraded edges where either endpoint is in Error/Warning or orphaned.
    for edge in edges.iter_mut() {
        let from_bad = idx_by_id
            .get(&edge.from)
            .is_some_and(|&i| matches!(nodes[i].health, HealthLevel::Error | HealthLevel::Warning));
        let to_bad = idx_by_id
            .get(&edge.to)
            .is_some_and(|&i| matches!(nodes[i].health, HealthLevel::Error | HealthLevel::Warning));
        edge.degraded = from_bad && to_bad || to_bad;
    }
}

/// Assigns deterministic left-to-right layered coordinates (`x, y, w, h, layer`) ordered by
/// barycenter of parent positions so connected pipelines align horizontally.
fn compute_topological_layout(
    nodes: &mut [CrossplaneNode],
    edges: &[CrossplaneEdge],
    idx_by_id: &HashMap<String, usize>,
) {
    // Group node indices by semantic layer (0..=5).
    let mut layers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter_mut().enumerate() {
        node.layer = node.kind.default_layer();
        node.w = NODE_W;
        node.h = NODE_H;
        layers.entry(node.layer).or_default().push(idx);
    }

    let mut parents_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for e in edges {
        if let (Some(&u), Some(&v)) = (idx_by_id.get(&e.from), idx_by_id.get(&e.to)) {
            parents_of.entry(v).or_default().push(u);
        }
    }

    let mut assigned_y: HashMap<usize, f32> = HashMap::new();
    let layer_keys: Vec<usize> = layers.keys().copied().collect();

    for (col_ord, layer_idx) in layer_keys.into_iter().enumerate() {
        let Some(indices) = layers.get_mut(&layer_idx) else {
            continue;
        };
        // Precompute average parent y (barycenter) once per node before sorting.
        let mut barycenter: Vec<f32> = vec![f32::MAX; nodes.len()];
        for &idx in indices.iter() {
            if let Some(ps) = parents_of.get(&idx) {
                let mut sum = 0.0f32;
                let mut count = 0usize;
                for p in ps {
                    if let Some(&py) = assigned_y.get(p) {
                        sum += py;
                        count += 1;
                    }
                }
                if count > 0 {
                    barycenter[idx] = sum / count as f32;
                }
            }
        }
        indices.sort_by(|&a, &b| {
            barycenter[a]
                .partial_cmp(&barycenter[b])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| nodes[a].name.cmp(&nodes[b].name))
        });

        let x = LAYER_X_ORIGIN + (col_ord as f32) * LAYER_X_STEP;
        for (row_ord, &node_i) in indices.iter().enumerate() {
            let y = ROW_Y_ORIGIN + (row_ord as f32) * ROW_Y_STEP;
            nodes[node_i].x = x;
            nodes[node_i].y = y;
            assigned_y.insert(node_i, y);
        }
    }
}

fn parse_conditions(obj: &Value) -> Vec<CrossplaneCondition> {
    let Some(arr) = json_at(obj, &["status", "conditions"]).and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|c| {
            let ctype = c.get("type")?.as_str()?.to_owned();
            let status = c
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let reason = c
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let message = c
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let last_transition_time = c
                .get("lastTransitionTime")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Some(CrossplaneCondition {
                condition_type: ctype,
                status,
                reason,
                message,
                last_transition_time,
            })
        })
        .collect()
}

fn condition_bool(conds: &[CrossplaneCondition], kind: &str) -> Option<bool> {
    conds
        .iter()
        .find(|c| c.condition_type.eq_ignore_ascii_case(kind))
        .map(|c| c.status.eq_ignore_ascii_case("true"))
}

fn first_unhealthy_condition_msg(conds: &[CrossplaneCondition]) -> Option<String> {
    for c in conds {
        if c.status.eq_ignore_ascii_case("false") {
            let msg = if !c.message.is_empty() {
                format!("{} ({}): {}", c.condition_type, c.reason, c.message)
            } else if !c.reason.is_empty() {
                format!("{}: {}", c.condition_type, c.reason)
            } else {
                format!("{} = False", c.condition_type)
            };
            return Some(msg);
        }
    }
    None
}

fn package_health(installed: bool, healthy: bool) -> HealthLevel {
    if installed && healthy {
        HealthLevel::Healthy
    } else if installed {
        HealthLevel::Error
    } else {
        HealthLevel::Pending
    }
}

fn resource_health(ready: Option<bool>, synced: Option<bool>, paused: bool) -> HealthLevel {
    if synced == Some(false) {
        HealthLevel::Error
    } else if ready == Some(false) {
        if paused {
            HealthLevel::Warning
        } else {
            HealthLevel::Error
        }
    } else if paused {
        HealthLevel::Warning
    } else if ready == Some(true) && synced != Some(false) {
        HealthLevel::Healthy
    } else {
        HealthLevel::Pending
    }
}

fn is_paused(obj: &Value) -> bool {
    json_str(obj, &["metadata", "annotations", "crossplane.io/paused"])
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn is_stuck(obj: &Value, ready: Option<bool>, synced: Option<bool>) -> bool {
    let deleting = json_str(obj, &["metadata", "deletionTimestamp"]).is_some();
    let paused = is_paused(obj);
    deleting || (!paused && (synced == Some(false) || ready == Some(false)))
}

fn parse_related_events(events: &[Value], node_names: &HashSet<String>) -> Vec<CrossplaneEventRow> {
    let mut out = Vec::new();
    for ev in events {
        let involved_name = json_str(ev, &["involvedObject", "name"])
            .unwrap_or("")
            .to_owned();
        if involved_name.is_empty() || !node_names.contains(&involved_name) {
            continue;
        }
        let involved_kind = json_str(ev, &["involvedObject", "kind"])
            .unwrap_or("Resource")
            .to_owned();
        let ns = json_str(ev, &["involvedObject", "namespace"])
            .or_else(|| json_str(ev, &["metadata", "namespace"]))
            .map(str::to_owned);
        let reason = str_field(ev, "reason", "");
        let message = str_field(ev, "message", "");
        let event_type = str_field(ev, "type", "Normal");
        let count = ev
            .get("count")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(1);
        let last_seen = ev
            .get("lastTimestamp")
            .or_else(|| ev.get("eventTime"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.push(CrossplaneEventRow {
            involved_kind,
            involved_name,
            namespace: ns,
            reason,
            message,
            event_type,
            count,
            last_seen,
        });
    }
    out.sort_by(|a, b| {
        let a_warn = a.event_type.eq_ignore_ascii_case("warning");
        let b_warn = b.event_type.eq_ignore_ascii_case("warning");
        b_warn
            .cmp(&a_warn)
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.involved_name.cmp(&b.involved_name))
    });
    out.truncate(80);
    out
}

fn meta_name(obj: &Value) -> String {
    json_str(obj, &["metadata", "name"])
        .unwrap_or("")
        .to_owned()
}

fn meta_namespace(obj: &Value) -> Option<String> {
    json_str(obj, &["metadata", "namespace"])
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn str_field(obj: &Value, key: &str, default: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or(default)
        .to_owned()
}

fn split_group(api_version: &str) -> String {
    api_version
        .split_once('/')
        .map_or_else(String::new, |(g, _)| g.to_owned())
}

fn split_version(api_version: &str) -> String {
    api_version
        .split_once('/')
        .map_or_else(|| api_version.to_owned(), |(_, v)| v.to_owned())
}

fn extract_string_map(obj: &Value, path: &[&str]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(m) = json_at(obj, path).and_then(Value::as_object) {
        for (k, v) in m {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_owned());
            }
        }
    }
    map
}

fn build_object_key(
    cluster_id: &ClusterId,
    api_version: &str,
    kind: &str,
    plural: &str,
    obj: &Value,
    namespaced: bool,
) -> ObjectKey {
    let name = meta_name(obj);
    let ns = if namespaced {
        meta_namespace(obj)
    } else {
        None
    };
    let uid = json_str(obj, &["metadata", "uid"])
        .map(str::to_owned)
        .unwrap_or_else(|| format!("xplane-{kind}-{name}"));
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: split_group(api_version),
            version: split_version(api_version),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: ns,
        name,
        uid: ResourceUid::from(uid),
    }
}

fn infer_provider_from_group(group: &str) -> Option<String> {
    let lower = group.to_ascii_lowercase();
    for cloud in [
        "aws",
        "gcp",
        "azure",
        "kubernetes",
        "helm",
        "github",
        "terraform",
    ] {
        if lower.contains(cloud) {
            return Some(cloud.to_owned());
        }
    }
    group
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn provider_group_hints(provider_name: &str) -> Vec<String> {
    let lower = provider_name.to_ascii_lowercase();
    let mut hints = vec![lower.clone()];
    for cloud in [
        "aws",
        "gcp",
        "azure",
        "kubernetes",
        "helm",
        "github",
        "terraform",
    ] {
        if lower.contains(cloud) {
            hints.push(cloud.to_owned());
        }
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builds_full_claim_to_managed_dag_and_propagates_errors() {
        let cid = ClusterId::from("test-cluster");
        let xrds = vec![json!({
            "apiVersion": "apiextensions.crossplane.io/v1",
            "kind": "CompositeResourceDefinition",
            "metadata": { "name": "xpostgresqlinstances.database.acme.io" },
            "spec": {
                "group": "database.acme.io",
                "names": { "kind": "XPostgreSQLInstance", "plural": "xpostgresqlinstances" },
                "claimNames": { "kind": "PostgreSQLInstance", "plural": "postgresqlinstances" },
                "defaultCompositionRef": { "name": "xpostgres-aws" }
            },
            "status": {
                "conditions": [
                    { "type": "Established", "status": "True" },
                    { "type": "Offered", "status": "True" }
                ]
            }
        })];
        let functions = vec![json!({
            "apiVersion": "pkg.crossplane.io/v1beta1",
            "kind": "Function",
            "metadata": { "name": "function-patch-and-transform" },
            "spec": { "package": "xpkg.upbound.io/crossplane-contrib/function-patch-and-transform:v0.7.0" },
            "status": {
                "conditions": [
                    { "type": "Installed", "status": "True" },
                    { "type": "Healthy", "status": "True" }
                ]
            }
        })];
        let providers = vec![json!({
            "apiVersion": "pkg.crossplane.io/v1",
            "kind": "Provider",
            "metadata": { "name": "provider-aws-rds" },
            "spec": { "package": "xpkg.upbound.io/upbound/provider-aws-rds:v1.12.0" },
            "status": {
                "conditions": [
                    { "type": "Installed", "status": "True" },
                    { "type": "Healthy", "status": "True" }
                ]
            }
        })];
        let provider_configs = vec![json!({
            "apiVersion": "aws.upbound.io/v1beta1",
            "kind": "ProviderConfig",
            "metadata": { "name": "aws-prod" }
        })];
        let compositions = vec![json!({
            "apiVersion": "apiextensions.crossplane.io/v1",
            "kind": "Composition",
            "metadata": { "name": "xpostgres-aws" },
            "spec": {
                "compositeTypeRef": {
                    "apiVersion": "database.acme.io/v1alpha1",
                    "kind": "XPostgreSQLInstance"
                },
                "mode": "Pipeline",
                "pipeline": [
                    {
                        "step": "patch-and-transform",
                        "functionRef": { "name": "function-patch-and-transform" },
                        "input": { "kind": "Resources", "resources": [ {}, {} ] }
                    }
                ]
            }
        })];
        let claims = vec![json!({
            "apiVersion": "database.acme.io/v1alpha1",
            "kind": "PostgreSQLInstance",
            "metadata": { "name": "orders-db", "namespace": "payments" },
            "spec": {
                "compositionRef": { "name": "xpostgres-aws" },
                "resourceRef": {
                    "apiVersion": "database.acme.io/v1alpha1",
                    "kind": "XPostgreSQLInstance",
                    "name": "orders-db-xr"
                }
            },
            "status": {
                "conditions": [
                    { "type": "Synced", "status": "True" },
                    { "type": "Ready", "status": "True" }
                ]
            }
        })];
        let xrs = vec![json!({
            "apiVersion": "database.acme.io/v1alpha1",
            "kind": "XPostgreSQLInstance",
            "metadata": { "name": "orders-db-xr" },
            "spec": {
                "compositionRef": { "name": "xpostgres-aws" },
                "resourceRefs": [
                    { "apiVersion": "rds.aws.upbound.io/v1beta1", "kind": "Instance", "name": "orders-rds-1" }
                ]
            },
            "status": {
                "conditions": [
                    { "type": "Synced", "status": "True" },
                    { "type": "Ready", "status": "True" }
                ]
            }
        })];
        let managed = vec![
            json!({
                "apiVersion": "rds.aws.upbound.io/v1beta1",
                "kind": "Instance",
                "metadata": {
                    "name": "orders-rds-1",
                    "labels": { "crossplane.io/composite": "orders-db-xr" },
                    "annotations": { "crossplane.io/composition-resource-name": "rds-primary" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "False", "reason": "ReconcileError", "message": "DBSubnetGroupNotFoundFault" },
                        { "type": "Ready", "status": "False", "reason": "Unavailable" }
                    ]
                }
            }),
            // Orphaned managed resource referencing a deleted XR
            json!({
                "apiVersion": "s3.aws.upbound.io/v1beta1",
                "kind": "Bucket",
                "metadata": {
                    "name": "legacy-orphan-bucket",
                    "labels": { "crossplane.io/composite": "deleted-xr-99" }
                },
                "spec": { "providerConfigRef": { "name": "aws-prod" } },
                "status": {
                    "conditions": [
                        { "type": "Synced", "status": "True" },
                        { "type": "Ready", "status": "True" }
                    ]
                }
            }),
        ];

        let report = analyze_crossplane_raw(&CrossplaneAnalysisInput {
            cluster_id: &cid,
            installed: true,
            namespace: None,
            now_epoch_ms: 1_750_000_000,
            xrds: &xrds,
            compositions: &compositions,
            providers: &providers,
            functions: &functions,
            provider_configs: &provider_configs,
            claims: &claims,
            xrs: &xrs,
            managed_resources: &managed,
            events: &[],
        });

        assert!(report.installed);
        assert_eq!(report.kpis.claims_total, 1);
        assert_eq!(report.kpis.xrs_total, 1);
        assert_eq!(report.kpis.managed_total, 2);
        assert_eq!(report.kpis.orphaned_count, 1);
        assert_eq!(report.kpis.cycle_warnings_count, 0);

        // Downstream RDS Synced=False must propagate up to XR and Claim!
        let claim = report
            .nodes
            .iter()
            .find(|n| n.kind == CrossplaneNodeKind::Claim && n.name == "orders-db")
            .expect("claim node");
        assert_eq!(claim.health, HealthLevel::Error);
        assert!(
            claim
                .propagated_error
                .as_deref()
                .unwrap_or("")
                .contains("DBSubnetGroupNotFoundFault"),
            "expected propagated RDS error on claim, got {:?}",
            claim.propagated_error
        );

        // Topological layout positions are strictly ordered left-to-right across layers.
        let xr = report
            .nodes
            .iter()
            .find(|n| n.kind == CrossplaneNodeKind::CompositeResource)
            .expect("xr node");
        let mr = report
            .nodes
            .iter()
            .find(|n| n.kind == CrossplaneNodeKind::ManagedResource && n.name == "orders-rds-1")
            .expect("mr node");
        assert!(claim.x < xr.x);
        assert!(xr.x < mr.x);
    }

    #[test]
    fn detects_cycles_safely_without_infinite_loop() {
        let cid = ClusterId::from("cycle-cluster");
        let xrs = vec![
            json!({
                "apiVersion": "acme.io/v1alpha1",
                "kind": "XNet",
                "metadata": { "name": "xr-a" },
                "spec": { "resourceRefs": [{ "apiVersion": "acme.io/v1alpha1", "kind": "XNet", "name": "xr-b" }] }
            }),
            json!({
                "apiVersion": "acme.io/v1alpha1",
                "kind": "XNet",
                "metadata": { "name": "xr-b" },
                "spec": { "resourceRefs": [{ "apiVersion": "acme.io/v1alpha1", "kind": "XNet", "name": "xr-a" }] }
            }),
        ];
        let report = analyze_crossplane_raw(&CrossplaneAnalysisInput {
            cluster_id: &cid,
            installed: true,
            namespace: None,
            now_epoch_ms: 0,
            xrds: &[],
            compositions: &[],
            providers: &[],
            functions: &[],
            provider_configs: &[],
            claims: &[],
            xrs: &xrs,
            managed_resources: &[],
            events: &[],
        });
        assert!(!report.cycle_warnings.is_empty());
        assert_eq!(
            report.kpis.cycle_warnings_count,
            report.cycle_warnings.len()
        );
    }
}

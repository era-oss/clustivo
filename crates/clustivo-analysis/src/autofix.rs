//! Pure-Rust Diff-Gated Safe Auto-Fix Quick-Action Generator (`F-22.2`).
//!
//! Produces deterministic, minimal strategic-merge YAML patches with unified diff previews
//! (via [`crate::optimizer::render_minimal_unified_diff`]) for Sanitizer and Compliance findings.
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use clustivo_types::{AutoFixPatchProposal, ResourceRecord};
use serde_json::{Map, Value, json};

use crate::optimizer::render_minimal_unified_diff;
use crate::snapshot_diff::render_canonical_yaml;

/// Canonical auto-fix rule identifiers supported by [`generate_autofix_patch`].
pub const SUPPORTED_AUTOFIX_RULES: &[&str] = &[
    "allow-privilege-escalation",
    "read-only-root-filesystem",
    "run-as-non-root",
    "automount-sa-token",
    "image-pull-policy",
    "resource-requests-limits",
    "drop-all-capabilities",
    "seccomp-profile",
    "readiness-liveness-probes",
];

/// Generates a deterministic, minimal strategic-merge YAML patch proposal for a supported
/// `rule_id` against `rec` and its `raw_json` manifest. Returns `None` if the rule is
/// unsupported or does not apply to the resource kind.
#[must_use]
pub fn generate_autofix_patch(
    rec: &ResourceRecord,
    raw_json: &Value,
    rule_id: &str,
) -> Option<AutoFixPatchProposal> {
    let normalized_rule = normalize_rule_id(rule_id)?;
    let kind = rec.key.kind.kind.as_str();
    let api_version = rec.key.kind.api_version();
    let name = rec.key.name.as_str();
    let ns = rec.key.namespace.as_deref();

    let is_pod = kind.eq_ignore_ascii_case("Pod");
    let is_workload = matches!(
        kind,
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob"
    );
    let is_sa = kind.eq_ignore_ascii_case("ServiceAccount");

    let (title, rationale, requires_restart, patch_body) = match normalized_rule {
        "allow-privilege-escalation" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "securityContext": {
                            "allowPrivilegeEscalation": false
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Disable allowPrivilegeEscalation".to_owned(),
                "Prevents containers from gaining more privileges than their parent process."
                    .to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        "read-only-root-filesystem" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "securityContext": {
                            "readOnlyRootFilesystem": true
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Enable readOnlyRootFilesystem".to_owned(),
                "Mounts container root filesystems read-only to limit post-exploitation tampering."
                    .to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        "run-as-non-root" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "securityContext": {
                            "runAsNonRoot": true
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            let mut spec_patch = Map::new();
            spec_patch.insert(
                "securityContext".to_owned(),
                json!({ "runAsNonRoot": true }),
            );
            spec_patch.insert("containers".to_owned(), Value::Array(patched_containers));
            (
                "Enforce runAsNonRoot".to_owned(),
                "Ensures the kubelet rejects container images configured to execute as UID 0."
                    .to_owned(),
                true,
                wrap_pod_spec_patch(kind, Value::Object(spec_patch)),
            )
        }
        "automount-sa-token" => {
            if is_sa {
                (
                    "Disable automountServiceAccountToken".to_owned(),
                    "Prevents unnecessary Kubernetes API credentials from being mounted into Pods."
                        .to_owned(),
                    false,
                    json!({ "automountServiceAccountToken": false }),
                )
            } else if is_pod || is_workload {
                (
                    "Disable automountServiceAccountToken".to_owned(),
                    "Prevents unnecessary Kubernetes API credentials from being mounted into Pods."
                        .to_owned(),
                    true,
                    wrap_pod_spec_patch(kind, json!({ "automountServiceAccountToken": false })),
                )
            } else {
                return None;
            }
        }
        "image-pull-policy" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "imagePullPolicy": "IfNotPresent"
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Set imagePullPolicy: IfNotPresent".to_owned(),
                "Avoids unnecessary registry round-trips and pull rate-limit failures.".to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        "resource-requests-limits" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "resources": {
                            "requests": {
                                "cpu": "100m",
                                "memory": "128Mi"
                            },
                            "limits": {
                                "cpu": "500m",
                                "memory": "512Mi"
                            }
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Add default resource requests/limits".to_owned(),
                "Provides baseline scheduling requests and memory limits for cluster stability."
                    .to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        "drop-all-capabilities" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    Some(json!({
                        "name": cname,
                        "securityContext": {
                            "capabilities": {
                                "drop": ["ALL"]
                            }
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Drop ALL Linux capabilities".to_owned(),
                "Removes unnecessary Linux capabilities to satisfy Pod Security Restricted profile."
                    .to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        "seccomp-profile" => {
            if !is_pod && !is_workload {
                return None;
            }
            (
                "Set seccompProfile: RuntimeDefault".to_owned(),
                "Restricts container syscalls using the container runtime default seccomp profile."
                    .to_owned(),
                true,
                wrap_pod_spec_patch(
                    kind,
                    json!({ "securityContext": { "seccompProfile": { "type": "RuntimeDefault" } } }),
                ),
            )
        }
        "readiness-liveness-probes" => {
            if !is_pod && !is_workload {
                return None;
            }
            let containers = target_containers(raw_json, kind)?;
            let patched_containers: Vec<Value> = containers
                .iter()
                .filter_map(|c| {
                    let cname = c.get("name").and_then(Value::as_str)?;
                    let port = c
                        .get("ports")
                        .and_then(Value::as_array)
                        .and_then(|ps| ps.first())
                        .and_then(|p| p.get("containerPort"))
                        .and_then(Value::as_i64)
                        .unwrap_or(8080);
                    Some(json!({
                        "name": cname,
                        "readinessProbe": {
                            "tcpSocket": { "port": port },
                            "initialDelaySeconds": 5,
                            "periodSeconds": 10
                        },
                        "livenessProbe": {
                            "tcpSocket": { "port": port },
                            "initialDelaySeconds": 15,
                            "periodSeconds": 20
                        }
                    }))
                })
                .collect();
            if patched_containers.is_empty() {
                return None;
            }
            (
                "Add starter readiness & liveness probes".to_owned(),
                "Prevents unready pods from receiving traffic and restarts hung containers."
                    .to_owned(),
                true,
                wrap_container_patch(kind, Value::Array(patched_containers)),
            )
        }
        _ => return None,
    };

    let mut patch_doc = Map::new();
    patch_doc.insert("apiVersion".to_owned(), Value::String(api_version));
    patch_doc.insert("kind".to_owned(), Value::String(kind.to_owned()));
    let mut meta = Map::new();
    meta.insert("name".to_owned(), Value::String(name.to_owned()));
    if let Some(ns_val) = ns {
        meta.insert("namespace".to_owned(), Value::String(ns_val.to_owned()));
    }
    patch_doc.insert("metadata".to_owned(), Value::Object(meta));
    if let Value::Object(body_map) = patch_body {
        for (k, v) in body_map {
            patch_doc.insert(k, v);
        }
    }

    let patch_value = Value::Object(patch_doc);
    let patch_yaml = render_canonical_yaml(&patch_value);
    let before_yaml = render_canonical_yaml(raw_json);
    let after_value = strategic_merge_value(raw_json, &patch_value);
    let after_yaml = render_canonical_yaml(&after_value);
    let diff_path = format!(
        "{}/{}/{}.yaml",
        ns.unwrap_or("_cluster"),
        kind.to_ascii_lowercase(),
        name
    );
    let unified_diff_preview = render_minimal_unified_diff(&diff_path, &before_yaml, &after_yaml);

    Some(AutoFixPatchProposal {
        rule_id: normalized_rule.to_owned(),
        title,
        target: rec.key.clone(),
        patch_yaml,
        unified_diff_preview,
        rationale,
        requires_restart,
    })
}

fn normalize_rule_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow-privilege-escalation" | "clv-305" => Some("allow-privilege-escalation"),
        "read-only-root-filesystem" | "readonly-root-fs" | "clv-304" => {
            Some("read-only-root-filesystem")
        }
        "run-as-non-root" | "non-root" | "clv-302" => Some("run-as-non-root"),
        "automount-sa-token" | "disable-automount-sa-token" | "clv-307" => {
            Some("automount-sa-token")
        }
        "image-pull-policy" | "if-not-present" | "clv-105" => Some("image-pull-policy"),
        "resource-requests-limits" | "missing-resources" | "clv-102" => {
            Some("resource-requests-limits")
        }
        "drop-all-capabilities" | "drop-capabilities" | "clv-303" => Some("drop-all-capabilities"),
        "seccomp-profile" | "seccomp" | "clv-306" => Some("seccomp-profile"),
        "readiness-liveness-probes" | "probes" | "clv-103" => Some("readiness-liveness-probes"),
        _ => None,
    }
}

fn target_containers<'a>(raw_json: &'a Value, kind: &str) -> Option<&'a [Value]> {
    let pod_spec = match kind {
        "Pod" => raw_json.get("spec"),
        "CronJob" => raw_json
            .get("spec")
            .and_then(|s| s.get("jobTemplate"))
            .and_then(|jt| jt.get("spec"))
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec")),
        _ => raw_json
            .get("spec")
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec")),
    }?;
    pod_spec
        .get("containers")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn wrap_container_patch(kind: &str, containers: Value) -> Value {
    wrap_pod_spec_patch(kind, json!({ "containers": containers }))
}

fn wrap_pod_spec_patch(kind: &str, pod_spec: Value) -> Value {
    match kind {
        "Pod" => json!({ "spec": pod_spec }),
        "CronJob" => json!({
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": pod_spec
                        }
                    }
                }
            }
        }),
        _ => json!({
            "spec": {
                "template": {
                    "spec": pod_spec
                }
            }
        }),
    }
}

fn strategic_merge_value(base: &Value, patch: &Value) -> Value {
    match (base, patch) {
        (Value::Object(base_map), Value::Object(patch_map)) => {
            let mut merged = base_map.clone();
            for (k, pv) in patch_map {
                let updated = match merged.get(k) {
                    Some(bv) => strategic_merge_value(bv, pv),
                    None => pv.clone(),
                };
                merged.insert(k.clone(), updated);
            }
            Value::Object(merged)
        }
        (Value::Array(base_arr), Value::Array(patch_arr)) => {
            let mut merged = base_arr.clone();
            for pv in patch_arr {
                if let Some(pname) = pv.get("name").and_then(Value::as_str)
                    && let Some(idx) = merged
                        .iter()
                        .position(|b| b.get("name").and_then(Value::as_str) == Some(pname))
                {
                    merged[idx] = strategic_merge_value(&merged[idx], pv);
                    continue;
                }
                merged.push(pv.clone());
            }
            Value::Array(merged)
        }
        (_, pv) => pv.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};

    #[test]
    fn autofix_generates_caps_seccomp_and_probe_patches() {
        let rec = ResourceRecord {
            key: ObjectKey {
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
                namespace: Some("app".to_owned()),
                name: "web".to_owned(),
                uid: ResourceUid::new("dep-web"),
            },
            ..ResourceRecord::default()
        };
        let raw = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "web", "namespace": "app" },
            "spec": { "template": { "spec": {
                "containers": [{ "name": "app", "image": "web:1", "ports": [{ "containerPort": 3000 }] }]
            } } }
        });

        let caps = generate_autofix_patch(&rec, &raw, "drop-all-capabilities").unwrap();
        assert!(caps.patch_yaml.contains("ALL"));

        let seccomp = generate_autofix_patch(&rec, &raw, "seccomp-profile").unwrap();
        assert!(seccomp.patch_yaml.contains("RuntimeDefault"));

        let probes = generate_autofix_patch(&rec, &raw, "readiness-liveness-probes").unwrap();
        assert!(probes.patch_yaml.contains("readinessProbe"));
        assert!(probes.patch_yaml.contains("3000"));
    }
}

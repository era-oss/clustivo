//! Pure-Rust Helm / Kustomize Template Static Linter & Rendered Manifest Diagnostics (`F-23.10`).
//!
//! Zero `tokio`, zero filesystem I/O, zero external template runtimes. Reuses Clustivo's offline
//! Kubernetes API deprecation matrix (`upgrade::lookup_deprecation_rule`) and image pin checks.

use std::collections::{HashMap, HashSet};

use clustivo_types::{RenderedTemplateDoc, SanitizerSeverity, TemplateDiagnostic};

use crate::helpers::is_unpinned_image;
use crate::upgrade::{K8sVersion, lookup_deprecation_rule, parse_k8s_version};

/// Statically lints raw Helm template source files (`(relative_path, content)`) (`F-23.10`).
///
/// Checks:
/// - `TPL-001`: Unbalanced `{{` / `}}` Go template delimiters
/// - `TPL-002`: `toYaml` piped without `indent` / `nindent`
/// - `TPL-003`: Hardcoded deprecated or removed Kubernetes `apiVersion` (reusing `upgrade`)
#[must_use]
pub fn lint_helm_template_sources(
    files: &[(String, String)],
    target_k8s_version: Option<&str>,
) -> Vec<TemplateDiagnostic> {
    let target_ver = target_k8s_version.and_then(parse_k8s_version);
    let mut diags: Vec<TemplateDiagnostic> = Vec::new();

    for (path, content) in files {
        let mut current_api_version: Option<(u32, String)> = None;
        let mut in_comment_line: Option<u32> = None;
        let mut open_depth: usize = 0;
        let mut first_open_line: Option<u32> = None;

        for (idx, line) in content.lines().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let started_in_comment = in_comment_line.is_some();

            // TPL-001: Track `{{` / `}}` delimiter depth across lines, handling multi-line
            // `{{/* ... */}}` / `{{- /* ... */ -}}` comments cleanly.
            let bytes = line.as_bytes();
            let mut pos = 0usize;
            while pos < bytes.len() {
                if in_comment_line.is_some() {
                    if bytes[pos..].starts_with(b"*/") {
                        let mut k = pos + 2;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < bytes.len() && bytes[k] == b'-' {
                            k += 1;
                            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                                k += 1;
                            }
                        }
                        if k + 1 < bytes.len() && bytes[k] == b'}' && bytes[k + 1] == b'}' {
                            in_comment_line = None;
                            pos = k + 2;
                            continue;
                        }
                    }
                    pos += 1;
                    continue;
                }

                if pos + 1 < bytes.len() && bytes[pos] == b'{' && bytes[pos + 1] == b'{' {
                    let mut k = pos + 2;
                    if k < bytes.len() && bytes[k] == b'-' {
                        k += 1;
                    }
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k + 1 < bytes.len() && bytes[k] == b'/' && bytes[k + 1] == b'*' {
                        in_comment_line = Some(line_no);
                        pos = k + 2;
                        continue;
                    }
                    open_depth = open_depth.saturating_add(1);
                    if first_open_line.is_none() {
                        first_open_line = Some(line_no);
                    }
                    pos += 2;
                    continue;
                }

                if pos + 1 < bytes.len() && bytes[pos] == b'}' && bytes[pos + 1] == b'}' {
                    if open_depth == 0 {
                        diags.push(TemplateDiagnostic {
                            rule_id: "TPL-001".to_owned(),
                            severity: SanitizerSeverity::Error,
                            file_path: path.clone(),
                            line_no: Some(line_no),
                            message: "Stray closing '}}' Helm template delimiter without a matching '{{'.".to_owned(),
                            remediation: "Ensure every '{{' has a matching '}}' delimiter."
                                .to_owned(),
                        });
                    } else {
                        open_depth -= 1;
                        if open_depth == 0 {
                            first_open_line = None;
                        }
                    }
                    pos += 2;
                    continue;
                }

                pos += 1;
            }

            // Skip TPL-002 / TPL-003 on lines strictly inside a multi-line Helm comment block.
            if started_in_comment && in_comment_line.is_some() {
                continue;
            }

            // TPL-002: `toYaml` without `indent` or `nindent`
            if line.contains("toYaml") && !line.contains("indent") && !line.contains("nindent") {
                diags.push(TemplateDiagnostic {
                    rule_id: "TPL-002".to_owned(),
                    severity: SanitizerSeverity::Warn,
                    file_path: path.clone(),
                    line_no: Some(line_no),
                    message: "Helm `toYaml` expression omits `indent` or `nindent`.".to_owned(),
                    remediation: "Pipe `toYaml` through `| nindent <spaces>` (or `| indent <spaces>`) to prevent malformed YAML indentation.".to_owned(),
                });
            }

            // TPL-003: Literal `apiVersion:` + `kind:` deprecation check
            let trimmed = line.trim();
            if trimmed == "---" {
                current_api_version = None;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("apiVersion:") {
                let api = rest.trim().trim_matches(['"', '\'']);
                if !api.is_empty() && !api.contains("{{") {
                    current_api_version = Some((line_no, api.to_owned()));
                } else {
                    current_api_version = None;
                }
            } else if let Some(rest) = trimmed.strip_prefix("kind:")
                && let Some((api_line, ref api_ver)) = current_api_version
            {
                let kind = rest.trim().trim_matches(['"', '\'']);
                if !kind.is_empty() && !kind.contains("{{") {
                    check_api_deprecation(
                        path,
                        Some(api_line),
                        api_ver,
                        kind,
                        target_ver,
                        &mut diags,
                    );
                }
            }
        }

        if let Some(comment_line) = in_comment_line {
            diags.push(TemplateDiagnostic {
                rule_id: "TPL-001".to_owned(),
                severity: SanitizerSeverity::Error,
                file_path: path.clone(),
                line_no: Some(comment_line),
                message: "Unclosed Helm template comment block '{{/*' reached end of file."
                    .to_owned(),
                remediation: "Close every '{{/*' comment block with a matching '*/}}'.".to_owned(),
            });
        }
        if open_depth > 0 {
            diags.push(TemplateDiagnostic {
                rule_id: "TPL-001".to_owned(),
                severity: SanitizerSeverity::Error,
                file_path: path.clone(),
                line_no: first_open_line,
                message: format!(
                    "Unclosed Helm template delimiter ({open_depth} unmatched '{{{{') reached end of file."
                ),
                remediation: "Ensure every '{{' has a matching '}}' delimiter.".to_owned(),
            });
        }
    }

    sort_diagnostics(&mut diags);
    diags
}

/// Statically lints a `kustomization.yaml` / `kustomization.yml` document against a list of
/// sibling/chart relative paths (`F-23.10`).
///
/// Checks:
/// - `KUST-001`: Deprecated `bases:` field (use `resources:`)
/// - `KUST-002`: Deprecated `patchesStrategicMerge:` / `patchesJson6902:` field (use `patches:`)
/// - `KUST-003`: Referenced local file missing from `existing_files` (when `existing_files` is non-empty)
/// - `KUST-004`: Parent-directory path traversal (`..`) outside the overlay root
#[must_use]
pub fn lint_kustomization_yaml(
    file_path: &str,
    raw_yaml: &str,
    existing_files: &[String],
) -> Vec<TemplateDiagnostic> {
    let mut diags: Vec<TemplateDiagnostic> = Vec::new();
    let existing_set: HashSet<String> = existing_files
        .iter()
        .map(|f| normalize_rel_path(f))
        .collect();
    let check_missing = !existing_set.is_empty();

    let mut active_list_section: Option<&str> = None;

    for (idx, raw_line) in raw_yaml.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        // Strip inline YAML comments outside quotes (simple heuristic sufficient for kustomization).
        let line = raw_line.split('#').next().unwrap_or("");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 && !trimmed.starts_with('-') {
            active_list_section = None;
            if let Some(key) = trimmed.split(':').next().map(str::trim) {
                match key {
                    "bases" => {
                        active_list_section = Some("bases");
                        diags.push(TemplateDiagnostic {
                            rule_id: "KUST-001".to_owned(),
                            severity: SanitizerSeverity::Warn,
                            file_path: file_path.to_owned(),
                            line_no: Some(line_no),
                            message: "Deprecated Kustomize field `bases:` detected.".to_owned(),
                            remediation: "Migrate `bases:` entries into `resources:` (Kustomize v5+ removes `bases:`).".to_owned(),
                        });
                    }
                    "patchesStrategicMerge" | "patchesJson6902" => {
                        active_list_section = Some(key);
                        diags.push(TemplateDiagnostic {
                            rule_id: "KUST-002".to_owned(),
                            severity: SanitizerSeverity::Warn,
                            file_path: file_path.to_owned(),
                            line_no: Some(line_no),
                            message: format!("Deprecated Kustomize field `{key}:` detected."),
                            remediation: "Migrate to the unified `patches:` field with `path:` or inline `patch:`.".to_owned(),
                        });
                    }
                    "resources" | "components" | "patches" | "crds" => {
                        active_list_section = Some(key);
                    }
                    _ => {}
                }
            }
            continue;
        }

        // Inspect list entries under path-referencing sections
        if active_list_section.is_some() {
            let candidate_path = if let Some(rest) = trimmed.strip_prefix("- path:") {
                Some(rest.trim().trim_matches(['"', '\'']))
            } else if let Some(rest) = trimmed.strip_prefix("path:") {
                Some(rest.trim().trim_matches(['"', '\'']))
            } else if let Some(rest) = trimmed.strip_prefix('-') {
                let item = rest.trim().trim_matches(['"', '\'']);
                // Skip mapping items like `- target:` or inline multiline patches
                if item.is_empty() || item.contains(':') && !item.contains("://") {
                    None
                } else {
                    Some(item)
                }
            } else {
                None
            };

            if let Some(ref_path) = candidate_path {
                // Skip remote Git/HTTP URLs
                if ref_path.contains("://")
                    || ref_path.starts_with("github.com/")
                    || ref_path.starts_with("git::")
                {
                    continue;
                }

                // KUST-004: `..` path escape
                if ref_path.split(['/', '\\']).any(|seg| seg == "..") {
                    diags.push(TemplateDiagnostic {
                        rule_id: "KUST-004".to_owned(),
                        severity: SanitizerSeverity::Error,
                        file_path: file_path.to_owned(),
                        line_no: Some(line_no),
                        message: format!(
                            "Kustomize reference '{ref_path}' traverses parent directories ('..')."
                        ),
                        remediation: "Keep Kustomize resources and patches self-contained within the overlay root or use a pinned component/base repository.".to_owned(),
                    });
                    continue;
                }

                // KUST-003: Missing local file reference
                if check_missing {
                    let norm = normalize_rel_path(ref_path);
                    let exists = existing_set.contains(&norm)
                        || existing_set
                            .iter()
                            .any(|f| f.starts_with(&format!("{norm}/")));
                    if !exists {
                        diags.push(TemplateDiagnostic {
                            rule_id: "KUST-003".to_owned(),
                            severity: SanitizerSeverity::Error,
                            file_path: file_path.to_owned(),
                            line_no: Some(line_no),
                            message: format!(
                                "Referenced Kustomize path '{ref_path}' does not exist in overlay."
                            ),
                            remediation: "Create the missing manifest file or remove the stale entry from kustomization.yaml.".to_owned(),
                        });
                    }
                }
            }
        }
    }

    sort_diagnostics(&mut diags);
    diags
}

/// Lints rendered Kubernetes manifests produced by `helm template` or `kubectl kustomize`
/// (`F-23.10`).
///
/// Checks:
/// - `TPL-003`: Deprecated or removed Kubernetes `apiVersion` (reusing `upgrade::lookup_deprecation_rule`)
/// - `TPL-004`: Unpinned or `:latest` container images
/// - `TPL-005`: Duplicate `(apiVersion, kind, namespace, name)` objects across rendered output
/// - `TPL-006`: Privileged containers (`privileged: true`)
#[must_use]
pub fn lint_rendered_manifests(
    docs: &[RenderedTemplateDoc],
    target_k8s_version: Option<&str>,
) -> Vec<TemplateDiagnostic> {
    let target_ver = target_k8s_version.and_then(parse_k8s_version);
    let mut diags: Vec<TemplateDiagnostic> = Vec::new();
    let mut seen_objects: HashMap<(String, String, Option<String>, String), String> =
        HashMap::new();

    for doc in docs {
        // TPL-003: Deprecated/removed API version
        check_api_deprecation(
            &doc.source_file,
            None,
            &doc.api_version,
            &doc.kind,
            target_ver,
            &mut diags,
        );

        // TPL-005: Duplicate object identity
        if !doc.kind.is_empty() && !doc.name.is_empty() {
            let identity = (
                doc.api_version.clone(),
                doc.kind.clone(),
                doc.namespace.clone(),
                doc.name.clone(),
            );
            if let Some(first_file) = seen_objects.get(&identity) {
                diags.push(TemplateDiagnostic {
                    rule_id: "TPL-005".to_owned(),
                    severity: SanitizerSeverity::Error,
                    file_path: doc.source_file.clone(),
                    line_no: None,
                    message: format!(
                        "Duplicate rendered resource {}/{} '{}' (also emitted in '{first_file}').",
                        doc.api_version, doc.kind, doc.name
                    ),
                    remediation: "Ensure each rendered Kubernetes object has a unique (GVK, namespace, name) identity.".to_owned(),
                });
            } else {
                seen_objects.insert(identity, doc.source_file.clone());
            }
        }

        // Line-based inspection of rendered YAML for `:latest`/unpinned images and `privileged: true`
        for (idx, raw_line) in doc.rendered_yaml.lines().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();

            if let Some(rest) = trimmed
                .strip_prefix("image:")
                .or_else(|| trimmed.strip_prefix("- image:"))
            {
                let img = rest.trim().trim_matches(['"', '\'']);
                if is_unpinned_image(img) {
                    diags.push(TemplateDiagnostic {
                        rule_id: "TPL-004".to_owned(),
                        severity: SanitizerSeverity::Warn,
                        file_path: doc.source_file.clone(),
                        line_no: Some(line_no),
                        message: format!(
                            "Unpinned or ':latest' container image '{img}' in {}/{}.",
                            doc.kind, doc.name
                        ),
                        remediation:
                            "Pin container images to an immutable version tag or `@sha256:` digest."
                                .to_owned(),
                    });
                }
            }

            if let Some(rest) = trimmed.strip_prefix("privileged:")
                && rest.trim().eq_ignore_ascii_case("true")
            {
                diags.push(TemplateDiagnostic {
                    rule_id: "TPL-006".to_owned(),
                    severity: SanitizerSeverity::Warn,
                    file_path: doc.source_file.clone(),
                    line_no: Some(line_no),
                    message: format!(
                        "Container requests `privileged: true` in {}/{}.",
                        doc.kind, doc.name
                    ),
                    remediation: "Remove `privileged: true` and grant only specific least-privilege Linux capabilities if required.".to_owned(),
                });
            }
        }
    }

    sort_diagnostics(&mut diags);
    diags
}

fn check_api_deprecation(
    file_path: &str,
    line_no: Option<u32>,
    api_version: &str,
    kind: &str,
    target_ver: Option<K8sVersion>,
    diags: &mut Vec<TemplateDiagnostic>,
) {
    let Some(rule) = lookup_deprecation_rule(api_version, kind) else {
        return;
    };

    let is_removed = match (target_ver, rule.removed_in) {
        (Some(tv), Some(rem)) => tv.minor_tuple() >= rem,
        (None, Some(_)) => true,
        _ => false,
    };

    let severity = if is_removed {
        SanitizerSeverity::Error
    } else {
        SanitizerSeverity::Warn
    };

    let removed_note = rule
        .removed_in
        .map(|(maj, min)| format!(" (removed in v{maj}.{min})"))
        .unwrap_or_default();

    diags.push(TemplateDiagnostic {
        rule_id: "TPL-003".to_owned(),
        severity,
        file_path: file_path.to_owned(),
        line_no,
        message: format!("Deprecated Kubernetes API `{api_version}` for `{kind}`{removed_note}."),
        remediation: format!(
            "Migrate `{kind}` from `{api_version}` to `{}`.",
            rule.replacement_api
        ),
    });
}

fn normalize_rel_path(p: &str) -> String {
    let clean = p.trim().replace('\\', "/");
    let stripped = clean.trim_start_matches("./").trim_end_matches('/');
    stripped.to_owned()
}

fn sort_diagnostics(diags: &mut [TemplateDiagnostic]) {
    diags.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_no.unwrap_or(0).cmp(&b.line_no.unwrap_or(0)))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn severity_rank(s: SanitizerSeverity) -> u8 {
    match s {
        SanitizerSeverity::Error => 3,
        SanitizerSeverity::Warn => 2,
        SanitizerSeverity::Info => 1,
    }
}

/// Checks rendered Kubernetes manifest JSON objects for dangling Service selectors,
/// `targetPort` mismatches against container ports, and missing Pod Security `runAsNonRoot`.
#[must_use]
pub fn lint_rendered_cross_refs(manifests: &[serde_json::Value]) -> Vec<TemplateDiagnostic> {
    let mut diags = Vec::new();
    let mut workload_labels: Vec<(
        String,
        std::collections::BTreeMap<String, String>,
        std::collections::BTreeSet<String>,
    )> = Vec::new();

    for m in manifests {
        let kind = m
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let ns = m
            .pointer("/metadata/namespace")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("default");
        let name = m
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<unnamed>");

        let pod_spec = match kind {
            "Pod" => m.get("spec"),
            "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
                m.pointer("/spec/template/spec")
            }
            _ => None,
        };
        if let Some(spec) = pod_spec {
            let label_ptr = if kind == "Pod" {
                "/metadata/labels"
            } else {
                "/spec/template/metadata/labels"
            };
            let labels: std::collections::BTreeMap<String, String> = m
                .pointer(label_ptr)
                .and_then(serde_json::Value::as_object)
                .map(|map| {
                    map.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            let mut ports = std::collections::BTreeSet::new();
            if let Some(cs) = spec.get("containers").and_then(serde_json::Value::as_array) {
                for c in cs {
                    if let Some(ps) = c.get("ports").and_then(serde_json::Value::as_array) {
                        for p in ps {
                            if let Some(cp) =
                                p.get("containerPort").and_then(serde_json::Value::as_i64)
                            {
                                ports.insert(cp.to_string());
                            }
                            if let Some(port_name) =
                                p.get("name").and_then(serde_json::Value::as_str)
                            {
                                ports.insert(port_name.to_owned());
                            }
                        }
                    }
                    let non_root = c
                        .pointer("/securityContext/runAsNonRoot")
                        .or_else(|| spec.pointer("/securityContext/runAsNonRoot"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if !non_root {
                        diags.push(TemplateDiagnostic {
                            rule_id: "TPL-PSS-NONROOT".to_owned(),
                            severity: SanitizerSeverity::Warn,
                            file_path: format!("{ns}/{kind}/{name}.yaml"),
                            line_no: None,
                            message: format!(
                                "{kind} '{name}' does not set securityContext.runAsNonRoot: true"
                            ),
                            remediation:
                                "Set runAsNonRoot: true at Pod or container securityContext."
                                    .to_owned(),
                        });
                    }
                }
            }
            workload_labels.push((ns.to_owned(), labels, ports));
        }
    }

    for m in manifests {
        if m.get("kind").and_then(serde_json::Value::as_str) != Some("Service") {
            continue;
        }
        let ns = m
            .pointer("/metadata/namespace")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("default");
        let name = m
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<unnamed>");
        let Some(sel) = m
            .pointer("/spec/selector")
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        if sel.is_empty() {
            continue;
        }
        let matching: Vec<_> = workload_labels
            .iter()
            .filter(|(wns, labels, _)| {
                wns == ns
                    && sel.iter().all(|(k, v)| {
                        v.as_str()
                            .is_some_and(|sv| labels.get(k).map(String::as_str) == Some(sv))
                    })
            })
            .collect();
        if matching.is_empty() {
            diags.push(TemplateDiagnostic {
                rule_id: "TPL-SVC-SELECTOR".to_owned(),
                severity: SanitizerSeverity::Error,
                file_path: format!("{ns}/Service/{name}.yaml"),
                line_no: None,
                message: format!(
                    "Service '{name}' selector matches no rendered workload in namespace '{ns}'"
                ),
                remediation: "Align spec.selector with spec.template.metadata.labels.".to_owned(),
            });
            continue;
        }
        if let Some(ports) = m
            .pointer("/spec/ports")
            .and_then(serde_json::Value::as_array)
        {
            for p in ports {
                let target = p.get("targetPort").or_else(|| p.get("port")).map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string())
                });
                let is_named = p
                    .get("targetPort")
                    .is_some_and(serde_json::Value::is_string);
                if let Some(tp) = target {
                    let mismatch = if is_named {
                        matching.iter().all(|(_, _, wports)| !wports.contains(&tp))
                    } else {
                        matching.iter().any(|(_, _, wports)| !wports.is_empty())
                            && matching
                                .iter()
                                .all(|(_, _, wports)| wports.is_empty() || !wports.contains(&tp))
                    };
                    if mismatch {
                        diags.push(TemplateDiagnostic {
                            rule_id: "TPL-SVC-PORT".to_owned(),
                            severity: SanitizerSeverity::Warn,
                            file_path: format!("{ns}/Service/{name}.yaml"),
                            line_no: None,
                            message: format!("Service '{name}' targetPort '{tp}' does not match any containerPort on matched workloads"),
                            remediation: "Update targetPort or containerPort so they match.".to_owned(),
                        });
                    }
                }
            }
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lint_rendered_cross_refs_catches_dangling_selector_port_and_pss() {
        let manifests = vec![
            json!({
                "kind": "Deployment",
                "metadata": { "name": "api", "namespace": "app" },
                "spec": { "template": {
                    "metadata": { "labels": { "app": "api" } },
                    "spec": { "containers": [{ "name": "c", "ports": [{ "containerPort": 8080 }] }] }
                } }
            }),
            json!({
                "kind": "Service",
                "metadata": { "name": "api-bad-port", "namespace": "app" },
                "spec": { "selector": { "app": "api" }, "ports": [{ "port": 80, "targetPort": 9090 }] }
            }),
            json!({
                "kind": "Service",
                "metadata": { "name": "api-orphan", "namespace": "app" },
                "spec": { "selector": { "app": "missing" }, "ports": [{ "port": 80 }] }
            }),
        ];
        let diags = lint_rendered_cross_refs(&manifests);
        assert!(diags.iter().any(|d| d.rule_id == "TPL-SVC-SELECTOR"));
        assert!(diags.iter().any(|d| d.rule_id == "TPL-SVC-PORT"));
        assert!(diags.iter().any(|d| d.rule_id == "TPL-PSS-NONROOT"));
    }
}

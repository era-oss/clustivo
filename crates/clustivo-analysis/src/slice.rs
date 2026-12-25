//! Pure-Rust Multi-Document YAML Slicer & Neat Stripper (`F-21.6`).
//!
//! Splits multi-document Kubernetes YAML (separated by `---`) into clean, Neat-stripped
//! `<ns-or-_cluster>/<kind>/<name>.yaml` pairs with OS-mode-independent lexical path
//! sanitization rejecting `..`, absolute/drive paths, control characters, and duplicate collisions.
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use std::collections::BTreeSet;

/// Strips volatile Kubernetes fields and slices multi-document YAML into deterministic
/// `(relative_path, cleaned_yaml)` pairs.
pub fn slice_manifests_to_paths(yaml: &str) -> Result<Vec<(String, String)>, String> {
    let mut results = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for raw_doc in split_yaml_documents(yaml) {
        let trimmed = raw_doc.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip comment-only documents
        if trimmed
            .lines()
            .all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
        {
            continue;
        }

        let Some(meta) = extract_doc_metadata(trimmed) else {
            return Err("Manifest document is missing required kind or metadata.name".to_owned());
        };

        let ns_seg = meta.namespace.as_deref().unwrap_or("_cluster");
        let kind_seg = meta.kind.to_ascii_lowercase();
        let name_seg = meta.name.as_str();

        validate_path_segment(ns_seg, "namespace")?;
        validate_path_segment(&kind_seg, "kind")?;
        validate_path_segment(name_seg, "name")?;

        let rel_path = format!("{ns_seg}/{kind_seg}/{name_seg}.yaml");
        if !seen_paths.insert(rel_path.clone()) {
            return Err(format!(
                "Duplicate manifest output path collision: {rel_path}"
            ));
        }

        let cleaned = strip_neat_yaml_doc(trimmed);
        results.push((rel_path, cleaned));
    }

    Ok(results)
}

#[derive(Debug)]
struct DocMeta {
    kind: String,
    name: String,
    namespace: Option<String>,
}

fn split_yaml_documents(input: &str) -> Vec<&str> {
    let mut docs = Vec::new();
    let mut start = 0usize;
    let mut offset = 0usize;

    for line in input.split_inclusive('\n') {
        let t = line.trim();
        if t == "---" || t == "..." {
            docs.push(&input[start..offset]);
            start = offset + line.len();
        }
        offset += line.len();
    }
    if start < input.len() {
        docs.push(&input[start..]);
    }
    docs
}

fn extract_doc_metadata(doc: &str) -> Option<DocMeta> {
    // Support JSON-formatted YAML documents cleanly
    if doc.trim_start().starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(doc)
    {
        let kind = val.get("kind").and_then(|v| v.as_str())?.trim().to_owned();
        let name = val
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())?
            .trim()
            .to_owned();
        let namespace = val
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if kind.is_empty() || name.is_empty() {
            return None;
        }
        return Some(DocMeta {
            kind,
            name,
            namespace,
        });
    }

    let mut kind: Option<String> = None;
    let mut name: Option<String> = None;
    let mut namespace: Option<String> = None;
    let mut in_metadata = false;
    let mut meta_indent = 0usize;
    let mut meta_child_indent: Option<usize> = None;

    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);

        if indent == 0 {
            in_metadata = false;
            meta_child_indent = None;
            if let Some(rest) = trimmed.strip_prefix("kind:") {
                let v = unquote_yaml_scalar(rest.trim());
                if !v.is_empty() {
                    kind = Some(v);
                }
            } else if trimmed == "metadata:" || trimmed.starts_with("metadata: ") {
                in_metadata = true;
                meta_indent = indent;
            }
            continue;
        }

        if in_metadata {
            if indent <= meta_indent {
                in_metadata = false;
                meta_child_indent = None;
                continue;
            }
            let child_indent = *meta_child_indent.get_or_insert(indent);
            if indent == child_indent {
                if let Some(rest) = trimmed.strip_prefix("name:") {
                    let v = unquote_yaml_scalar(rest.trim());
                    if !v.is_empty() {
                        name = Some(v);
                    }
                } else if let Some(rest) = trimmed.strip_prefix("namespace:") {
                    let v = unquote_yaml_scalar(rest.trim());
                    if !v.is_empty() {
                        namespace = Some(v);
                    }
                }
            }
        }
    }

    Some(DocMeta {
        kind: kind?,
        name: name?,
        namespace,
    })
}

fn strip_neat_yaml_doc(doc: &str) -> String {
    // Handle JSON-formatted YAML docs via serde_json
    if doc.trim_start().starts_with('{')
        && let Ok(mut val) = serde_json::from_str::<serde_json::Value>(doc)
    {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("status");
            if let Some(meta) = obj.get_mut("metadata").and_then(|v| v.as_object_mut()) {
                for key in [
                    "uid",
                    "resourceVersion",
                    "generation",
                    "creationTimestamp",
                    "managedFields",
                    "selfLink",
                ] {
                    meta.remove(key);
                }
            }
            if let Some(spec) = obj.get_mut("spec").and_then(|v| v.as_object_mut()) {
                let is_none_ip = spec
                    .get("clusterIP")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("None"));
                if !is_none_ip {
                    spec.remove("clusterIP");
                    spec.remove("clusterIPs");
                }
            }
        }
        return crate::snapshot_diff::render_canonical_yaml(&val);
    }

    let mut out = String::new();
    let mut skip_indent: Option<usize> = None;
    let mut current_top_section = "";

    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if skip_indent.is_none() {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        let indent = leading_spaces(line);

        if let Some(base_indent) = skip_indent {
            if indent > base_indent {
                continue;
            }
            skip_indent = None;
        }

        if indent == 0 {
            if let Some((key, _)) = trimmed.split_once(':') {
                current_top_section = key.trim();
                if current_top_section == "status" {
                    skip_indent = Some(0);
                    continue;
                }
            } else {
                current_top_section = "";
            }
        } else if current_top_section == "metadata" {
            if let Some((key, _)) = trimmed.split_once(':') {
                let k = key.trim();
                if matches!(
                    k,
                    "uid"
                        | "resourceVersion"
                        | "generation"
                        | "creationTimestamp"
                        | "managedFields"
                        | "selfLink"
                ) {
                    skip_indent = Some(indent);
                    continue;
                }
            }
        } else if current_top_section == "spec"
            && let Some((key, rest)) = trimmed.split_once(':')
        {
            let k = key.trim();
            if k == "clusterIP" {
                let v = unquote_yaml_scalar(rest.trim());
                if !v.eq_ignore_ascii_case("None") {
                    skip_indent = Some(indent);
                    continue;
                }
            } else if k == "clusterIPs" {
                skip_indent = Some(indent);
                continue;
            }
        }

        out.push_str(line);
        out.push('\n');
    }

    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn validate_path_segment(seg: &str, label: &str) -> Result<(), String> {
    if seg.is_empty() {
        return Err(format!("Empty {label} path segment"));
    }
    if seg == "." || seg == ".." || seg.contains("..") {
        return Err(format!("Path traversal rejected in {label}: {seg}"));
    }
    if seg.starts_with('/') || seg.starts_with('\\') || seg.contains('/') || seg.contains('\\') {
        return Err(format!("Path separator rejected in {label}: {seg}"));
    }
    if seg.contains(':') {
        return Err(format!(
            "Drive/colon path character rejected in {label}: {seg}"
        ));
    }
    if seg.chars().any(char::is_control) {
        return Err(format!("Control character rejected in {label}"));
    }
    Ok(())
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        inner.to_owned()
    } else if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        s.to_owned()
    }
}

/// Canonical Kubernetes apply-order rank (`Namespace -> CRD -> RBAC -> Config -> Storage -> Workload -> Service -> Ingress`).
#[must_use]
pub fn apply_order_rank(kind: &str) -> u8 {
    match kind.to_ascii_lowercase().as_str() {
        "namespace" => 0,
        "customresourcedefinition" => 1,
        "serviceaccount" | "role" | "clusterrole" | "rolebinding" | "clusterrolebinding" => 2,
        "configmap" | "secret" | "externalsecret" => 3,
        "storageclass" | "persistentvolume" | "persistentvolumeclaim" => 4,
        "service" => 5,
        "deployment" | "statefulset" | "daemonset" | "job" | "cronjob" | "pod" => 6,
        "horizontalpodautoscaler" | "poddisruptionbudget" | "networkpolicy" => 7,
        "ingress" | "gateway" | "httproute" => 8,
        _ => 9,
    }
}

/// Dependency-ordered `(path, yaml)` entries paired with any duplicate output paths.
pub type SlicedManifestResult = (Vec<(String, String)>, Vec<String>);

/// Slices multi-document YAML into dependency-ordered `(path, yaml)` pairs and reports any duplicate output paths.
pub fn slice_manifests_ordered(yaml: &str) -> Result<SlicedManifestResult, String> {
    let mut entries = slice_manifests_to_paths(yaml)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut duplicates = Vec::new();
    for (path, _) in &entries {
        if !seen.insert(path.clone()) {
            duplicates.push(path.clone());
        }
    }
    entries.sort_by(|a, b| {
        let rank_a = apply_order_rank(a.0.split('/').nth(1).unwrap_or(""));
        let rank_b = apply_order_rank(b.0.split('/').nth(1).unwrap_or(""));
        rank_a.cmp(&rank_b).then_with(|| a.0.cmp(&b.0))
    });
    Ok((entries, duplicates))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_manifests_ordered_sorts_by_apply_order_and_rejects_duplicates() {
        let multi = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
---
apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  namespace: app
"#;
        let (ordered, dups) = slice_manifests_ordered(multi).unwrap();
        assert!(ordered[0].0.contains("namespace"));
        assert!(ordered[1].0.contains("configmap"));
        assert!(ordered.last().unwrap().0.contains("deployment"));
        assert!(dups.is_empty());

        let dup_yaml = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  namespace: app
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg
  namespace: app
"#;
        let err = slice_manifests_ordered(dup_yaml).unwrap_err();
        assert!(err.contains("Duplicate manifest output path collision"));
    }
}

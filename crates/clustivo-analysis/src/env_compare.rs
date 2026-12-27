//! Pure-Rust, zero-I/O Multi-Cluster Environment Compare Matrix engine (`P0-3`).
//!
//! Compares Kubernetes resources side-by-side across `2..=4` environments (e.g.
//! `Dev ↔ Staging ↔ Prod`), highlighting image tag skew, replica drift, CPU/memory
//! request/limit drift, ConfigMap key drift, Secret **key-only** drift, and missing/extra
//! workloads.
//!
//! **Non-negotiable security invariant:** For `Secret` resources, ONLY sorted key names
//! (`summary_json["dataKeys"]`, or keys of `summary_json["data"]` / `summary_json["stringData"]`)
//! are extracted and compared. Secret **values** are NEVER read, stored, hashed, or emitted.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ClusterSnapshot, CompareEnvironmentTarget, CompareResourceCell, CpuMillicores,
    EnvironmentCompareMatrix, EnvironmentCompareRow, EnvironmentDriftStatus, HealthLevel,
    MemoryBytes, MultiClusterCompareSpec, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{all_resources, extract_all_containers, json_at, json_str, json_u64};

/// Default kinds compared when [`MultiClusterCompareSpec::kinds`] is empty.
const DEFAULT_COMPARE_KINDS: &[&str] = &[
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "CronJob",
    "Service",
    "Ingress",
    "HTTPRoute",
    "ConfigMap",
    "Secret",
    "HorizontalPodAutoscaler",
    "PodDisruptionBudget",
];

/// Pure-Rust Multi-Cluster Environment Compare Matrix builder (`P0-3`).
///
/// SECURITY INVARIANT: For `Secret` resources, ONLY sorted key names are extracted and
/// compared — Secret values are NEVER read, stored, hashed, or emitted.
#[must_use]
pub fn build_environment_compare_matrix(
    spec: &MultiClusterCompareSpec,
    snapshots: &[(CompareEnvironmentTarget, &ClusterSnapshot)],
    now_epoch_ms: i64,
) -> EnvironmentCompareMatrix {
    let targets: Vec<CompareEnvironmentTarget> = if spec.targets.is_empty() {
        snapshots.iter().map(|(t, _)| t.clone()).collect()
    } else {
        spec.targets.clone()
    };

    let allowed_kinds: Vec<String> = if spec.kinds.is_empty() {
        DEFAULT_COMPARE_KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect()
    } else {
        spec.kinds
            .iter()
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty())
            .collect()
    };

    let name_filter = spec
        .name_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    // Map each target column to its indexed `(kind, name) -> &ResourceRecord`.
    let mut column_maps: Vec<BTreeMap<(String, String), &ResourceRecord>> =
        Vec::with_capacity(targets.len());
    let mut universe: BTreeSet<(String, String)> = BTreeSet::new();

    for target in &targets {
        let snap = find_snapshot_for_target(target, snapshots);
        let mut map: BTreeMap<(String, String), &ResourceRecord> = BTreeMap::new();

        if let Some(snapshot) = snap {
            let mut candidates: Vec<&ResourceRecord> = all_resources(snapshot)
                .into_iter()
                .filter(|rec| matches_target_filter(rec, target, &allowed_kinds, &name_filter))
                .collect();

            // Deterministic ordering if multiple namespaces contain the same `(kind, name)`
            // when `target.namespace` is `None`.
            candidates.sort_by(|a, b| {
                a.key
                    .namespace
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.key.namespace.as_deref().unwrap_or(""))
                    .then_with(|| a.key.name.cmp(&b.key.name))
            });

            for rec in candidates {
                let row_key = (rec.key.kind.kind.clone(), rec.key.name.clone());
                map.entry(row_key.clone()).or_insert(rec);
                universe.insert(row_key);
            }
        }

        column_maps.push(map);
    }

    let mut total_resources: usize = 0;
    let mut synced_count: usize = 0;
    let mut drifted_count: usize = 0;
    let mut image_skew_count: usize = 0;
    let mut missing_count: usize = 0;
    let mut secret_key_skew_count: usize = 0;
    let mut rows: Vec<EnvironmentCompareRow> = Vec::new();

    for (kind, name) in universe {
        total_resources = total_resources.saturating_add(1);
        let is_secret = kind.eq_ignore_ascii_case("Secret");
        let is_config_map = kind.eq_ignore_ascii_case("ConfigMap");

        let mut cells: Vec<CompareResourceCell> = Vec::with_capacity(targets.len());
        let mut spec_fingerprints: Vec<Option<String>> = Vec::with_capacity(targets.len());

        for map in &column_maps {
            if let Some(rec) = map.get(&(kind.clone(), name.clone())) {
                let cell = extract_cell(rec);
                let fp = if is_secret || is_config_map {
                    // NEVER compute any JSON fingerprint on Secrets!
                    None
                } else {
                    extract_safe_spec_fingerprint(rec)
                };
                cells.push(cell);
                spec_fingerprints.push(fp);
            } else {
                cells.push(CompareResourceCell {
                    present: false,
                    summary: "Missing".to_owned(),
                    ..CompareResourceCell::default()
                });
                spec_fingerprints.push(None);
            }
        }

        let (status, drift_tags, missing_keys_by_target, drift_summary) = classify_row(
            &kind,
            is_secret,
            is_config_map,
            &mut cells,
            &spec_fingerprints,
        );

        if status == EnvironmentDriftStatus::Synced {
            synced_count = synced_count.saturating_add(1);
        } else {
            drifted_count = drifted_count.saturating_add(1);
        }
        if drift_tags.contains(&EnvironmentDriftStatus::ImageSkew) {
            image_skew_count = image_skew_count.saturating_add(1);
        }
        if drift_tags.contains(&EnvironmentDriftStatus::MissingInTarget) {
            missing_count = missing_count.saturating_add(1);
        }
        if drift_tags.contains(&EnvironmentDriftStatus::SecretKeySkew) {
            secret_key_skew_count = secret_key_skew_count.saturating_add(1);
        }

        if spec.only_drifted && status == EnvironmentDriftStatus::Synced {
            continue;
        }

        rows.push(EnvironmentCompareRow {
            kind,
            name,
            status,
            drift_tags,
            cells,
            missing_keys_by_target,
            drift_summary,
        });
    }

    rows.sort_by(|a, b| {
        drift_priority(a.status)
            .cmp(&drift_priority(b.status))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });

    EnvironmentCompareMatrix {
        targets,
        total_resources,
        synced_count,
        drifted_count,
        image_skew_count,
        missing_count,
        secret_key_skew_count,
        rows,
        generated_at_epoch_ms: now_epoch_ms,
    }
}

/// Formats a compare matrix as a release-readiness Markdown table (zero Secret values).
#[must_use]
pub fn render_compare_matrix_markdown(matrix: &EnvironmentCompareMatrix) -> String {
    let mut out = String::new();
    let target_labels: Vec<&str> = matrix.targets.iter().map(|t| t.label.as_str()).collect();

    out.push_str("# Multi-Cluster Environment Compare Matrix\n\n");
    if !target_labels.is_empty() {
        out.push_str("**Environments:** ");
        out.push_str(&target_labels.join(" → "));
        out.push_str("\n\n");
    }
    out.push_str(&format!(
        "- **Total Resources:** {}\n- **Synced:** {}\n- **Drifted:** {}\n- **Image Skew:** {}\n- **Missing:** {}\n- **Secret Key Skew:** {}\n\n",
        matrix.total_resources,
        matrix.synced_count,
        matrix.drifted_count,
        matrix.image_skew_count,
        matrix.missing_count,
        matrix.secret_key_skew_count,
    ));
    out.push_str(
        "> Security note: Secret resources display sorted key names only — values are never read, hashed, or exported.\n\n",
    );

    if matrix.rows.is_empty() {
        out.push_str("_No matching resources._\n");
        return out;
    }

    // Header row.
    out.push_str("| Kind | Name | Status |");
    for label in &target_labels {
        out.push(' ');
        out.push_str(&md_escape(label));
        out.push_str(" |");
    }
    out.push_str(" Drift Summary |\n");

    // Separator row.
    out.push_str("| :--- | :--- | :--- |");
    for _ in &target_labels {
        out.push_str(" :--- |");
    }
    out.push_str(" :--- |\n");

    for row in &matrix.rows {
        out.push_str(&format!(
            "| {} | {} | {} |",
            md_escape(&row.kind),
            md_escape(&row.name),
            status_label(row.status),
        ));
        for cell in &row.cells {
            let text = if cell.present {
                cell.summary.as_str()
            } else {
                "— missing"
            };
            out.push(' ');
            out.push_str(&md_escape(text));
            out.push_str(" |");
        }
        out.push(' ');
        out.push_str(&md_escape(&row.drift_summary));
        out.push_str(" |\n");
    }

    out
}

/// Formats a compare matrix as RFC 4180 CSV with spreadsheet formula-injection neutralization
/// (zero Secret values).
#[must_use]
pub fn render_compare_matrix_csv(matrix: &EnvironmentCompareMatrix) -> String {
    let mut out = String::new();
    let mut header = vec!["kind".to_owned(), "name".to_owned(), "status".to_owned()];
    for target in &matrix.targets {
        header.push(csv_escape(&target.label));
    }
    header.push("drift_summary".to_owned());
    out.push_str(&header.join(","));
    out.push('\n');

    for row in &matrix.rows {
        let mut fields = Vec::with_capacity(4 + matrix.targets.len());
        fields.push(csv_escape(&row.kind));
        fields.push(csv_escape(&row.name));
        fields.push(csv_escape(status_label(row.status)));
        for cell in &row.cells {
            let text = if cell.present {
                cell.summary.as_str()
            } else {
                "missing"
            };
            fields.push(csv_escape(text));
        }
        fields.push(csv_escape(&row.drift_summary));
        out.push_str(&fields.join(","));
        out.push('\n');
    }

    out
}

fn find_snapshot_for_target<'a>(
    target: &CompareEnvironmentTarget,
    snapshots: &'a [(CompareEnvironmentTarget, &'a ClusterSnapshot)],
) -> Option<&'a ClusterSnapshot> {
    snapshots
        .iter()
        .find(|(cand, _)| {
            cand.cluster_id == target.cluster_id
                && cand.label == target.label
                && cand.namespace == target.namespace
        })
        .or_else(|| {
            snapshots.iter().find(|(cand, _)| {
                cand.cluster_id == target.cluster_id && cand.label == target.label
            })
        })
        .or_else(|| {
            snapshots
                .iter()
                .find(|(cand, _)| cand.cluster_id == target.cluster_id)
        })
        .map(|(_, snap)| *snap)
}

fn matches_target_filter(
    rec: &ResourceRecord,
    target: &CompareEnvironmentTarget,
    allowed_kinds: &[String],
    name_filter: &Option<String>,
) -> bool {
    if !allowed_kinds
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&rec.key.kind.kind))
    {
        return false;
    }
    if let Some(target_ns) = target.namespace.as_deref().filter(|s| !s.trim().is_empty())
        && rec.key.namespace.as_deref() != Some(target_ns)
    {
        return false;
    }
    if let Some(filter) = name_filter
        && !rec.key.name.to_ascii_lowercase().contains(filter)
    {
        return false;
    }
    true
}

/// Extracts a safe [`CompareResourceCell`] for a single resource record.
///
/// SECURITY INVARIANT: For `Secret` records, ONLY sorted key names are read from `dataKeys`,
/// `data` object keys, or `stringData` object keys. Values are NEVER inspected, hashed, or copied.
fn extract_cell(rec: &ResourceRecord) -> CompareResourceCell {
    let kind = rec.key.kind.kind.as_str();
    let is_secret = kind.eq_ignore_ascii_case("Secret");
    let is_config_map = kind.eq_ignore_ascii_case("ConfigMap");

    if is_secret {
        let data_keys = extract_secret_key_names_only(rec);
        let summary = if !data_keys.is_empty() {
            format!("{} keys", data_keys.len())
        } else if let Some(count_str) = rec.extra_columns.get("Keys")
            && let Ok(count) = count_str.trim().parse::<usize>()
        {
            format!("{count} keys")
        } else {
            "0 keys".to_owned()
        };
        return CompareResourceCell {
            present: true,
            object_key: Some(rec.key.clone()),
            health: rec.health,
            data_keys,
            summary,
            ..CompareResourceCell::default()
        };
    }

    if is_config_map {
        let data_keys = extract_configmap_key_names(rec);
        let summary = if !data_keys.is_empty() {
            format!("{} keys", data_keys.len())
        } else if let Some(count_str) = rec.extra_columns.get("Keys")
            && let Ok(count) = count_str.trim().parse::<usize>()
        {
            format!("{count} keys")
        } else {
            "0 keys".to_owned()
        };
        return CompareResourceCell {
            present: true,
            object_key: Some(rec.key.clone()),
            health: rec.health,
            data_keys,
            summary,
            ..CompareResourceCell::default()
        };
    }

    let images = extract_sorted_images(rec);
    let (replicas_desired, replicas_ready) = extract_replicas(rec);
    let (cpu_request_m, cpu_limit_m, mem_request_bytes, mem_limit_bytes) = extract_resources(rec);

    let summary = build_cell_summary(
        rec,
        &images,
        replicas_desired,
        replicas_ready,
        cpu_request_m,
        cpu_limit_m,
        mem_request_bytes,
        mem_limit_bytes,
    );

    CompareResourceCell {
        present: true,
        object_key: Some(rec.key.clone()),
        health: rec.health,
        images,
        replicas_desired,
        replicas_ready,
        cpu_request_m,
        cpu_limit_m,
        mem_request_bytes,
        mem_limit_bytes,
        data_keys: Vec::new(),
        summary,
        differs_from_baseline: false,
    }
}

/// Strictly key-only extractor for Kubernetes `Secret` resources.
///
/// Reads ONLY:
/// - `summary_json["dataKeys"]` (array of key names preserved by live cache projection),
/// - keys of `summary_json["data"]` object (ignoring every value completely),
/// - keys of `summary_json["stringData"]` object (ignoring every value completely).
fn extract_secret_key_names_only(rec: &ResourceRecord) -> Vec<String> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    if let Some(json) = rec.summary_json.as_ref() {
        if let Some(arr) = json.get("dataKeys").and_then(Value::as_array) {
            for item in arr {
                if let Some(k) = item.as_str() {
                    keys.insert(k.to_owned());
                }
            }
        }
        if let Some(map) = json.get("data").and_then(Value::as_object) {
            for k in map.keys() {
                keys.insert(k.clone());
            }
        }
        if let Some(map) = json.get("stringData").and_then(Value::as_object) {
            for k in map.keys() {
                keys.insert(k.clone());
            }
        }
    }
    keys.into_iter().collect()
}

fn extract_configmap_key_names(rec: &ResourceRecord) -> Vec<String> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    if let Some(json) = rec.summary_json.as_ref() {
        if let Some(map) = json.get("data").and_then(Value::as_object) {
            for k in map.keys() {
                keys.insert(k.clone());
            }
        }
        if let Some(map) = json.get("binaryData").and_then(Value::as_object) {
            for k in map.keys() {
                keys.insert(k.clone());
            }
        }
    }
    keys.into_iter().collect()
}

fn extract_sorted_images(rec: &ResourceRecord) -> Vec<String> {
    let mut images: BTreeSet<String> = BTreeSet::new();
    for (container, _is_init) in extract_all_containers(rec) {
        if let Some(img) = container
            .get("image")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            images.insert(img.to_owned());
        }
    }
    images.into_iter().collect()
}

fn extract_replicas(rec: &ResourceRecord) -> (Option<u32>, Option<u32>) {
    if let Some((ready, desired)) = rec.ready_ratio {
        return (Some(desired), Some(ready));
    }
    let Some(json) = rec.summary_json.as_ref() else {
        return (None, None);
    };
    let desired = json_u64(json, &["spec", "replicas"])
        .or_else(|| json_u64(json, &["status", "desiredNumberScheduled"]))
        .and_then(|v| u32::try_from(v).ok());
    let ready = json_u64(json, &["status", "readyReplicas"])
        .or_else(|| json_u64(json, &["status", "numberReady"]))
        .and_then(|v| u32::try_from(v).ok());
    (desired, ready)
}

fn extract_resources(rec: &ResourceRecord) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut cpu_req: u64 = 0;
    let mut has_cpu_req = false;
    let mut cpu_lim: u64 = 0;
    let mut has_cpu_lim = false;
    let mut mem_req: u64 = 0;
    let mut has_mem_req = false;
    let mut mem_lim: u64 = 0;
    let mut has_mem_lim = false;

    for (container, is_init) in extract_all_containers(rec) {
        if is_init {
            continue;
        }
        if let Some(s) = json_str(container, &["resources", "requests", "cpu"])
            && let Ok(val) = CpuMillicores::parse_k8s(s)
        {
            cpu_req = cpu_req.saturating_add(val.as_millicores());
            has_cpu_req = true;
        }
        if let Some(s) = json_str(container, &["resources", "limits", "cpu"])
            && let Ok(val) = CpuMillicores::parse_k8s(s)
        {
            cpu_lim = cpu_lim.saturating_add(val.as_millicores());
            has_cpu_lim = true;
        }
        if let Some(s) = json_str(container, &["resources", "requests", "memory"])
            && let Ok(val) = MemoryBytes::parse_k8s(s)
        {
            mem_req = mem_req.saturating_add(val.as_bytes());
            has_mem_req = true;
        }
        if let Some(s) = json_str(container, &["resources", "limits", "memory"])
            && let Ok(val) = MemoryBytes::parse_k8s(s)
        {
            mem_lim = mem_lim.saturating_add(val.as_bytes());
            has_mem_lim = true;
        }
    }

    (
        has_cpu_req.then_some(cpu_req).or(rec.cpu_request_m),
        has_cpu_lim.then_some(cpu_lim).or(rec.cpu_limit_m),
        has_mem_req.then_some(mem_req).or(rec.mem_request_bytes),
        has_mem_lim.then_some(mem_lim).or(rec.mem_limit_bytes),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_cell_summary(
    rec: &ResourceRecord,
    images: &[String],
    replicas_desired: Option<u32>,
    replicas_ready: Option<u32>,
    cpu_request_m: Option<u64>,
    cpu_limit_m: Option<u64>,
    mem_request_bytes: Option<u64>,
    mem_limit_bytes: Option<u64>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(first_image) = images.first() {
        let short_tag = short_image_tag(first_image);
        if images.len() > 1 {
            parts.push(format!("{short_tag} (+{})", images.len() - 1));
        } else {
            parts.push(short_tag);
        }
    }
    if let Some(desired) = replicas_desired {
        let ready = replicas_ready.unwrap_or(0);
        parts.push(format!("{ready}/{desired}"));
    }
    if cpu_request_m.is_some()
        || mem_request_bytes.is_some()
        || cpu_limit_m.is_some()
        || mem_limit_bytes.is_some()
    {
        let cpu_s = cpu_request_m
            .or(cpu_limit_m)
            .map_or_else(|| "—".to_owned(), |m| CpuMillicores(m).format_human());
        let mem_s = mem_request_bytes
            .or(mem_limit_bytes)
            .map_or_else(|| "—".to_owned(), |b| MemoryBytes(b).format_binary());
        parts.push(format!("{cpu_s}/{mem_s}"));
    }

    if !parts.is_empty() {
        return parts.join(" · ");
    }

    // Non-workload kinds: safe structured summary.
    if let Some(fp) = extract_safe_spec_fingerprint(rec) {
        return fp;
    }
    if !rec.status_phase.is_empty() {
        rec.status_phase.clone()
    } else {
        match rec.health {
            HealthLevel::Healthy => "Healthy".to_owned(),
            HealthLevel::Warning => "Warning".to_owned(),
            HealthLevel::Error => "Error".to_owned(),
            HealthLevel::Pending => "Pending".to_owned(),
            HealthLevel::Unknown => "Present".to_owned(),
        }
    }
}

fn short_image_tag(image: &str) -> String {
    if let Some((_, digest)) = image.split_once("@sha256:") {
        let short: String = digest.chars().take(12).collect();
        return format!("sha256:{short}");
    }
    let last_seg = image.rsplit('/').next().unwrap_or(image);
    match last_seg.rsplit_once(':') {
        Some((_, tag)) if !tag.is_empty() => tag.to_owned(),
        _ => "latest".to_owned(),
    }
}

/// Safe structural summary for non-workload, non-Secret, non-ConfigMap kinds.
fn extract_safe_spec_fingerprint(rec: &ResourceRecord) -> Option<String> {
    let json = rec.summary_json.as_ref()?;
    match rec.key.kind.kind.as_str() {
        "Service" => {
            let svc_type = json_str(json, &["spec", "type"]).unwrap_or("ClusterIP");
            let mut ports: Vec<String> = json_at(json, &["spec", "ports"])
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| p.get("port").and_then(Value::as_u64))
                        .map(|p| p.to_string())
                        .collect()
                })
                .unwrap_or_default();
            ports.sort();
            if ports.is_empty() {
                Some(svc_type.to_owned())
            } else {
                Some(format!("{svc_type} :{}", ports.join(",")))
            }
        }
        "Ingress" => {
            let mut hosts: Vec<String> = json_at(json, &["spec", "rules"])
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| r.get("host").and_then(Value::as_str))
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            hosts.sort();
            hosts.dedup();
            if hosts.is_empty() {
                None
            } else {
                Some(hosts.join(", "))
            }
        }
        "HTTPRoute" => {
            let mut hosts: Vec<String> = json_at(json, &["spec", "hostnames"])
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            hosts.sort();
            hosts.dedup();
            if hosts.is_empty() {
                None
            } else {
                Some(hosts.join(", "))
            }
        }
        "HorizontalPodAutoscaler" => {
            let min_r = json_u64(json, &["spec", "minReplicas"]).unwrap_or(1);
            let max_r = json_u64(json, &["spec", "maxReplicas"]).unwrap_or(min_r);
            Some(format!("min {min_r} / max {max_r}"))
        }
        "PodDisruptionBudget" => {
            if let Some(min_avail) = json_at(json, &["spec", "minAvailable"]) {
                Some(format!("minAvailable={min_avail}"))
            } else {
                json_at(json, &["spec", "maxUnavailable"])
                    .map(|max_unavail| format!("maxUnavailable={max_unavail}"))
            }
        }
        _ => None,
    }
}

fn classify_row(
    _kind: &str,
    is_secret: bool,
    is_config_map: bool,
    cells: &mut [CompareResourceCell],
    spec_fingerprints: &[Option<String>],
) -> (
    EnvironmentDriftStatus,
    Vec<EnvironmentDriftStatus>,
    BTreeMap<usize, Vec<String>>,
    String,
) {
    let mut tags: BTreeSet<EnvironmentDriftStatus> = BTreeSet::new();
    let mut missing_keys_by_target: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut explanations: Vec<String> = Vec::new();

    let baseline_present = cells.first().is_some_and(|c| c.present);
    let any_missing = cells.iter().any(|c| !c.present);
    let any_present = cells.iter().any(|c| c.present);

    if any_present && any_missing {
        if baseline_present {
            tags.insert(EnvironmentDriftStatus::MissingInTarget);
            let missing_count = cells.iter().filter(|c| !c.present).count();
            explanations.push(format!("missing in {missing_count} target(s)"));
        } else {
            tags.insert(EnvironmentDriftStatus::ExtraInTarget);
            explanations.push("absent in baseline".to_owned());
        }
    }

    let present_cells: Vec<(usize, &CompareResourceCell)> = cells
        .iter()
        .enumerate()
        .filter(|(_, c)| c.present)
        .collect();

    if present_cells.len() >= 2 {
        // Image skew
        let image_sets: BTreeSet<&[String]> = present_cells
            .iter()
            .map(|(_, c)| c.images.as_slice())
            .collect();
        if image_sets.len() > 1 {
            tags.insert(EnvironmentDriftStatus::ImageSkew);
            explanations.push("image tag skew".to_owned());
        }

        // Replica skew
        let replica_sets: BTreeSet<Option<u32>> = present_cells
            .iter()
            .map(|(_, c)| c.replicas_desired)
            .collect();
        if replica_sets.len() > 1 {
            tags.insert(EnvironmentDriftStatus::ReplicaSkew);
            explanations.push("replica count drift".to_owned());
        }

        // CPU/memory request & limit drift
        type ResourceBounds = (Option<u64>, Option<u64>, Option<u64>, Option<u64>);
        let resource_sets: BTreeSet<ResourceBounds> = present_cells
            .iter()
            .map(|(_, c)| {
                (
                    c.cpu_request_m,
                    c.cpu_limit_m,
                    c.mem_request_bytes,
                    c.mem_limit_bytes,
                )
            })
            .collect();
        if resource_sets.len() > 1 {
            tags.insert(EnvironmentDriftStatus::ResourceLimitsDrift);
            explanations.push("resource requests/limits drift".to_owned());
        }

        // ConfigMap / Secret key-only diff
        if is_secret || is_config_map {
            let mut union_keys: BTreeSet<String> = BTreeSet::new();
            for (_, cell) in &present_cells {
                for key in &cell.data_keys {
                    union_keys.insert(key.clone());
                }
            }
            let mut any_key_diff = false;
            for &(idx, cell) in &present_cells {
                let present_set: BTreeSet<&str> =
                    cell.data_keys.iter().map(String::as_str).collect();
                let missing: Vec<String> = union_keys
                    .iter()
                    .filter(|k| !present_set.contains(k.as_str()))
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    any_key_diff = true;
                    missing_keys_by_target.insert(idx, missing);
                }
            }
            if any_key_diff {
                if is_secret {
                    tags.insert(EnvironmentDriftStatus::SecretKeySkew);
                    explanations.push("secret key names differ (values never read)".to_owned());
                } else {
                    tags.insert(EnvironmentDriftStatus::ConfigKeySkew);
                    explanations.push("configmap keys differ".to_owned());
                }
            }
        } else {
            // Safe spec drift for non-workload, non-secret kinds (Service/Ingress/HPA/PDB/etc.)
            let fp_sets: BTreeSet<Option<&str>> = present_cells
                .iter()
                .map(|(idx, _)| spec_fingerprints.get(*idx).and_then(|o| o.as_deref()))
                .collect();
            if fp_sets.len() > 1 {
                tags.insert(EnvironmentDriftStatus::SpecDrift);
                explanations.push("spec drift".to_owned());
            }
        }
    }

    // Mark `differs_from_baseline` per column relative to column 0.
    if let Some((base_cell, rest)) = cells.split_first_mut() {
        let base_fp = spec_fingerprints.first().and_then(|o| o.as_deref());
        for (offset, cell) in rest.iter_mut().enumerate() {
            let idx = offset + 1;
            let cell_fp = spec_fingerprints.get(idx).and_then(|o| o.as_deref());
            cell.differs_from_baseline = if base_cell.present != cell.present {
                true
            } else if !base_cell.present {
                false
            } else if is_secret || is_config_map {
                base_cell.data_keys != cell.data_keys
            } else {
                base_cell.images != cell.images
                    || base_cell.replicas_desired != cell.replicas_desired
                    || base_cell.cpu_request_m != cell.cpu_request_m
                    || base_cell.cpu_limit_m != cell.cpu_limit_m
                    || base_cell.mem_request_bytes != cell.mem_request_bytes
                    || base_cell.mem_limit_bytes != cell.mem_limit_bytes
                    || base_fp != cell_fp
            };
        }
    }

    let mut drift_tags: Vec<EnvironmentDriftStatus> = tags.into_iter().collect();
    drift_tags.sort_by_key(|s| drift_priority(*s));

    let status = drift_tags
        .first()
        .copied()
        .unwrap_or(EnvironmentDriftStatus::Synced);

    let drift_summary = if status == EnvironmentDriftStatus::Synced {
        "Synced".to_owned()
    } else {
        explanations.join("; ")
    };

    (status, drift_tags, missing_keys_by_target, drift_summary)
}

fn drift_priority(status: EnvironmentDriftStatus) -> u8 {
    match status {
        EnvironmentDriftStatus::MissingInTarget => 0,
        EnvironmentDriftStatus::SecretKeySkew => 1,
        EnvironmentDriftStatus::ImageSkew => 2,
        EnvironmentDriftStatus::ResourceLimitsDrift => 3,
        EnvironmentDriftStatus::ReplicaSkew => 4,
        EnvironmentDriftStatus::ConfigKeySkew => 5,
        EnvironmentDriftStatus::SpecDrift => 6,
        EnvironmentDriftStatus::ExtraInTarget => 7,
        EnvironmentDriftStatus::Synced => 8,
    }
}

fn status_label(status: EnvironmentDriftStatus) -> &'static str {
    match status {
        EnvironmentDriftStatus::Synced => "Synced",
        EnvironmentDriftStatus::ImageSkew => "ImageSkew",
        EnvironmentDriftStatus::ReplicaSkew => "ReplicaSkew",
        EnvironmentDriftStatus::ResourceLimitsDrift => "ResourceLimitsDrift",
        EnvironmentDriftStatus::ConfigKeySkew => "ConfigKeySkew",
        EnvironmentDriftStatus::SecretKeySkew => "SecretKeySkew",
        EnvironmentDriftStatus::MissingInTarget => "MissingInTarget",
        EnvironmentDriftStatus::ExtraInTarget => "ExtraInTarget",
        EnvironmentDriftStatus::SpecDrift => "SpecDrift",
    }
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn csv_escape(s: &str) -> String {
    // Neutralize spreadsheet formula injection (CSV/DDE injection) including NUL and leading whitespace.
    let cell = crate::billing_csv::neutralize_csv_formula_cell(s);
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape_neutralizes_leading_whitespace_newline_and_nul() {
        assert_eq!(csv_escape(" =cmd|'/C calc'!A0"), "' =cmd|'/C calc'!A0");
        assert_eq!(csv_escape("=1+1\0"), "'=1+1");
        assert_eq!(csv_escape("\n=1+1"), "\"'\n=1+1\"");
    }
}

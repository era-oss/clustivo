//! Pure-Rust Auto-Activated Ecosystem Operator Micro-Views (`F-05.6`).
//!
//! Automatically detects and extracts tailored status columns, health rollups, and contextual
//! quick actions for all 8 major Kubernetes ecosystem operators when their CRDs or resources
//! are present in a [`ClusterSnapshot`]:
//! 1. `cert-manager` (`Certificate`, `ClusterIssuer`, `Issuer`, `CertificateRequest`)
//! 2. `KEDA` (`ScaledObject`, `ScaledJob`)
//! 3. `Karpenter` (`NodePool`, `NodeClaim`, `EC2NodeClass`)
//! 4. `CloudNativePG (CNPG)` (`Cluster`, `Backup`, `ScheduledBackup`)
//! 5. `External Secrets Operator (ESO)` (`ExternalSecret`, `ClusterSecretStore`, `SecretStore`)
//! 6. `KubeVirt` (`VirtualMachine`, `VirtualMachineInstance`)
//! 7. `OLM` (`ClusterServiceVersion`, `Subscription`, `InstallPlan`)
//! 8. `Prometheus Operator` (`Prometheus`, `ServiceMonitor`, `PodMonitor`, `PrometheusRule`, `Alertmanager`)

use std::collections::BTreeSet;

use clustivo_types::{
    ClusterSnapshot, DetectedEcosystemModules, HealthLevel, OperatorKind, OperatorMicroViewSummary,
    OperatorResourceRow, ResourceRecord,
};
use serde_json::Value;

use crate::autoscaling::is_cluster_autoscaler_pod;
use crate::device_resources::{
    KNOWN_ACCELERATOR_RESOURCES, is_accelerator_resource_name, parse_quantity_u64,
};
use crate::helpers::{json_at, json_bool, json_i64, json_str, json_u64, parse_rfc3339_epoch_ms};

const MS_PER_DAY: i64 = 86_400_000;
const CERT_WARN_DAYS: i64 = 14;

/// Auto-detects per-cluster ecosystem module visibility flags controlling conditional
/// sidebar sections (Argo CD vs. Rollouts, Flux CD, External Secrets, DRA/GPU, KEDA,
/// Karpenter, VPA, Cluster Autoscaler).
///
/// **Invariant:** `argo_cd` is strictly `true` only for `argoproj.io` `Application`,
/// `ApplicationSet`, and `AppProject` — never for Argo Workflows (`Workflow`, `CronWorkflow`,
/// `WorkflowTemplate`, `ClusterWorkflowTemplate`).
#[must_use]
pub fn detect_cluster_ecosystem_modules(snapshot: &ClusterSnapshot) -> DetectedEcosystemModules {
    let mut flags = DetectedEcosystemModules::default();

    for kind_ref in &snapshot.discovered_kinds {
        apply_ecosystem_group_kind(&mut flags, &kind_ref.group, &kind_ref.kind);
    }

    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            apply_ecosystem_group_kind(&mut flags, &rec.key.kind.group, &rec.key.kind.kind);

            let kind = rec.key.kind.kind.as_str();
            if kind.eq_ignore_ascii_case("Node") && !flags.dra_or_gpu {
                if node_has_accelerator_signal(rec) {
                    flags.dra_or_gpu = true;
                }
            } else if !flags.cluster_autoscaler
                && ((kind.eq_ignore_ascii_case("ConfigMap")
                    && rec.key.namespace.as_deref() == Some("kube-system")
                    && rec.key.name == "cluster-autoscaler-status")
                    || (kind.eq_ignore_ascii_case("Pod") && record_is_cluster_autoscaler_pod(rec)))
            {
                flags.cluster_autoscaler = true;
            }
        }
    }

    flags
}

fn apply_ecosystem_group_kind(flags: &mut DetectedEcosystemModules, group: &str, kind: &str) {
    let g = group.trim().to_ascii_lowercase();
    let k = kind.trim();
    if g == "argoproj.io" {
        if matches!(k, "Application" | "ApplicationSet" | "AppProject") {
            flags.argo_cd = true;
        } else if matches!(
            k,
            "Rollout"
                | "AnalysisTemplate"
                | "ClusterAnalysisTemplate"
                | "AnalysisRun"
                | "Experiment"
        ) {
            flags.argo_rollouts = true;
        }
    } else if g == "toolkit.fluxcd.io" || g.ends_with(".toolkit.fluxcd.io") {
        flags.flux_cd = true;
    } else if g == "external-secrets.io" || g == "generators.external-secrets.io" {
        flags.external_secrets = true;
    } else if g == "resource.k8s.io"
        && matches!(
            k,
            "ResourceClaim" | "ResourceClaimTemplate" | "DeviceClass" | "ResourceSlice"
        )
    {
        flags.dra_or_gpu = true;
    } else if g == "keda.sh" && matches!(k, "ScaledObject" | "ScaledJob") {
        flags.keda = true;
    } else if g == "karpenter.sh" && matches!(k, "NodePool" | "NodeClaim") {
        flags.karpenter = true;
    } else if g == "autoscaling.k8s.io" && k == "VerticalPodAutoscaler" {
        flags.vpa = true;
    } else if g == "apiextensions.crossplane.io"
        || g == "pkg.crossplane.io"
        || g.ends_with(".crossplane.io")
    {
        flags.crossplane = true;
    } else if g == "postgresql.cnpg.io" {
        flags.cnpg = true;
    } else if g == "core.openeverest.io"
        || g == "backup.openeverest.io"
        || g == "monitoring.openeverest.io"
        || g == "extensions.openeverest.io"
        || g == "everest.percona.com"
    {
        flags.open_everest = true;
    } else if g == "kueue.x-k8s.io" {
        flags.kueue = true;
    } else if g == "jobset.x-k8s.io" {
        flags.jobset = true;
    }
}

fn node_has_accelerator_signal(node: &ResourceRecord) -> bool {
    if let Some(accel_col) = node.extra_columns.get("Accelerators") {
        let lower = accel_col.trim().to_ascii_lowercase();
        if !lower.is_empty()
            && !lower.starts_with("0×")
            && !lower.starts_with("0x")
            && (KNOWN_ACCELERATOR_RESOURCES
                .iter()
                .any(|r| lower.contains(r))
                || lower.contains("nvidia.com/mig-"))
        {
            return true;
        }
    }
    if let Some(json) = node.summary_json.as_ref() {
        for section in ["allocatable", "capacity"] {
            if let Some(obj) = json_at(json, &["status", section]).and_then(Value::as_object) {
                for (k, v) in obj {
                    if is_accelerator_resource_name(k)
                        && parse_quantity_u64(v).is_some_and(|n| n > 0)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn record_is_cluster_autoscaler_pod(rec: &ResourceRecord) -> bool {
    if rec
        .key
        .name
        .to_ascii_lowercase()
        .contains("cluster-autoscaler")
    {
        return true;
    }
    for key in [
        "app",
        "app.kubernetes.io/name",
        "app.kubernetes.io/component",
    ] {
        if rec
            .labels
            .get(key)
            .is_some_and(|v| v.to_ascii_lowercase().contains("cluster-autoscaler"))
        {
            return true;
        }
    }
    rec.summary_json
        .as_deref()
        .is_some_and(is_cluster_autoscaler_pod)
}

/// Auto-detects all installed ecosystem operators in `snapshot` and produces tailored
/// [`OperatorMicroViewSummary`] cards (`F-05.6`).
#[must_use]
pub fn detect_operators(
    snapshot: &ClusterSnapshot,
    now_epoch_ms: i64,
) -> Vec<OperatorMicroViewSummary> {
    let mut summaries = Vec::new();
    for operator in OperatorKind::ALL {
        if let Some(summary) = extract_operator_summary(operator, snapshot, now_epoch_ms) {
            summaries.push(summary);
        }
    }
    summaries
}

/// Extracts an [`OperatorMicroViewSummary`] for a single [`OperatorKind`], returning `None`
/// when neither its CRDs nor its resources exist in `snapshot`.
#[must_use]
pub fn extract_operator_summary(
    operator: OperatorKind,
    snapshot: &ClusterSnapshot,
    now_epoch_ms: i64,
) -> Option<OperatorMicroViewSummary> {
    let detected_crds = collect_detected_crds(operator, snapshot);
    let mut rows = Vec::new();

    for rec in matching_resources(operator, snapshot) {
        let row = match operator {
            OperatorKind::CertManager => extract_cert_manager_row(rec, now_epoch_ms),
            OperatorKind::Keda => extract_keda_row(rec),
            OperatorKind::Karpenter => extract_karpenter_row(rec),
            OperatorKind::CloudNativePg => extract_cnpg_row(rec),
            OperatorKind::ExternalSecrets => extract_eso_row(rec),
            OperatorKind::KubeVirt => extract_kubevirt_row(rec),
            OperatorKind::Olm => extract_olm_row(rec),
            OperatorKind::PrometheusOperator => extract_prometheus_operator_row(rec),
            OperatorKind::Velero => extract_velero_row(rec),
            OperatorKind::Flagger => extract_flagger_row(rec),
            OperatorKind::SealedSecrets => extract_sealed_secrets_row(rec),
            OperatorKind::InferenceExtension => extract_inference_extension_row(rec),
            OperatorKind::LeaderWorkerSet => extract_lws_row(rec),
            OperatorKind::KubeRay => extract_kuberay_row(rec),
        };
        rows.push(row);
    }

    if detected_crds.is_empty() && rows.is_empty() {
        return None;
    }

    rows.sort_by(|a, b| {
        health_severity_rank(b.health)
            .cmp(&health_severity_rank(a.health))
            .then_with(|| a.key.kind.kind.cmp(&b.key.kind.kind))
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    let total_resources = rows.len();
    let healthy_count = rows
        .iter()
        .filter(|r| r.health == HealthLevel::Healthy)
        .count();
    let unhealthy_count = rows
        .iter()
        .filter(|r| matches!(r.health, HealthLevel::Error | HealthLevel::Warning))
        .count();
    let health = rollup_health(&rows);
    let summary = build_operator_summary_text(operator, &rows, healthy_count, total_resources);

    Some(OperatorMicroViewSummary {
        operator,
        display_name: operator.display_name().to_owned(),
        detected_crds,
        total_resources,
        healthy_count,
        unhealthy_count,
        health,
        summary,
        rows,
    })
}

fn operator_matches_group_and_kind(operator: OperatorKind, group: &str, kind: &str) -> bool {
    let g = group.to_ascii_lowercase();
    match operator {
        OperatorKind::CertManager => {
            g.contains("cert-manager.io")
                && matches!(
                    kind,
                    "Certificate" | "ClusterIssuer" | "Issuer" | "CertificateRequest"
                )
        }
        OperatorKind::Keda => g.contains("keda.sh") && matches!(kind, "ScaledObject" | "ScaledJob"),
        OperatorKind::Karpenter => {
            (g.contains("karpenter.sh")
                || g.contains("karpenter.k8s.aws")
                || g.contains("karpenter.azure.com"))
                && matches!(kind, "NodePool" | "NodeClaim" | "EC2NodeClass")
        }
        OperatorKind::CloudNativePg => {
            g.contains("postgresql.cnpg.io")
                && matches!(kind, "Cluster" | "Backup" | "ScheduledBackup")
        }
        OperatorKind::ExternalSecrets => {
            g.contains("external-secrets.io")
                && matches!(
                    kind,
                    "ExternalSecret" | "ClusterSecretStore" | "SecretStore"
                )
        }
        OperatorKind::KubeVirt => {
            g.contains("kubevirt.io") && matches!(kind, "VirtualMachine" | "VirtualMachineInstance")
        }
        OperatorKind::Olm => {
            g.contains("operators.coreos.com")
                && matches!(
                    kind,
                    "ClusterServiceVersion" | "Subscription" | "InstallPlan"
                )
        }
        OperatorKind::PrometheusOperator => {
            g.contains("monitoring.coreos.com")
                && matches!(
                    kind,
                    "Prometheus"
                        | "ServiceMonitor"
                        | "PodMonitor"
                        | "PrometheusRule"
                        | "Alertmanager"
                )
        }
        OperatorKind::Velero => {
            g.contains("velero.io")
                && matches!(
                    kind,
                    "Backup" | "Restore" | "Schedule" | "BackupStorageLocation"
                )
        }
        OperatorKind::Flagger => {
            g.contains("flagger.app")
                && matches!(kind, "Canary" | "MetricTemplate" | "AlertProvider")
        }
        OperatorKind::SealedSecrets => g.contains("bitnami.com") && kind == "SealedSecret",
        OperatorKind::InferenceExtension => {
            g.contains("inference.networking") && matches!(kind, "InferencePool" | "InferenceModel")
        }
        OperatorKind::LeaderWorkerSet => g.contains("leaderworkerset") && kind == "LeaderWorkerSet",
        OperatorKind::KubeRay => {
            g.contains("ray.io") && matches!(kind, "RayCluster" | "RayJob" | "RayService")
        }
    }
}

fn operator_matches_discovered_group(operator: OperatorKind, group: &str) -> bool {
    let g = group.to_ascii_lowercase();
    match operator {
        OperatorKind::CertManager => g.contains("cert-manager.io"),
        OperatorKind::Keda => g.contains("keda.sh"),
        OperatorKind::Karpenter => {
            g.contains("karpenter.sh")
                || g.contains("karpenter.k8s.aws")
                || g.contains("karpenter.azure.com")
        }
        OperatorKind::CloudNativePg => g.contains("postgresql.cnpg.io"),
        OperatorKind::ExternalSecrets => g.contains("external-secrets.io"),
        OperatorKind::KubeVirt => g.contains("kubevirt.io"),
        OperatorKind::Olm => g.contains("operators.coreos.com"),
        OperatorKind::PrometheusOperator => g.contains("monitoring.coreos.com"),
        OperatorKind::Velero => g.contains("velero.io"),
        OperatorKind::Flagger => g.contains("flagger.app"),
        OperatorKind::SealedSecrets => g.contains("bitnami.com"),
        OperatorKind::InferenceExtension => g.contains("inference.networking"),
        OperatorKind::LeaderWorkerSet => g.contains("leaderworkerset"),
        OperatorKind::KubeRay => g.contains("ray.io"),
    }
}

fn collect_detected_crds(operator: OperatorKind, snapshot: &ClusterSnapshot) -> Vec<String> {
    let mut crds = BTreeSet::new();

    for kind_ref in &snapshot.discovered_kinds {
        if operator_matches_discovered_group(operator, &kind_ref.group) {
            let plural = if kind_ref.plural.is_empty() {
                format!("{}s", kind_ref.kind.to_ascii_lowercase())
            } else {
                kind_ref.plural.clone()
            };
            crds.insert(format!("{plural}.{}", kind_ref.group));
        }
    }

    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            if operator_matches_group_and_kind(operator, &rec.key.kind.group, &rec.key.kind.kind) {
                let plural = if rec.key.kind.plural.is_empty() {
                    format!("{}s", rec.key.kind.kind.to_ascii_lowercase())
                } else {
                    rec.key.kind.plural.clone()
                };
                crds.insert(format!("{plural}.{}", rec.key.kind.group));
            }
        }
    }

    crds.into_iter().collect()
}

fn matching_resources(operator: OperatorKind, snapshot: &ClusterSnapshot) -> Vec<&ResourceRecord> {
    let mut out = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            if operator_matches_group_and_kind(operator, &rec.key.kind.group, &rec.key.kind.kind) {
                out.push(rec);
            }
        }
    }
    out
}

fn find_condition<'a>(
    json: &'a Value,
    cond_type: &str,
) -> Option<(Option<&'a str>, Option<&'a str>, Option<&'a str>)> {
    let arr = json_at(json, &["status", "conditions"])?.as_array()?;
    for c in arr {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return Some((
                c.get("status").and_then(Value::as_str),
                c.get("reason").and_then(Value::as_str),
                c.get("message").and_then(Value::as_str),
            ));
        }
    }
    None
}

fn health_severity_rank(health: HealthLevel) -> u8 {
    match health {
        HealthLevel::Error => 4,
        HealthLevel::Warning => 3,
        HealthLevel::Pending => 2,
        HealthLevel::Unknown => 1,
        HealthLevel::Healthy => 0,
    }
}

fn rollup_health(rows: &[OperatorResourceRow]) -> HealthLevel {
    if rows.is_empty() {
        return HealthLevel::Unknown;
    }
    if rows.iter().any(|r| r.health == HealthLevel::Error) {
        HealthLevel::Error
    } else if rows.iter().any(|r| r.health == HealthLevel::Warning) {
        HealthLevel::Warning
    } else if rows.iter().any(|r| r.health == HealthLevel::Pending) {
        HealthLevel::Pending
    } else if rows.iter().all(|r| r.health == HealthLevel::Healthy) {
        HealthLevel::Healthy
    } else {
        HealthLevel::Unknown
    }
}

fn build_operator_summary_text(
    operator: OperatorKind,
    rows: &[OperatorResourceRow],
    healthy_count: usize,
    total_resources: usize,
) -> String {
    if total_resources == 0 {
        return format!("{} CRDs detected (0 resources)", operator.display_name());
    }
    match operator {
        OperatorKind::CertManager => {
            let certs = rows
                .iter()
                .filter(|r| r.key.kind.kind == "Certificate")
                .count();
            let certs_ready = rows
                .iter()
                .filter(|r| r.key.kind.kind == "Certificate" && r.health == HealthLevel::Healthy)
                .count();
            if certs > 0 {
                format!(
                    "{certs_ready}/{certs} Certificates Ready ({healthy_count}/{total_resources} total healthy)"
                )
            } else {
                format!("{healthy_count}/{total_resources} cert-manager resources Ready")
            }
        }
        OperatorKind::Keda => {
            let paused = rows
                .iter()
                .filter(|r| r.status.to_ascii_lowercase().contains("paused"))
                .count();
            if paused > 0 {
                format!("{healthy_count}/{total_resources} KEDA scalers Ready ({paused} paused)")
            } else {
                format!("{healthy_count}/{total_resources} KEDA scalers Ready")
            }
        }
        OperatorKind::Karpenter => {
            format!("{healthy_count}/{total_resources} Karpenter pools/claims Ready")
        }
        OperatorKind::CloudNativePg => {
            let clusters = rows.iter().filter(|r| r.key.kind.kind == "Cluster").count();
            let clusters_ok = rows
                .iter()
                .filter(|r| r.key.kind.kind == "Cluster" && r.health == HealthLevel::Healthy)
                .count();
            if clusters > 0 {
                format!(
                    "{clusters_ok}/{clusters} CNPG Clusters Healthy ({healthy_count}/{total_resources} total)"
                )
            } else {
                format!("{healthy_count}/{total_resources} CNPG resources Healthy")
            }
        }
        OperatorKind::ExternalSecrets => {
            let synced = rows
                .iter()
                .filter(|r| r.key.kind.kind == "ExternalSecret" && r.health == HealthLevel::Healthy)
                .count();
            let es_total = rows
                .iter()
                .filter(|r| r.key.kind.kind == "ExternalSecret")
                .count();
            if es_total > 0 {
                format!(
                    "{synced}/{es_total} ExternalSecrets Synced ({healthy_count}/{total_resources} total)"
                )
            } else {
                format!("{healthy_count}/{total_resources} ESO stores Ready")
            }
        }
        OperatorKind::KubeVirt => {
            let running = rows
                .iter()
                .filter(|r| r.status.eq_ignore_ascii_case("Running"))
                .count();
            format!("{running}/{total_resources} KubeVirt VMs/VMIs Running")
        }
        OperatorKind::Olm => {
            let upgrades = rows
                .iter()
                .filter(|r| {
                    r.details
                        .iter()
                        .any(|(k, v)| k == "Upgrade Pending" && v == "Yes")
                })
                .count();
            if upgrades > 0 {
                format!(
                    "{healthy_count}/{total_resources} OLM resources Healthy ({upgrades} upgrade pending)"
                )
            } else {
                format!("{healthy_count}/{total_resources} OLM resources Healthy")
            }
        }
        OperatorKind::PrometheusOperator => {
            format!("{healthy_count}/{total_resources} Prometheus Operator resources Healthy")
        }
        OperatorKind::Velero => {
            format!("{healthy_count}/{total_resources} Velero backups/schedules Healthy")
        }
        OperatorKind::Flagger => {
            format!("{healthy_count}/{total_resources} Flagger Canaries Healthy")
        }
        OperatorKind::SealedSecrets => {
            format!("{healthy_count}/{total_resources} SealedSecrets Synced")
        }
        OperatorKind::InferenceExtension => {
            format!("{healthy_count}/{total_resources} Inference pools/models Healthy")
        }
        OperatorKind::LeaderWorkerSet => {
            format!("{healthy_count}/{total_resources} LeaderWorkerSets Ready")
        }
        OperatorKind::KubeRay => {
            format!("{healthy_count}/{total_resources} KubeRay resources Healthy")
        }
    }
}

// ---------------------------------------------------------------------------
// 1. cert-manager
// ---------------------------------------------------------------------------
fn extract_cert_manager_row(rec: &ResourceRecord, now_epoch_ms: i64) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let ready_cond = json.and_then(|j| find_condition(j, "Ready"));
    let ready_flag = ready_cond.and_then(|(s, _, _)| s);
    let ready_reason = ready_cond.and_then(|(_, r, _)| r);

    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let mut health = match ready_flag {
        Some("True") => HealthLevel::Healthy,
        Some("False") => HealthLevel::Error,
        _ if !rec.status_phase.is_empty() => fallback_health(&rec.status_phase, rec.health),
        _ => HealthLevel::Pending,
    };

    let status = match (ready_flag, ready_reason) {
        (Some("True"), _) => "Ready".to_owned(),
        (Some("False"), Some(r)) if !r.is_empty() => format!("NotReady ({r})"),
        (Some("False"), _) => "NotReady".to_owned(),
        _ if !rec.status_phase.is_empty() => rec.status_phase.clone(),
        _ => "Pending".to_owned(),
    };

    details.push(("Ready".to_owned(), status.clone()));

    let mut quick_actions = vec!["inspect".to_owned()];

    if let Some(j) = json {
        if let Some(issuer) = json_str(j, &["spec", "issuerRef", "name"]) {
            let issuer_kind = json_str(j, &["spec", "issuerRef", "kind"]).unwrap_or("Issuer");
            details.push(("Issuer".to_owned(), format!("{issuer_kind}/{issuer}")));
        }

        if kind == "Certificate" {
            quick_actions.push("renew".to_owned());
            if let Some(secret_name) = json_str(j, &["spec", "secretName"]) {
                details.push(("Secret".to_owned(), secret_name.to_owned()));
            }
            if let Some(not_after) = json_str(j, &["status", "notAfter"]) {
                if let Some(exp_ms) = parse_rfc3339_epoch_ms(not_after) {
                    let days = exp_ms.saturating_sub(now_epoch_ms) / MS_PER_DAY;
                    details.push(("Expiry".to_owned(), format!("{days}d ({not_after})")));
                    if exp_ms <= now_epoch_ms {
                        health = HealthLevel::Error;
                    } else if days < CERT_WARN_DAYS && health == HealthLevel::Healthy {
                        health = HealthLevel::Warning;
                    }
                } else {
                    details.push(("Expiry".to_owned(), not_after.to_owned()));
                }
            }
            if let Some(renewal) = json_str(j, &["status", "renewalTime"]) {
                details.push(("Renewal".to_owned(), renewal.to_owned()));
            }
        } else if kind == "CertificateRequest"
            && let Some(approved) = find_condition(j, "Approved").and_then(|(s, _, _)| s)
        {
            details.push(("Approved".to_owned(), approved.to_owned()));
        }
    }

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 2. KEDA
// ---------------------------------------------------------------------------
fn extract_keda_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];

    let paused_ann = rec.annotations.contains_key("autoscaling.keda.sh/paused")
        || rec
            .annotations
            .contains_key("autoscaling.keda.sh/paused-replicas");
    let paused_cond = json
        .and_then(|j| find_condition(j, "Paused"))
        .and_then(|(s, _, _)| s)
        == Some("True");
    let is_paused = paused_ann || paused_cond;

    let ready_flag = json
        .and_then(|j| find_condition(j, "Ready"))
        .and_then(|(s, _, _)| s);
    let active_flag = json
        .and_then(|j| find_condition(j, "Active"))
        .and_then(|(s, _, _)| s);

    let (status, health) = if is_paused {
        ("Paused".to_owned(), HealthLevel::Warning)
    } else if ready_flag == Some("False") {
        ("NotReady".to_owned(), HealthLevel::Error)
    } else if ready_flag == Some("True") && active_flag == Some("True") {
        ("Active".to_owned(), HealthLevel::Healthy)
    } else if ready_flag == Some("True") {
        ("Ready (Idle)".to_owned(), HealthLevel::Healthy)
    } else if !rec.status_phase.is_empty() {
        (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        )
    } else {
        ("Pending".to_owned(), HealthLevel::Pending)
    };

    if let Some(j) = json {
        if let Some(target) = json_str(j, &["spec", "scaleTargetRef", "name"])
            .or_else(|| json_str(j, &["spec", "jobTargetRef", "template", "metadata", "name"]))
        {
            details.push(("Target".to_owned(), target.to_owned()));
        }

        let min = json_i64(j, &["spec", "minReplicaCount"]).unwrap_or(0);
        let max = json_i64(j, &["spec", "maxReplicaCount"]).unwrap_or(100);
        details.push(("Min/Max".to_owned(), format!("{min}/{max}")));

        if let Some(triggers) = json_at(j, &["spec", "triggers"]).and_then(Value::as_array) {
            let types: Vec<&str> = triggers
                .iter()
                .filter_map(|t| t.get("type").and_then(Value::as_str))
                .collect();
            let trigger_summary = if types.is_empty() {
                triggers.len().to_string()
            } else {
                format!("{} ({})", triggers.len(), types.join(", "))
            };
            details.push(("Triggers".to_owned(), trigger_summary));
        }

        if let Some(active) = active_flag {
            details.push(("Active".to_owned(), active.to_owned()));
        }
    }

    details.push((
        "Paused".to_owned(),
        if is_paused { "Yes" } else { "No" }.to_owned(),
    ));

    let quick_actions = if is_paused {
        vec!["inspect".to_owned(), "resume".to_owned()]
    } else {
        vec!["inspect".to_owned(), "pause".to_owned()]
    };

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 3. Karpenter
// ---------------------------------------------------------------------------
fn extract_karpenter_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];

    let ready_cond = json.and_then(|j| find_condition(j, "Ready"));
    let (status, health) = match ready_cond {
        Some((Some("True"), _, _)) => ("Ready".to_owned(), HealthLevel::Healthy),
        Some((Some("False"), Some(r), _)) if !r.is_empty() => {
            (format!("NotReady ({r})"), HealthLevel::Error)
        }
        Some((Some("False"), _, _)) => ("NotReady".to_owned(), HealthLevel::Error),
        _ if !rec.status_phase.is_empty() => (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        ),
        _ => ("Pending".to_owned(), HealthLevel::Pending),
    };

    if let Some(j) = json {
        match kind {
            "NodePool" => {
                if let Some(nc) = json_str(j, &["spec", "template", "spec", "nodeClassRef", "name"])
                {
                    details.push(("NodeClass".to_owned(), nc.to_owned()));
                }
                if let Some(cpu_lim) = json_str(j, &["spec", "limits", "cpu"])
                    .or_else(|| json_str(j, &["status", "resources", "cpu"]))
                {
                    let mem = json_str(j, &["spec", "limits", "memory"])
                        .or_else(|| json_str(j, &["status", "resources", "memory"]))
                        .unwrap_or("-");
                    details.push(("Capacity".to_owned(), format!("cpu={cpu_lim}, mem={mem}")));
                }
                if let Some(policy) = json_str(j, &["spec", "disruption", "consolidationPolicy"]) {
                    let after = json_str(j, &["spec", "disruption", "consolidateAfter"])
                        .unwrap_or("default");
                    details.push(("Disruption".to_owned(), format!("{policy} ({after})")));
                }
                if let Some(nodes) = json_u64(j, &["status", "resources", "nodes"]) {
                    details.push(("Nodes".to_owned(), nodes.to_string()));
                }
                if let Some(budget) = json_at(j, &["spec", "disruption", "budgets"])
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|b| b.get("nodes"))
                    .and_then(Value::as_str)
                {
                    details.push(("Disruption Budget".to_owned(), budget.to_owned()));
                }
                if let Some(expire) = json_str(j, &["spec", "template", "spec", "expireAfter"]) {
                    details.push(("Expire After".to_owned(), expire.to_owned()));
                }
                let node_pool_lifecycle = find_condition(j, "ValidationSucceeded")
                    .and_then(|(s, _, _)| s)
                    .map(|s| if s == "True" { "Valid" } else { "Invalid" });
                if let Some(lc) = node_pool_lifecycle {
                    details.push(("Validation".to_owned(), lc.to_owned()));
                }
            }
            "NodeClaim" => {
                if let Some(node_name) = json_str(j, &["status", "nodeName"]) {
                    details.push(("Node".to_owned(), node_name.to_owned()));
                }
                if let Some(cpu) = json_str(j, &["status", "capacity", "cpu"]) {
                    let mem = json_str(j, &["status", "capacity", "memory"]).unwrap_or("-");
                    details.push(("Capacity".to_owned(), format!("cpu={cpu}, mem={mem}")));
                }
                if let Some(pool) = rec.labels.get("karpenter.sh/nodepool") {
                    details.push(("NodePool".to_owned(), pool.clone()));
                }
                let mut stages = Vec::new();
                for cond_name in [
                    "Launched",
                    "Registered",
                    "Initialized",
                    "Drifted",
                    "Terminating",
                ] {
                    if let Some((Some("True"), _, _)) = find_condition(j, cond_name) {
                        stages.push(cond_name);
                    }
                }
                if !stages.is_empty() {
                    details.push(("Lifecycle".to_owned(), stages.join(" -> ")));
                }
                if let Some(cap_type) = rec.labels.get("karpenter.sh/capacity-type") {
                    details.push(("Capacity Type".to_owned(), cap_type.clone()));
                }
                if let Some(instance_type) = rec.labels.get("node.kubernetes.io/instance-type") {
                    details.push(("Instance Type".to_owned(), instance_type.clone()));
                }
            }
            "EC2NodeClass" => {
                if let Some(role) = json_str(j, &["spec", "role"]) {
                    details.push(("IAM Role".to_owned(), role.to_owned()));
                }
                if let Some(subnets) = json_at(j, &["status", "subnets"]).and_then(Value::as_array)
                {
                    details.push(("Subnets".to_owned(), subnets.len().to_string()));
                }
            }
            _ => {}
        }
    }

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions: vec!["inspect".to_owned(), "yaml".to_owned()],
    }
}

// ---------------------------------------------------------------------------
// 4. CloudNativePG (CNPG)
// ---------------------------------------------------------------------------
fn extract_cnpg_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let mut quick_actions = vec!["inspect".to_owned()];

    let (status, health) = match kind {
        "Cluster" => {
            quick_actions.push("switchover".to_owned());
            quick_actions.push("backup".to_owned());
            let phase = json
                .and_then(|j| json_str(j, &["status", "phase"]))
                .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
                .unwrap_or("Unknown");
            let ready = json
                .and_then(|j| json_u64(j, &["status", "readyInstances"]))
                .unwrap_or(0);
            let total = json
                .and_then(|j| {
                    json_u64(j, &["status", "instances"])
                        .or_else(|| json_u64(j, &["spec", "instances"]))
                })
                .unwrap_or(0);

            details.push(("Phase".to_owned(), phase.to_owned()));
            details.push(("Ready".to_owned(), format!("{ready}/{total}")));
            if let Some(primary) = json.and_then(|j| json_str(j, &["status", "currentPrimary"])) {
                details.push(("Primary".to_owned(), primary.to_owned()));
            }
            if let Some(image) = json.and_then(|j| json_str(j, &["spec", "imageName"])) {
                details.push(("Image".to_owned(), image.to_owned()));
            }

            let lower = phase.to_ascii_lowercase();
            let health =
                if lower.contains("unhealthy") || lower.contains("fail") || lower.contains("error")
                {
                    HealthLevel::Error
                } else if lower.contains("healthy") || (total > 0 && ready == total) {
                    HealthLevel::Healthy
                } else if lower.contains("upgrad")
                    || lower.contains("switchover")
                    || lower.contains("reconcil")
                    || (total > 0 && ready > 0 && ready < total)
                {
                    HealthLevel::Warning
                } else {
                    HealthLevel::Pending
                };
            (phase.to_owned(), health)
        }
        "Backup" => {
            let phase = json
                .and_then(|j| json_str(j, &["status", "phase"]))
                .unwrap_or("Pending");
            details.push(("Phase".to_owned(), phase.to_owned()));
            if let Some(cluster) = json.and_then(|j| json_str(j, &["spec", "cluster", "name"])) {
                details.push(("Cluster".to_owned(), cluster.to_owned()));
            }
            let lower = phase.to_ascii_lowercase();
            let health = if lower == "completed" {
                HealthLevel::Healthy
            } else if lower.contains("fail") || lower.contains("error") {
                HealthLevel::Error
            } else {
                HealthLevel::Pending
            };
            (phase.to_owned(), health)
        }
        "ScheduledBackup" => {
            let suspended = json
                .and_then(|j| json_bool(j, &["spec", "suspend"]))
                .unwrap_or(false);
            if let Some(schedule) = json.and_then(|j| json_str(j, &["spec", "schedule"])) {
                details.push(("Schedule".to_owned(), schedule.to_owned()));
            }
            if let Some(cluster) = json.and_then(|j| json_str(j, &["spec", "cluster", "name"])) {
                details.push(("Cluster".to_owned(), cluster.to_owned()));
            }
            if suspended {
                ("Suspended".to_owned(), HealthLevel::Warning)
            } else {
                ("Scheduled".to_owned(), HealthLevel::Healthy)
            }
        }
        _ => (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        ),
    };

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 5. External Secrets Operator (ESO)
// ---------------------------------------------------------------------------
fn extract_eso_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let mut quick_actions = vec!["inspect".to_owned()];

    let ready_cond = json.and_then(|j| find_condition(j, "Ready"));
    let (status, health) = match ready_cond {
        Some((Some("True"), Some(r), _)) if !r.is_empty() => (r.to_owned(), HealthLevel::Healthy),
        Some((Some("True"), _, _)) => ("Synced".to_owned(), HealthLevel::Healthy),
        Some((Some("False"), Some(r), _)) if !r.is_empty() => (r.to_owned(), HealthLevel::Error),
        Some((Some("False"), _, _)) => ("SyncError".to_owned(), HealthLevel::Error),
        _ if !rec.status_phase.is_empty() => (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        ),
        _ => ("Pending".to_owned(), HealthLevel::Pending),
    };

    details.push(("Sync Status".to_owned(), status.clone()));

    if let Some(j) = json {
        if kind == "ExternalSecret" {
            quick_actions.push("force-sync".to_owned());
            if let Some(store) = json_str(j, &["spec", "secretStoreRef", "name"]) {
                let store_kind =
                    json_str(j, &["spec", "secretStoreRef", "kind"]).unwrap_or("SecretStore");
                details.push(("Store".to_owned(), format!("{store_kind}/{store}")));
            }
            if let Some(refresh) = json_str(j, &["spec", "refreshInterval"]) {
                details.push(("Refresh".to_owned(), refresh.to_owned()));
            }
            if let Some(target) = json_str(j, &["spec", "target", "name"]) {
                details.push(("Target".to_owned(), target.to_owned()));
            }
            if let Some(last_sync) = json_str(j, &["status", "refreshTime"]) {
                details.push(("Last Sync".to_owned(), last_sync.to_owned()));
            }
        } else if let Some(provider) = json_at(j, &["spec", "provider"]).and_then(Value::as_object)
            && let Some(first) = provider.keys().next()
        {
            details.push(("Provider".to_owned(), first.clone()));
        }
    }

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 6. KubeVirt
// ---------------------------------------------------------------------------
fn extract_kubevirt_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];

    let printable_status = json
        .and_then(|j| {
            json_str(j, &["status", "printableStatus"])
                .or_else(|| json_str(j, &["status", "phase"]))
        })
        .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
        .unwrap_or("Unknown")
        .to_owned();

    details.push(("Printable Status".to_owned(), printable_status.clone()));

    let lower = printable_status.to_ascii_lowercase();
    let health = if lower == "running" || lower == "healthy" {
        HealthLevel::Healthy
    } else if lower.contains("error")
        || lower.contains("crash")
        || lower.contains("fail")
        || lower.contains("unschedulable")
    {
        HealthLevel::Error
    } else if lower == "paused" || lower == "stopped" || lower == "halted" {
        HealthLevel::Warning
    } else {
        HealthLevel::Pending
    };

    if let Some(j) = json {
        if let Some(strategy) = json_str(j, &["spec", "runStrategy"]) {
            details.push(("Run Strategy".to_owned(), strategy.to_owned()));
        } else if let Some(running) = json_bool(j, &["spec", "running"]) {
            details.push((
                "Run Strategy".to_owned(),
                if running { "Always" } else { "Halted" }.to_owned(),
            ));
        }

        if let Some(node) = json_str(j, &["status", "nodeName"]) {
            details.push(("Node".to_owned(), node.to_owned()));
        }
        if let Some(ip) = json_at(j, &["status", "interfaces"])
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|iface| iface.get("ipAddress"))
            .and_then(Value::as_str)
        {
            details.push(("IP".to_owned(), ip.to_owned()));
        }
    }

    let quick_actions = if kind == "VirtualMachine" {
        if lower == "running" {
            vec![
                "stop".to_owned(),
                "restart".to_owned(),
                "pause".to_owned(),
                "inspect".to_owned(),
            ]
        } else if lower == "stopped" || lower == "halted" {
            vec!["start".to_owned(), "inspect".to_owned()]
        } else if lower == "paused" {
            vec![
                "unpause".to_owned(),
                "stop".to_owned(),
                "restart".to_owned(),
                "inspect".to_owned(),
            ]
        } else {
            vec![
                "start".to_owned(),
                "stop".to_owned(),
                "restart".to_owned(),
                "inspect".to_owned(),
            ]
        }
    } else {
        vec!["restart".to_owned(), "inspect".to_owned()]
    };

    OperatorResourceRow {
        key: rec.key.clone(),
        status: printable_status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 7. OLM (Operator Lifecycle Manager)
// ---------------------------------------------------------------------------
fn extract_olm_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let mut quick_actions = vec!["inspect".to_owned()];

    let (status, health) = match kind {
        "ClusterServiceVersion" => {
            let phase = json
                .and_then(|j| json_str(j, &["status", "phase"]))
                .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
                .unwrap_or("Unknown");
            if let Some(version) = json.and_then(|j| json_str(j, &["spec", "version"])) {
                details.push(("Version".to_owned(), version.to_owned()));
            }
            details.push(("Phase".to_owned(), phase.to_owned()));
            let lower = phase.to_ascii_lowercase();
            let health = if lower == "succeeded" {
                HealthLevel::Healthy
            } else if lower.contains("fail") {
                HealthLevel::Error
            } else {
                HealthLevel::Pending
            };
            (phase.to_owned(), health)
        }
        "Subscription" => {
            let state = json
                .and_then(|j| json_str(j, &["status", "state"]))
                .unwrap_or("Unknown");
            let current = json
                .and_then(|j| json_str(j, &["status", "currentCSV"]))
                .unwrap_or("");
            let installed = json
                .and_then(|j| json_str(j, &["status", "installedCSV"]))
                .unwrap_or("");
            let upgrade_pending =
                (!current.is_empty() && !installed.is_empty() && current != installed)
                    || state.eq_ignore_ascii_case("UpgradePending")
                    || state.eq_ignore_ascii_case("UpgradeAvailable");
            details.push((
                "Upgrade Pending".to_owned(),
                if upgrade_pending { "Yes" } else { "No" }.to_owned(),
            ));
            if !installed.is_empty() {
                details.push(("Installed CSV".to_owned(), installed.to_owned()));
            }
            if let Some(channel) = json.and_then(|j| json_str(j, &["spec", "channel"])) {
                details.push(("Channel".to_owned(), channel.to_owned()));
            }
            let lower = state.to_ascii_lowercase();
            let health = if lower == "atlatestknown" && !upgrade_pending {
                HealthLevel::Healthy
            } else if upgrade_pending {
                HealthLevel::Warning
            } else if lower.contains("fail") || lower.contains("unhealthy") {
                HealthLevel::Error
            } else {
                HealthLevel::Pending
            };
            (state.to_owned(), health)
        }
        "InstallPlan" => {
            let phase = json
                .and_then(|j| json_str(j, &["status", "phase"]))
                .unwrap_or("Unknown");
            let approved = json
                .and_then(|j| json_bool(j, &["spec", "approved"]))
                .unwrap_or(false);
            let pending_approval = phase.eq_ignore_ascii_case("RequiresApproval") || !approved;
            if pending_approval {
                quick_actions.push("approve".to_owned());
            }
            details.push((
                "Upgrade Pending".to_owned(),
                if pending_approval { "Yes" } else { "No" }.to_owned(),
            ));
            details.push(("Phase".to_owned(), phase.to_owned()));
            let lower = phase.to_ascii_lowercase();
            let health = if lower == "complete" {
                HealthLevel::Healthy
            } else if lower.contains("fail") {
                HealthLevel::Error
            } else if pending_approval {
                HealthLevel::Warning
            } else {
                HealthLevel::Pending
            };
            (phase.to_owned(), health)
        }
        _ => (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        ),
    };

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 8. Prometheus Operator
// ---------------------------------------------------------------------------
fn extract_prometheus_operator_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];

    let (status, health) = match kind {
        "Prometheus" | "Alertmanager" => {
            let desired = json
                .and_then(|j| json_u64(j, &["spec", "replicas"]))
                .unwrap_or(1);
            let available = json
                .and_then(|j| json_u64(j, &["status", "availableReplicas"]))
                .or_else(|| json.and_then(|j| json_u64(j, &["status", "updatedReplicas"])))
                .unwrap_or(0);
            let reconciled = json
                .and_then(|j| find_condition(j, "Reconciled"))
                .and_then(|(s, _, _)| s);
            details.push(("Replicas".to_owned(), format!("{available}/{desired}")));
            if let Some(version) = json.and_then(|j| json_str(j, &["spec", "version"])) {
                details.push(("Version".to_owned(), version.to_owned()));
            }
            if let Some(retention) = json.and_then(|j| json_str(j, &["spec", "retention"])) {
                details.push(("Retention".to_owned(), retention.to_owned()));
            }
            if let Some(sel) = json.and_then(|j| {
                compact_selector_summary(
                    json_at(j, &["spec", "serviceMonitorSelector"])
                        .or_else(|| json_at(j, &["spec", "alertmanagerConfigSelector"])),
                )
            }) {
                details.push(("Selector".to_owned(), sel));
            }
            if reconciled == Some("False") {
                ("ReconcileError".to_owned(), HealthLevel::Error)
            } else if desired > 0 && available == 0 {
                (format!("Unavailable (0/{desired})"), HealthLevel::Error)
            } else if available < desired {
                (
                    format!("Degraded ({available}/{desired})"),
                    HealthLevel::Warning,
                )
            } else {
                (
                    format!("Ready ({available}/{desired})"),
                    HealthLevel::Healthy,
                )
            }
        }
        "ServiceMonitor" | "PodMonitor" => {
            if let Some(sel) =
                json.and_then(|j| compact_selector_summary(json_at(j, &["spec", "selector"])))
            {
                details.push(("Selector".to_owned(), sel));
            } else {
                details.push(("Selector".to_owned(), "<empty>".to_owned()));
            }
            let ep_key = if kind == "ServiceMonitor" {
                "endpoints"
            } else {
                "podMetricsEndpoints"
            };
            let ep_count = json
                .and_then(|j| json_at(j, &["spec", ep_key]))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            details.push(("Endpoints".to_owned(), ep_count.to_string()));
            if ep_count == 0 {
                ("NoEndpoints".to_owned(), HealthLevel::Warning)
            } else {
                ("Active".to_owned(), HealthLevel::Healthy)
            }
        }
        "PrometheusRule" => {
            let groups = json
                .and_then(|j| json_at(j, &["spec", "groups"]))
                .and_then(Value::as_array);
            let group_count = groups.map_or(0, Vec::len);
            let rule_count: usize = groups.map_or(0, |gs| {
                gs.iter()
                    .filter_map(|g| g.get("rules").and_then(Value::as_array))
                    .map(Vec::len)
                    .sum()
            });
            details.push(("Groups".to_owned(), group_count.to_string()));
            details.push(("Rules".to_owned(), rule_count.to_string()));
            if rule_count == 0 {
                ("Empty".to_owned(), HealthLevel::Warning)
            } else {
                ("Loaded".to_owned(), HealthLevel::Healthy)
            }
        }
        _ => (
            rec.status_phase.clone(),
            fallback_health(&rec.status_phase, rec.health),
        ),
    };

    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions: vec!["inspect".to_owned(), "yaml".to_owned()],
    }
}

fn compact_selector_summary(val: Option<&Value>) -> Option<String> {
    let obj = val?.as_object()?;
    let mut parts = Vec::new();
    if let Some(ml) = obj.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in ml {
            if let Some(s) = v.as_str() {
                parts.push(format!("{k}={s}"));
            }
        }
    }
    if let Some(exprs) = obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            if let (Some(k), Some(op)) = (
                expr.get("key").and_then(Value::as_str),
                expr.get("operator").and_then(Value::as_str),
            ) {
                parts.push(format!("{k} {op}"));
            }
        }
    }
    if parts.is_empty() {
        Some("*".to_owned())
    } else {
        Some(parts.join(", "))
    }
}

fn fallback_health(status: &str, existing: HealthLevel) -> HealthLevel {
    if existing != HealthLevel::Unknown {
        return existing;
    }
    let lower = status.to_ascii_lowercase();
    if lower.contains("ready")
        || lower.contains("healthy")
        || lower.contains("running")
        || lower.contains("succeeded")
        || lower.contains("complete")
    {
        HealthLevel::Healthy
    } else if lower.contains("fail") || lower.contains("error") || lower.contains("crash") {
        HealthLevel::Error
    } else if lower.contains("warn") || lower.contains("degrad") || lower.contains("paused") {
        HealthLevel::Warning
    } else {
        HealthLevel::Pending
    }
}

// ---------------------------------------------------------------------------
// 9. Velero (F-21.4)
// ---------------------------------------------------------------------------
fn extract_velero_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let phase = json
        .and_then(|j| json_str(j, &["status", "phase"]))
        .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
        .unwrap_or("Unknown")
        .to_owned();
    if let Some(sched) = json.and_then(|j| json_str(j, &["spec", "schedule"])) {
        details.push(("Schedule".to_owned(), sched.to_owned()));
    }
    if let Some(loc) = json.and_then(|j| json_str(j, &["spec", "storageLocation"])) {
        details.push(("Storage".to_owned(), loc.to_owned()));
    }
    if let Some(items) = json.and_then(|j| json_u64(j, &["status", "progress", "itemsBackedUp"])) {
        details.push(("Items".to_owned(), items.to_string()));
    }
    let health = match phase.to_ascii_lowercase().as_str() {
        "completed" | "available" | "enabled" => HealthLevel::Healthy,
        "failed" | "partiallyfailed" | "unavailable" => HealthLevel::Error,
        "inprogress" | "new" => HealthLevel::Pending,
        _ => fallback_health(&phase, rec.health),
    };
    let mut quick_actions = vec!["inspect".to_owned(), "yaml".to_owned()];
    if kind == "Schedule" || kind == "Backup" {
        quick_actions.push("trigger-backup".to_owned());
    }
    OperatorResourceRow {
        key: rec.key.clone(),
        status: phase,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 10. Flagger (F-21.4)
// ---------------------------------------------------------------------------
fn extract_flagger_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let phase = json
        .and_then(|j| json_str(j, &["status", "phase"]))
        .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
        .unwrap_or("Unknown")
        .to_owned();
    if let Some(weight) = json.and_then(|j| json_u64(j, &["status", "canaryWeight"])) {
        details.push(("Weight".to_owned(), format!("{weight}%")));
    }
    if let Some(failed) = json.and_then(|j| json_u64(j, &["status", "failedChecks"])) {
        details.push(("Failed Checks".to_owned(), failed.to_string()));
    }
    if let Some(target) = json.and_then(|j| json_str(j, &["spec", "targetRef", "name"])) {
        details.push(("Target".to_owned(), target.to_owned()));
    }
    let health = match phase.to_ascii_lowercase().as_str() {
        "initialized" | "succeeded" | "promoting" => HealthLevel::Healthy,
        "progressing" | "waiting" => HealthLevel::Pending,
        "failed" => HealthLevel::Error,
        _ => fallback_health(&phase, rec.health),
    };
    let mut quick_actions = vec!["inspect".to_owned()];
    if kind == "Canary" {
        quick_actions.extend(["promote".to_owned(), "abort".to_owned(), "retry".to_owned()]);
    }
    OperatorResourceRow {
        key: rec.key.clone(),
        status: phase,
        health,
        details,
        quick_actions,
    }
}

// ---------------------------------------------------------------------------
// 11. Sealed Secrets (F-21.4)
// ---------------------------------------------------------------------------
fn extract_sealed_secrets_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    let synced = json.and_then(|j| find_condition(j, "Synced"));
    let (status, health) = match synced {
        Some((Some("True"), _, _)) => ("Synced".to_owned(), HealthLevel::Healthy),
        Some((Some("False"), Some(r), _)) if !r.is_empty() => {
            (format!("Failed ({r})"), HealthLevel::Error)
        }
        Some((Some("False"), _, _)) => ("Failed".to_owned(), HealthLevel::Error),
        _ => (
            if rec.status_phase.is_empty() {
                "Unknown".to_owned()
            } else {
                rec.status_phase.clone()
            },
            fallback_health(&rec.status_phase, rec.health),
        ),
    };
    if let Some(secret_name) =
        json.and_then(|j| json_str(j, &["spec", "template", "metadata", "name"]))
    {
        details.push(("Target Secret".to_owned(), secret_name.to_owned()));
    }
    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions: vec!["inspect".to_owned(), "status".to_owned()],
    }
}

// ---------------------------------------------------------------------------
// 12. Gateway API Inference Extension (F-22.1)
// ---------------------------------------------------------------------------
fn extract_inference_extension_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let mut details = vec![("Kind".to_owned(), kind.to_owned())];
    if let Some(port) = json.and_then(|j| json_u64(j, &["spec", "targetPortNumber"])) {
        details.push(("Target Port".to_owned(), port.to_string()));
    }
    if let Some(model) = json.and_then(|j| json_str(j, &["spec", "modelName"])) {
        details.push(("Model".to_owned(), model.to_owned()));
    }
    let status = if rec.status_phase.is_empty() {
        "Active".to_owned()
    } else {
        rec.status_phase.clone()
    };
    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health: fallback_health(&rec.status_phase, rec.health),
        details,
        quick_actions: vec!["inspect".to_owned(), "yaml".to_owned()],
    }
}

// ---------------------------------------------------------------------------
// 13. LeaderWorkerSet (F-22.1)
// ---------------------------------------------------------------------------
fn extract_lws_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let desired = json
        .and_then(|j| json_u64(j, &["spec", "replicas"]))
        .unwrap_or(1);
    let ready = json
        .and_then(|j| json_u64(j, &["status", "readyReplicas"]))
        .unwrap_or(0);
    let size = json
        .and_then(|j| json_u64(j, &["spec", "leaderWorkerTemplate", "size"]))
        .unwrap_or(1);
    let details = vec![
        ("Kind".to_owned(), kind.to_owned()),
        ("Replicas".to_owned(), format!("{ready}/{desired}")),
        ("Group Size".to_owned(), size.to_string()),
    ];
    let (status, health) = if ready >= desired && desired > 0 {
        ("Ready".to_owned(), HealthLevel::Healthy)
    } else if ready > 0 {
        ("Progressing".to_owned(), HealthLevel::Warning)
    } else {
        ("Pending".to_owned(), HealthLevel::Pending)
    };
    OperatorResourceRow {
        key: rec.key.clone(),
        status,
        health,
        details,
        quick_actions: vec!["inspect".to_owned(), "yaml".to_owned()],
    }
}

// ---------------------------------------------------------------------------
// 14. KubeRay (F-22.1)
// ---------------------------------------------------------------------------
fn extract_kuberay_row(rec: &ResourceRecord) -> OperatorResourceRow {
    let kind = rec.key.kind.kind.as_str();
    let json = rec.summary_json.as_ref();
    let state = json
        .and_then(|j| json_str(j, &["status", "state"]))
        .or_else(|| json.and_then(|j| json_str(j, &["status", "jobStatus"])))
        .or((!rec.status_phase.is_empty()).then_some(rec.status_phase.as_str()))
        .unwrap_or("Unknown")
        .to_owned();
    let avail = json
        .and_then(|j| json_u64(j, &["status", "availableWorkerReplicas"]))
        .unwrap_or(0);
    let desired = json
        .and_then(|j| json_u64(j, &["status", "desiredWorkerReplicas"]))
        .unwrap_or(avail);
    let details = vec![
        ("Kind".to_owned(), kind.to_owned()),
        ("Workers".to_owned(), format!("{avail}/{desired}")),
    ];
    let health = match state.to_ascii_lowercase().as_str() {
        "ready" | "running" | "succeeded" => HealthLevel::Healthy,
        "failed" | "error" => HealthLevel::Error,
        "suspended" | "pending" => HealthLevel::Pending,
        _ => fallback_health(&state, rec.health),
    };
    OperatorResourceRow {
        key: rec.key.clone(),
        status: state,
        health,
        details,
        quick_actions: vec!["inspect".to_owned(), "yaml".to_owned()],
    }
}

/// Summary of an extended CNCF/ecosystem stack detected via API groups or CRDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedOperatorDetection {
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: &'static str,
    pub crd_count: usize,
    pub resource_count: usize,
}

/// Detects extended CNCF ecosystem operators (service mesh, data, security, observability,
/// ingress) from discovered API groups and cached resources in `snapshot`.
#[must_use]
pub fn detect_extended_ecosystem_operators(
    snapshot: &ClusterSnapshot,
) -> Vec<ExtendedOperatorDetection> {
    const TABLE: &[(&str, &str, &str, &[&str])] = &[
        (
            "istio",
            "Istio Service Mesh",
            "Mesh",
            &[
                "networking.istio.io",
                "security.istio.io",
                "telemetry.istio.io",
            ],
        ),
        ("cilium", "Cilium eBPF CNI", "Networking", &["cilium.io"]),
        (
            "linkerd",
            "Linkerd Service Mesh",
            "Mesh",
            &["linkerd.io", "policy.linkerd.io"],
        ),
        (
            "knative",
            "Knative Serving/Eventing",
            "Serverless",
            &["serving.knative.dev", "eventing.knative.dev"],
        ),
        ("strimzi", "Strimzi Kafka", "Data", &["kafka.strimzi.io"]),
        (
            "redis",
            "Redis Operator",
            "Data",
            &["redis.redis.opstreelabs.in", "databases.spotahome.com"],
        ),
        (
            "mongodb",
            "MongoDB Operator",
            "Data",
            &["mongodbcommunity.mongodb.com", "mongodb.com"],
        ),
        (
            "trivy",
            "Trivy Operator",
            "Security",
            &["aquasecurity.github.io"],
        ),
        (
            "kyverno",
            "Kyverno Policy Engine",
            "Security",
            &["kyverno.io"],
        ),
        (
            "vault",
            "HashiCorp Vault",
            "Security",
            &["secrets.hashicorp.com", "vault.banzaicloud.com"],
        ),
        (
            "grafana",
            "Grafana Operator",
            "Observability",
            &["grafana.integreatly.org"],
        ),
        (
            "loki",
            "Grafana Loki",
            "Observability",
            &["loki.grafana.com"],
        ),
        (
            "tempo",
            "Grafana Tempo",
            "Observability",
            &["tempo.grafana.com"],
        ),
        (
            "otel",
            "OpenTelemetry Operator",
            "Observability",
            &["opentelemetry.io"],
        ),
        ("rook", "Rook / Ceph Storage", "Storage", &["ceph.rook.io"]),
        (
            "traefik",
            "Traefik Ingress",
            "Ingress",
            &["traefik.io", "traefik.containo.us"],
        ),
        (
            "nginx",
            "NGINX Ingress / Gateway",
            "Ingress",
            &["k8s.nginx.org", "gateway.nginx.org"],
        ),
    ];

    // Single-pass index of discovered CRD counts and resource counts by lowercased API group.
    let mut crds_by_group: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for k in &snapshot.discovered_kinds {
        *crds_by_group
            .entry(k.group.to_ascii_lowercase())
            .or_insert(0) += 1;
    }
    let mut resources_by_group: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for records in snapshot.resources_by_kind.values() {
        for r in records.iter() {
            *resources_by_group
                .entry(r.key.kind.group.to_ascii_lowercase())
                .or_insert(0) += 1;
        }
    }
    let group_matches = |g: &str, prefixes: &[&str]| {
        prefixes
            .iter()
            .any(|p| g == *p || g.strip_suffix(*p).is_some_and(|rest| rest.ends_with('.')))
    };

    let mut out = Vec::new();
    for &(id, display_name, category, prefixes) in TABLE {
        let crd_count: usize = crds_by_group
            .iter()
            .filter(|(g, _)| group_matches(g, prefixes))
            .map(|(_, c)| *c)
            .sum();
        let resource_count: usize = resources_by_group
            .iter()
            .filter(|(g, _)| group_matches(g, prefixes))
            .map(|(_, c)| *c)
            .sum();
        if crd_count > 0 || resource_count > 0 {
            out.push(ExtendedOperatorDetection {
                id,
                display_name,
                category,
                crd_count,
                resource_count,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ResourceCategory, ResourceKindRef};

    #[test]
    fn detects_extended_cncf_operators_from_discovered_kinds() {
        let mut snap = ClusterSnapshot::default();
        for (group, kind) in [
            ("networking.istio.io", "VirtualService"),
            ("cilium.io", "CiliumNetworkPolicy"),
            ("kyverno.io", "ClusterPolicy"),
            ("opentelemetry.io", "OpenTelemetryCollector"),
            ("traefik.io", "IngressRoute"),
        ] {
            snap.discovered_kinds.push(ResourceKindRef {
                group: group.to_owned(),
                version: "v1".to_owned(),
                kind: kind.to_owned(),
                plural: format!("{}s", kind.to_ascii_lowercase()),
                namespaced: true,
                category: ResourceCategory::Custom,
                short_names: Vec::new(),
            });
        }
        let detected = detect_extended_ecosystem_operators(&snap);
        let ids: Vec<&str> = detected.iter().map(|d| d.id).collect();
        for expected in ["istio", "cilium", "kyverno", "otel", "traefik"] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
    }
}

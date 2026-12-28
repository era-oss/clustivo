//! Pure-Rust Popeye-style cluster sanitizer rule engine (`CLV-101`..`CLV-599`).

use std::collections::{BTreeMap, HashMap, HashSet};

use clustivo_types::{
    ClusterSnapshot, HealthLevel, ObjectKey, SanitizerFinding, SanitizerReport, SanitizerSeverity,
};
use serde_json::Value;

use crate::helpers::{
    LabelSelectorSpec, extract_all_containers, extract_pod_spec, extract_workload_selector,
    is_unpinned_image, is_workload_kind, json_at, json_bool, json_i64, json_str,
    parse_rfc3339_epoch_ms, parse_x509_not_after_ms, resources_of_kind,
};

const MS_PER_DAY: i64 = 86_400_000;

/// Options customizing a sanitizer scan.
#[derive(Clone, Debug)]
pub struct SanitizerOptions {
    pub now_epoch_ms: i64,
    pub tls_expiry_warn_days: i64,
    pub suppressed_rule_ids: HashSet<String>,
    pub suppressed_targets: HashSet<(String, String)>, // (rule_id, qualified_name)
}

impl Default for SanitizerOptions {
    fn default() -> Self {
        Self {
            now_epoch_ms: 0,
            tls_expiry_warn_days: 30,
            suppressed_rule_ids: HashSet::new(),
            suppressed_targets: HashSet::new(),
        }
    }
}

/// Pre-indexed read-only context passed to every [`SanitizerRule`].
pub struct SanitizerContext<'a> {
    pub snapshot: &'a ClusterSnapshot,
    pub now_epoch_ms: i64,
    pub tls_expiry_warn_days: i64,
    pub pods: Vec<&'a clustivo_types::ResourceRecord>,
    pub services: Vec<&'a clustivo_types::ResourceRecord>,
    pub ingresses: Vec<&'a clustivo_types::ResourceRecord>,
    pub configmaps: Vec<&'a clustivo_types::ResourceRecord>,
    pub secrets: Vec<&'a clustivo_types::ResourceRecord>,
    pub pvcs: Vec<&'a clustivo_types::ResourceRecord>,
    pub nodes: Vec<&'a clustivo_types::ResourceRecord>,
    pub pdbs: Vec<&'a clustivo_types::ResourceRecord>,
    pub hpas: Vec<&'a clustivo_types::ResourceRecord>,
    pub roles: Vec<&'a clustivo_types::ResourceRecord>,
    pub cluster_roles: Vec<&'a clustivo_types::ResourceRecord>,
    pub role_bindings: Vec<&'a clustivo_types::ResourceRecord>,
    pub cluster_role_bindings: Vec<&'a clustivo_types::ResourceRecord>,
    pub service_accounts: HashSet<(Option<String>, String)>,
    pub existing_cms: HashSet<(String, String)>,
    pub existing_secrets: HashSet<(String, String)>,
    pub existing_pvcs: HashSet<(String, String)>,
    pub existing_services: HashSet<(String, String)>,
    pub existing_workloads: HashSet<(String, String, String)>, // (ns, kind, name)
    pub referenced_cms: HashSet<(String, String)>,
    pub referenced_secrets: HashSet<(String, String)>,
    pub referenced_pvcs: HashSet<(String, String)>,
    pub referenced_roles: HashSet<(Option<String>, String, String)>, // (ns, kind, name)
}

impl<'a> SanitizerContext<'a> {
    #[must_use]
    pub fn build(snapshot: &'a ClusterSnapshot, opts: &SanitizerOptions) -> Self {
        let pods = resources_of_kind(snapshot, "Pod");
        let services = resources_of_kind(snapshot, "Service");
        let ingresses = resources_of_kind(snapshot, "Ingress");
        let configmaps = resources_of_kind(snapshot, "ConfigMap");
        let secrets = resources_of_kind(snapshot, "Secret");
        let pvcs = resources_of_kind(snapshot, "PersistentVolumeClaim");
        let nodes = resources_of_kind(snapshot, "Node");
        let pdbs = resources_of_kind(snapshot, "PodDisruptionBudget");
        let hpas = resources_of_kind(snapshot, "HorizontalPodAutoscaler");
        let roles = resources_of_kind(snapshot, "Role");
        let cluster_roles = resources_of_kind(snapshot, "ClusterRole");
        let role_bindings = resources_of_kind(snapshot, "RoleBinding");
        let cluster_role_bindings = resources_of_kind(snapshot, "ClusterRoleBinding");

        let service_accounts: HashSet<(Option<String>, String)> =
            resources_of_kind(snapshot, "ServiceAccount")
                .into_iter()
                .map(|r| (r.key.namespace.clone(), r.key.name.clone()))
                .collect();

        let existing_cms: HashSet<(String, String)> = configmaps
            .iter()
            .filter_map(|r| r.key.namespace.clone().map(|ns| (ns, r.key.name.clone())))
            .collect();
        let existing_secrets: HashSet<(String, String)> = secrets
            .iter()
            .filter_map(|r| r.key.namespace.clone().map(|ns| (ns, r.key.name.clone())))
            .collect();
        let existing_pvcs: HashSet<(String, String)> = pvcs
            .iter()
            .filter_map(|r| r.key.namespace.clone().map(|ns| (ns, r.key.name.clone())))
            .collect();
        let existing_services: HashSet<(String, String)> = services
            .iter()
            .filter_map(|r| r.key.namespace.clone().map(|ns| (ns, r.key.name.clone())))
            .collect();

        let mut existing_workloads = HashSet::new();
        for kind in [
            "Deployment",
            "StatefulSet",
            "DaemonSet",
            "ReplicaSet",
            "Job",
            "CronJob",
        ] {
            for r in resources_of_kind(snapshot, kind) {
                if let Some(ns) = &r.key.namespace {
                    existing_workloads.insert((ns.clone(), kind.to_owned(), r.key.name.clone()));
                }
            }
        }

        let mut referenced_cms = HashSet::new();
        let mut referenced_secrets = HashSet::new();
        let mut referenced_pvcs = HashSet::new();

        // Collect refs from Pods and Workloads
        for records in snapshot.resources_by_kind.values() {
            for rec in records.iter() {
                let kind = rec.key.kind.kind.as_str();
                if kind != "Pod" && !is_workload_kind(kind) {
                    continue;
                }
                let Some(ns) = rec.key.namespace.as_deref() else {
                    continue;
                };
                if let Some(spec) = extract_pod_spec(rec) {
                    collect_pod_spec_refs(
                        spec,
                        ns,
                        false,
                        &mut referenced_cms,
                        &mut referenced_secrets,
                        &mut referenced_pvcs,
                    );
                }
            }
        }

        // Collect Secret refs from Ingresses
        for ing in &ingresses {
            let Some(ns) = ing.key.namespace.as_deref() else {
                continue;
            };
            if let Some(tls_arr) = ing
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "tls"]))
                .and_then(Value::as_array)
            {
                for item in tls_arr {
                    if let Some(secret_name) = item.get("secretName").and_then(Value::as_str) {
                        referenced_secrets.insert((ns.to_owned(), secret_name.to_owned()));
                    }
                }
            }
        }

        // Collect referenced Roles / ClusterRoles
        let mut referenced_roles = HashSet::new();
        for rb in &role_bindings {
            if let Some(j) = rb.summary_json.as_ref()
                && let (Some(rk), Some(rn)) = (
                    json_str(j, &["roleRef", "kind"]),
                    json_str(j, &["roleRef", "name"]),
                )
            {
                let role_ns = if rk == "Role" {
                    rb.key.namespace.clone()
                } else {
                    None
                };
                referenced_roles.insert((role_ns, rk.to_owned(), rn.to_owned()));
            }
        }
        for crb in &cluster_role_bindings {
            if let Some(j) = crb.summary_json.as_ref()
                && let (Some(rk), Some(rn)) = (
                    json_str(j, &["roleRef", "kind"]),
                    json_str(j, &["roleRef", "name"]),
                )
            {
                referenced_roles.insert((None, rk.to_owned(), rn.to_owned()));
            }
        }

        Self {
            snapshot,
            now_epoch_ms: opts.now_epoch_ms,
            tls_expiry_warn_days: opts.tls_expiry_warn_days,
            pods,
            services,
            ingresses,
            configmaps,
            secrets,
            pvcs,
            nodes,
            pdbs,
            hpas,
            roles,
            cluster_roles,
            role_bindings,
            cluster_role_bindings,
            service_accounts,
            existing_cms,
            existing_secrets,
            existing_pvcs,
            existing_services,
            existing_workloads,
            referenced_cms,
            referenced_secrets,
            referenced_pvcs,
            referenced_roles,
        }
    }
}

/// Pluggable sanitizer rule evaluated across a [`SanitizerContext`].
pub trait SanitizerRule: Send + Sync {
    fn rule_id(&self) -> &'static str;
    fn category(&self) -> &'static str;
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>);
}

fn finding(
    rule_id: &str,
    category: &str,
    severity: SanitizerSeverity,
    target: &ObjectKey,
    message: impl Into<String>,
    remediation: impl Into<String>,
) -> SanitizerFinding {
    SanitizerFinding {
        rule_id: rule_id.to_owned(),
        category: category.to_owned(),
        severity,
        target: target.clone(),
        message: message.into(),
        remediation: remediation.into(),
    }
}

fn collect_pod_spec_refs(
    spec: &Value,
    ns: &str,
    skip_optional: bool,
    cms: &mut HashSet<(String, String)>,
    secrets: &mut HashSet<(String, String)>,
    pvcs: &mut HashSet<(String, String)>,
) {
    if let Some(vols) = spec.get("volumes").and_then(Value::as_array) {
        for v in vols {
            if let Some(name) = json_str(v, &["configMap", "name"]) {
                let is_optional = json_bool(v, &["configMap", "optional"]).unwrap_or(false);
                if !(skip_optional && is_optional) {
                    cms.insert((ns.to_owned(), name.to_owned()));
                }
            }
            if let Some(name) = json_str(v, &["secret", "secretName"]) {
                let is_optional = json_bool(v, &["secret", "optional"]).unwrap_or(false);
                if !(skip_optional && is_optional) {
                    secrets.insert((ns.to_owned(), name.to_owned()));
                }
            }
            if let Some(name) = json_str(v, &["persistentVolumeClaim", "claimName"]) {
                pvcs.insert((ns.to_owned(), name.to_owned()));
            }
            if let Some(sources) = json_at(v, &["projected", "sources"]).and_then(Value::as_array) {
                for src in sources {
                    if let Some(name) = json_str(src, &["configMap", "name"]) {
                        let is_optional =
                            json_bool(src, &["configMap", "optional"]).unwrap_or(false);
                        if !(skip_optional && is_optional) {
                            cms.insert((ns.to_owned(), name.to_owned()));
                        }
                    }
                    if let Some(name) = json_str(src, &["secret", "name"]) {
                        let is_optional = json_bool(src, &["secret", "optional"]).unwrap_or(false);
                        if !(skip_optional && is_optional) {
                            secrets.insert((ns.to_owned(), name.to_owned()));
                        }
                    }
                }
            }
        }
    }
    if let Some(pull_secs) = spec.get("imagePullSecrets").and_then(Value::as_array) {
        for s in pull_secs {
            if let Some(name) = s.get("name").and_then(Value::as_str) {
                secrets.insert((ns.to_owned(), name.to_owned()));
            }
        }
    }
    for field in ["initContainers", "containers"] {
        if let Some(arr) = spec.get(field).and_then(Value::as_array) {
            for c in arr {
                if let Some(env_from) = c.get("envFrom").and_then(Value::as_array) {
                    for ef in env_from {
                        if let Some(name) = json_str(ef, &["configMapRef", "name"]) {
                            let is_optional =
                                json_bool(ef, &["configMapRef", "optional"]).unwrap_or(false);
                            if !(skip_optional && is_optional) {
                                cms.insert((ns.to_owned(), name.to_owned()));
                            }
                        }
                        if let Some(name) = json_str(ef, &["secretRef", "name"]) {
                            let is_optional =
                                json_bool(ef, &["secretRef", "optional"]).unwrap_or(false);
                            if !(skip_optional && is_optional) {
                                secrets.insert((ns.to_owned(), name.to_owned()));
                            }
                        }
                    }
                }
                if let Some(envs) = c.get("env").and_then(Value::as_array) {
                    for e in envs {
                        if let Some(name) = json_str(e, &["valueFrom", "configMapKeyRef", "name"]) {
                            let is_optional =
                                json_bool(e, &["valueFrom", "configMapKeyRef", "optional"])
                                    .unwrap_or(false);
                            if !(skip_optional && is_optional) {
                                cms.insert((ns.to_owned(), name.to_owned()));
                            }
                        }
                        if let Some(name) = json_str(e, &["valueFrom", "secretKeyRef", "name"]) {
                            let is_optional =
                                json_bool(e, &["valueFrom", "secretKeyRef", "optional"])
                                    .unwrap_or(false);
                            if !(skip_optional && is_optional) {
                                secrets.insert((ns.to_owned(), name.to_owned()));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Evaluates all built-in sanitizer rules with default options.
#[must_use]
pub fn run_sanitizer(snapshot: &ClusterSnapshot, now_epoch_ms: i64) -> SanitizerReport {
    run_sanitizer_with_options(
        snapshot,
        &SanitizerOptions {
            now_epoch_ms,
            ..SanitizerOptions::default()
        },
    )
}

/// Evaluates all built-in sanitizer rules with explicit options (suppressions, TLS warning window).
#[must_use]
pub fn run_sanitizer_with_options(
    snapshot: &ClusterSnapshot,
    opts: &SanitizerOptions,
) -> SanitizerReport {
    let ctx = SanitizerContext::build(snapshot, opts);
    let rules = default_rules();
    let mut raw_findings = Vec::new();
    for rule in rules {
        rule.evaluate(&ctx, &mut raw_findings);
    }

    let mut findings = Vec::with_capacity(raw_findings.len());
    let mut suppressed_count = 0usize;
    for f in raw_findings {
        let qualified = f.target.display_qualified();
        if opts.suppressed_rule_ids.contains(&f.rule_id)
            || opts
                .suppressed_targets
                .contains(&(f.rule_id.clone(), qualified))
        {
            suppressed_count += 1;
        } else {
            findings.push(f);
        }
    }

    // Deterministic ordering: Error > Warn > Info, then rule_id, then target qualified name.
    // Precompute sort key once per finding instead of allocating `display_qualified()` per comparison.
    findings.sort_by_cached_key(|f| {
        (
            std::cmp::Reverse(f.severity),
            f.rule_id.clone(),
            f.target.display_qualified(),
        )
    });

    let (score, category_scores) = compute_scores(&ctx, &findings);
    let grade = score_to_grade(score);

    SanitizerReport {
        cluster_id: snapshot.cluster_id.clone(),
        score,
        grade,
        category_scores,
        findings,
        suppressed_count,
        scanned_at_epoch_ms: opts.now_epoch_ms,
    }
}

fn score_to_grade(score: u8) -> char {
    match score {
        90..=100 => 'A',
        80..=89 => 'B',
        70..=79 => 'C',
        60..=69 => 'D',
        _ => 'F',
    }
}

fn compute_scores(
    ctx: &SanitizerContext<'_>,
    findings: &[SanitizerFinding],
) -> (u8, BTreeMap<String, u8>) {
    let categories = [
        ("workloads", ctx.pods.len().max(1)),
        (
            "networking",
            (ctx.services.len() + ctx.ingresses.len()).max(1),
        ),
        ("storage", ctx.pvcs.len().max(1)),
        ("config", (ctx.configmaps.len() + ctx.secrets.len()).max(1)),
        ("nodes", ctx.nodes.len().max(1)),
        (
            "rbac",
            (ctx.roles.len()
                + ctx.cluster_roles.len()
                + ctx.role_bindings.len()
                + ctx.cluster_role_bindings.len())
            .max(1),
        ),
        ("resilience", (ctx.pdbs.len() + ctx.hpas.len()).max(1)),
    ];

    let mut penalty_by_cat: BTreeMap<&str, u32> = BTreeMap::new();
    for f in findings {
        let p = match f.severity {
            SanitizerSeverity::Error => 12,
            SanitizerSeverity::Warn => 5,
            SanitizerSeverity::Info => 2,
        };
        *penalty_by_cat.entry(f.category.as_str()).or_insert(0) += p;
    }

    let mut category_scores = BTreeMap::new();
    let mut weighted_sum: u32 = 0;
    let mut weight_total: u32 = 0;

    for (cat, denom) in categories {
        let penalty = penalty_by_cat.get(cat).copied().unwrap_or(0);
        // Normalize gently against resource count so a 500-pod cluster doesn't hit 0 on 10 warnings.
        let scale = (denom as f64).sqrt().max(1.0);
        let scaled_penalty = ((penalty as f64) / scale).round() as u32;
        let cat_score = 100u32.saturating_sub(scaled_penalty).min(100) as u8;
        category_scores.insert(cat.to_owned(), cat_score);

        let weight = if cat == "workloads" { 3 } else { 1 };
        weighted_sum += u32::from(cat_score) * weight;
        weight_total += weight;
    }

    let overall = weighted_sum
        .checked_div(weight_total)
        .map_or(100, |v| v.min(100) as u8);
    (overall, category_scores)
}

fn default_rules() -> Vec<Box<dyn SanitizerRule>> {
    vec![
        Box::new(ProbesRule),
        Box::new(ResourceRequestsLimitsRule),
        Box::new(ImageTagRule),
        Box::new(ContainerSecurityRule),
        Box::new(PodHealthRule),
        Box::new(WorkloadPdbAndReplicasRule),
        Box::new(BrokenRefsRule),
        Box::new(ServiceSelectorRule),
        Box::new(IngressRule),
        Box::new(PvcRule),
        Box::new(ConfigMapSecretRule),
        Box::new(TlsSecretExpiryRule),
        Box::new(NodeRule),
        Box::new(RbacRule),
        Box::new(PdbHpaRule),
    ]
}

struct ProbesRule;
impl SanitizerRule for ProbesRule {
    fn rule_id(&self) -> &'static str {
        "CLV-101"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for wl in iter_workloads_and_standalone_pods(ctx) {
            // Skip Jobs/CronJobs (batch workloads don't normally have HTTP probes)
            if matches!(wl.key.kind.kind.as_str(), "Job" | "CronJob") {
                continue;
            }
            for (c, is_init) in extract_all_containers(wl) {
                if is_init {
                    continue;
                }
                let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                if c.get("readinessProbe").is_none() {
                    out.push(finding(
                        "CLV-101",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        format!("Container '{cname}' is missing a readinessProbe"),
                        "Add a readinessProbe so traffic is only routed when the container is ready.",
                    ));
                }
                if c.get("livenessProbe").is_none() {
                    out.push(finding(
                        "CLV-102",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        format!("Container '{cname}' is missing a livenessProbe"),
                        "Add a livenessProbe to recover automatically from deadlocks.",
                    ));
                }
            }
        }
    }
}

struct ResourceRequestsLimitsRule;
impl SanitizerRule for ResourceRequestsLimitsRule {
    fn rule_id(&self) -> &'static str {
        "CLV-103"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for wl in iter_workloads_and_standalone_pods(ctx) {
            let containers = extract_all_containers(wl);
            if containers.is_empty() && wl.key.kind.kind == "Pod" {
                if wl.cpu_request_m.is_none() || wl.mem_request_bytes.is_none() {
                    out.push(finding(
                        "CLV-103",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        "Pod is missing CPU or memory requests",
                        "Define resources.requests for cpu and memory for reliable scheduling.",
                    ));
                }
                if wl.cpu_limit_m.is_none() || wl.mem_limit_bytes.is_none() {
                    out.push(finding(
                        "CLV-104",
                        self.category(),
                        SanitizerSeverity::Info,
                        &wl.key,
                        "Pod is missing CPU or memory limits",
                        "Define memory limits to prevent noisy-neighbor OOM conditions.",
                    ));
                }
                continue;
            }
            for (c, is_init) in containers {
                if is_init {
                    continue;
                }
                let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                let has_cpu_req = json_at(c, &["resources", "requests", "cpu"]).is_some();
                let has_mem_req = json_at(c, &["resources", "requests", "memory"]).is_some();
                let has_cpu_lim = json_at(c, &["resources", "limits", "cpu"]).is_some();
                let has_mem_lim = json_at(c, &["resources", "limits", "memory"]).is_some();

                if !has_cpu_req || !has_mem_req {
                    out.push(finding(
                        "CLV-103",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        format!("Container '{cname}' is missing CPU/memory requests"),
                        "Set resources.requests.cpu and resources.requests.memory.",
                    ));
                }
                if !has_cpu_lim || !has_mem_lim {
                    out.push(finding(
                        "CLV-104",
                        self.category(),
                        SanitizerSeverity::Info,
                        &wl.key,
                        format!("Container '{cname}' is missing CPU/memory limits"),
                        "Set resources.limits.memory (and optionally cpu) to bound runaway usage.",
                    ));
                }
            }
        }
    }
}

struct ImageTagRule;
impl SanitizerRule for ImageTagRule {
    fn rule_id(&self) -> &'static str {
        "CLV-105"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for wl in iter_workloads_and_standalone_pods(ctx) {
            for (c, _) in extract_all_containers(wl) {
                let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                if let Some(image) = c.get("image").and_then(Value::as_str)
                    && is_unpinned_image(image)
                {
                    out.push(finding(
                        "CLV-105",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        format!("Container '{cname}' uses unpinned image '{image}'"),
                        "Pin images to an immutable version tag or @sha256 digest.",
                    ));
                }
            }
        }
    }
}

struct ContainerSecurityRule;
impl SanitizerRule for ContainerSecurityRule {
    fn rule_id(&self) -> &'static str {
        "CLV-106"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for wl in iter_workloads_and_standalone_pods(ctx) {
            let Some(spec) = extract_pod_spec(wl) else {
                continue;
            };
            let pod_non_root =
                json_bool(spec, &["securityContext", "runAsNonRoot"]).unwrap_or(false);
            let pod_user = json_i64(spec, &["securityContext", "runAsUser"]);

            if json_bool(spec, &["hostNetwork"]).unwrap_or(false)
                || json_bool(spec, &["hostPID"]).unwrap_or(false)
                || json_bool(spec, &["hostIPC"]).unwrap_or(false)
            {
                out.push(finding(
                    "CLV-108",
                    self.category(),
                    SanitizerSeverity::Error,
                    &wl.key,
                    "Workload enables hostNetwork, hostPID, or hostIPC",
                    "Disable host namespace sharing unless strictly required for system daemons.",
                ));
            }
            if let Some(vols) = spec.get("volumes").and_then(Value::as_array)
                && vols.iter().any(|v| v.get("hostPath").is_some())
            {
                out.push(finding(
                    "CLV-109",
                    self.category(),
                    SanitizerSeverity::Warn,
                    &wl.key,
                    "Workload mounts a hostPath volume",
                    "Prefer PersistentVolumeClaims, emptyDir, or ConfigMaps over hostPath.",
                ));
            }

            for (c, _) in extract_all_containers(wl) {
                let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                if json_bool(c, &["securityContext", "privileged"]).unwrap_or(false) {
                    out.push(finding(
                        "CLV-106",
                        self.category(),
                        SanitizerSeverity::Error,
                        &wl.key,
                        format!("Container '{cname}' runs in privileged mode"),
                        "Drop privileged: true and grant only minimal Linux capabilities.",
                    ));
                }
                let c_non_root = json_bool(c, &["securityContext", "runAsNonRoot"]);
                let c_user = json_i64(c, &["securityContext", "runAsUser"]).or(pod_user);
                if c_non_root == Some(false)
                    || c_user == Some(0)
                    || (c_non_root.is_none() && !pod_non_root)
                {
                    out.push(finding(
                        "CLV-107",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &wl.key,
                        format!("Container '{cname}' may run as root (runAsNonRoot not enforced)"),
                        "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.",
                    ));
                }
            }
        }
    }
}

struct PodHealthRule;
impl SanitizerRule for PodHealthRule {
    fn rule_id(&self) -> &'static str {
        "CLV-110"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for pod in &ctx.pods {
            let phase = pod.status_phase.as_str();
            if phase == "Pending" || phase == "Unschedulable" {
                out.push(finding(
                    "CLV-110",
                    self.category(),
                    SanitizerSeverity::Error,
                    &pod.key,
                    format!("Pod is {phase}"),
                    "Check Pod events for scheduling constraints, insufficient capacity, or unbound PVCs.",
                ));
            } else if matches!(
                phase,
                "CrashLoopBackOff"
                    | "OOMKilled"
                    | "ImagePullBackOff"
                    | "ErrImagePull"
                    | "CreateContainerConfigError"
                    | "Error"
                    | "Failed"
            ) {
                out.push(finding(
                    "CLV-111",
                    self.category(),
                    SanitizerSeverity::Error,
                    &pod.key,
                    format!("Pod is in failing state: {phase}"),
                    "Open Pod triage card and inspect container logs and events.",
                ));
            }
            if let Some(restarts) = pod.restarts {
                if restarts >= 20 {
                    out.push(finding(
                        "CLV-112",
                        self.category(),
                        SanitizerSeverity::Error,
                        &pod.key,
                        format!("Pod has critically high restart count ({restarts})"),
                        "Investigate crash logs, OOM kills, and failing probes.",
                    ));
                } else if restarts >= 5 {
                    out.push(finding(
                        "CLV-112",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &pod.key,
                        format!("Pod has elevated restart count ({restarts})"),
                        "Check previous container logs for recurring exit causes.",
                    ));
                }
            }
        }
    }
}

struct WorkloadPdbAndReplicasRule;
impl SanitizerRule for WorkloadPdbAndReplicasRule {
    fn rule_id(&self) -> &'static str {
        "CLV-113"
    }
    fn category(&self) -> &'static str {
        "resilience"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        // Pre-parse and index PDB selectors by namespace so checks are O(W * P_ns).
        let mut pdb_selectors_by_ns: HashMap<Option<&str>, Vec<LabelSelectorSpec>> = HashMap::new();
        for p in &ctx.pdbs {
            if let Some(sel) = extract_workload_selector(p) {
                pdb_selectors_by_ns
                    .entry(p.key.namespace.as_deref())
                    .or_default()
                    .push(sel);
            }
        }

        for kind in ["Deployment", "StatefulSet"] {
            for wl in resources_of_kind(ctx.snapshot, kind) {
                let desired = wl
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_i64(j, &["spec", "replicas"]))
                    .or_else(|| wl.ready_ratio.map(|(_, t)| i64::from(t)))
                    .unwrap_or(1);
                let ready = wl.ready_ratio.map(|(r, _)| i64::from(r));

                if let Some(r) = ready
                    && r < desired
                {
                    out.push(finding(
                        "CLV-114",
                        "workloads",
                        if r == 0 && desired > 0 {
                            SanitizerSeverity::Error
                        } else {
                            SanitizerSeverity::Warn
                        },
                        &wl.key,
                        format!("{kind} has {r}/{desired} ready replicas"),
                        "Inspect child Pod status and rollout events.",
                    ));
                }

                // Check PDB coverage using pod template labels or workload labels
                let owned_pod_labels = wl
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_at(j, &["spec", "template", "metadata", "labels"]))
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                            .collect::<BTreeMap<_, _>>()
                    });
                let pod_labels = owned_pod_labels.as_ref().unwrap_or(&wl.labels);

                let has_pdb = pdb_selectors_by_ns
                    .get(&wl.key.namespace.as_deref())
                    .is_some_and(|sels| sels.iter().any(|sel| sel.matches(pod_labels)));

                if !has_pdb && desired >= 1 {
                    let (sev, msg, rem) = if desired == 1 {
                        (
                            SanitizerSeverity::Warn,
                            format!("Single-replica {kind} has no PodDisruptionBudget"),
                            "Consider scaling to >=2 replicas and adding a PodDisruptionBudget for HA drains.",
                        )
                    } else {
                        (
                            SanitizerSeverity::Warn,
                            format!("{kind} ({desired} replicas) has no PodDisruptionBudget"),
                            "Create a PodDisruptionBudget to protect availability during node drains.",
                        )
                    };
                    out.push(finding("CLV-113", self.category(), sev, &wl.key, msg, rem));
                }
            }
        }
    }
}

struct BrokenRefsRule;
impl SanitizerRule for BrokenRefsRule {
    fn rule_id(&self) -> &'static str {
        "CLV-115"
    }
    fn category(&self) -> &'static str {
        "workloads"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        // Only check broken refs when the corresponding resource inventory exists in snapshot
        let check_cms = !ctx.existing_cms.is_empty();
        let check_secrets = !ctx.existing_secrets.is_empty();
        let check_pvcs = !ctx.existing_pvcs.is_empty();
        let check_sas = !ctx.service_accounts.is_empty();

        for wl in iter_workloads_and_standalone_pods(ctx) {
            let Some(ns) = wl.key.namespace.as_deref() else {
                continue;
            };
            let Some(spec) = extract_pod_spec(wl) else {
                continue;
            };
            let mut cms = HashSet::new();
            let mut secs = HashSet::new();
            let mut pvcs = HashSet::new();
            collect_pod_spec_refs(spec, ns, true, &mut cms, &mut secs, &mut pvcs);

            if check_cms {
                for (rns, name) in cms {
                    if !ctx.existing_cms.contains(&(rns, name.clone())) {
                        out.push(finding(
                            "CLV-115",
                            self.category(),
                            SanitizerSeverity::Error,
                            &wl.key,
                            format!("References missing ConfigMap '{name}'"),
                            "Create the missing ConfigMap or mark the volume/env ref optional.",
                        ));
                    }
                }
            }
            if check_secrets {
                for (rns, name) in secs {
                    if !ctx.existing_secrets.contains(&(rns, name.clone())) {
                        out.push(finding(
                            "CLV-115",
                            self.category(),
                            SanitizerSeverity::Error,
                            &wl.key,
                            format!("References missing Secret '{name}'"),
                            "Create the missing Secret or fix the reference name.",
                        ));
                    }
                }
            }
            if check_pvcs {
                for (rns, name) in pvcs {
                    if !ctx.existing_pvcs.contains(&(rns, name.clone())) {
                        out.push(finding(
                            "CLV-115",
                            self.category(),
                            SanitizerSeverity::Error,
                            &wl.key,
                            format!("References missing PersistentVolumeClaim '{name}'"),
                            "Create the PVC or update the volume claimName.",
                        ));
                    }
                }
            }
            if check_sas
                && let Some(sa) = json_str(spec, &["serviceAccountName"])
                && sa != "default"
                && !ctx
                    .service_accounts
                    .contains(&(Some(ns.to_owned()), sa.to_owned()))
            {
                out.push(finding(
                    "CLV-115",
                    self.category(),
                    SanitizerSeverity::Error,
                    &wl.key,
                    format!("References missing ServiceAccount '{sa}'"),
                    "Create the ServiceAccount in this namespace or update serviceAccountName.",
                ));
            }
        }
    }
}

struct ServiceSelectorRule;
impl SanitizerRule for ServiceSelectorRule {
    fn rule_id(&self) -> &'static str {
        "CLV-201"
    }
    fn category(&self) -> &'static str {
        "networking"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        let mut pods_by_ns: std::collections::HashMap<
            Option<&str>,
            Vec<&clustivo_types::ResourceRecord>,
        > = std::collections::HashMap::new();
        for p in &ctx.pods {
            pods_by_ns
                .entry(p.key.namespace.as_deref())
                .or_default()
                .push(*p);
        }
        for svc in &ctx.services {
            let svc_type = svc
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "type"]))
                .unwrap_or("ClusterIP");
            if svc_type == "ExternalName" {
                continue;
            }
            let Some(sel) = extract_workload_selector(svc) else {
                continue;
            };
            if sel.is_empty() {
                continue;
            }
            let has_pod = pods_by_ns
                .get(&svc.key.namespace.as_deref())
                .is_some_and(|list| list.iter().any(|p| sel.matches(&p.labels)));
            if !has_pod {
                out.push(finding(
                    "CLV-201",
                    self.category(),
                    SanitizerSeverity::Error,
                    &svc.key,
                    "Service selector matches 0 Pods (dangling selector)",
                    "Align spec.selector with target Pod labels or delete unused Service.",
                ));
            }
        }
    }
}

struct IngressRule;
impl SanitizerRule for IngressRule {
    fn rule_id(&self) -> &'static str {
        "CLV-202"
    }
    fn category(&self) -> &'static str {
        "networking"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        let check_svcs = !ctx.existing_services.is_empty();
        let check_secs = !ctx.existing_secrets.is_empty();

        for ing in &ctx.ingresses {
            let Some(ns) = ing.key.namespace.as_deref() else {
                continue;
            };
            let Some(json) = ing.summary_json.as_ref() else {
                continue;
            };

            let tls_arr = json_at(json, &["spec", "tls"]).and_then(Value::as_array);
            if tls_arr.is_none_or(Vec::is_empty) {
                out.push(finding(
                    "CLV-203",
                    self.category(),
                    SanitizerSeverity::Info,
                    &ing.key,
                    "Ingress has no TLS configuration",
                    "Configure spec.tls with a valid certificate Secret for HTTPS.",
                ));
            } else if check_secs && let Some(arr) = tls_arr {
                for item in arr {
                    if let Some(sname) = item.get("secretName").and_then(Value::as_str)
                        && !ctx
                            .existing_secrets
                            .contains(&(ns.to_owned(), sname.to_owned()))
                    {
                        out.push(finding(
                            "CLV-204",
                            self.category(),
                            SanitizerSeverity::Error,
                            &ing.key,
                            format!("Ingress references missing TLS Secret '{sname}'"),
                            "Create the TLS Secret or configure cert-manager Certificate.",
                        ));
                    }
                }
            }

            if check_svcs
                && let Some(rules) = json_at(json, &["spec", "rules"]).and_then(Value::as_array)
            {
                for rule in rules {
                    if let Some(paths) = json_at(rule, &["http", "paths"]).and_then(Value::as_array)
                    {
                        for path in paths {
                            if let Some(svc_name) = json_str(path, &["backend", "service", "name"])
                                .or_else(|| json_str(path, &["backend", "serviceName"]))
                                && !ctx
                                    .existing_services
                                    .contains(&(ns.to_owned(), svc_name.to_owned()))
                            {
                                out.push(finding(
                                    "CLV-202",
                                    self.category(),
                                    SanitizerSeverity::Error,
                                    &ing.key,
                                    format!(
                                        "Ingress backend references missing Service '{svc_name}'"
                                    ),
                                    "Create the backend Service or update the Ingress rule.",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

struct PvcRule;
impl SanitizerRule for PvcRule {
    fn rule_id(&self) -> &'static str {
        "CLV-301"
    }
    fn category(&self) -> &'static str {
        "storage"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for pvc in &ctx.pvcs {
            if matches!(pvc.status_phase.as_str(), "Pending" | "Lost") {
                out.push(finding(
                    "CLV-301",
                    self.category(),
                    SanitizerSeverity::Error,
                    &pvc.key,
                    format!("PVC is in '{}' phase", pvc.status_phase),
                    "Verify StorageClass provisioner, volume availability, and access modes.",
                ));
            }
            if let Some(ns) = pvc.key.namespace.as_deref()
                && !ctx.pods.is_empty()
                && !ctx
                    .referenced_pvcs
                    .contains(&(ns.to_owned(), pvc.key.name.clone()))
            {
                out.push(finding(
                    "CLV-302",
                    self.category(),
                    SanitizerSeverity::Info,
                    &pvc.key,
                    "PVC is not mounted by any Pod or workload",
                    "Confirm whether this volume can be archived or deleted to reclaim storage.",
                ));
            }
        }
    }
}

struct ConfigMapSecretRule;
impl SanitizerRule for ConfigMapSecretRule {
    fn rule_id(&self) -> &'static str {
        "CLV-351"
    }
    fn category(&self) -> &'static str {
        "config"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        if ctx.pods.is_empty() {
            return;
        }
        for cm in &ctx.configmaps {
            if cm.key.name == "kube-root-ca.crt" {
                continue;
            }
            if let Some(ns) = cm.key.namespace.as_deref()
                && !ctx
                    .referenced_cms
                    .contains(&(ns.to_owned(), cm.key.name.clone()))
            {
                out.push(finding(
                    "CLV-351",
                    self.category(),
                    SanitizerSeverity::Info,
                    &cm.key,
                    "ConfigMap appears unreferenced by any Pod or workload",
                    "Verify whether it is dynamically mounted or safe to remove.",
                ));
            }
        }
        for sec in &ctx.secrets {
            let stype = sec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["type"]))
                .unwrap_or("");
            if matches!(
                stype,
                "kubernetes.io/service-account-token"
                    | "helm.sh/release.v1"
                    | "bootstrap.kubernetes.io/token"
            ) {
                continue;
            }
            if let Some(ns) = sec.key.namespace.as_deref()
                && !ctx
                    .referenced_secrets
                    .contains(&(ns.to_owned(), sec.key.name.clone()))
            {
                out.push(finding(
                    "CLV-352",
                    self.category(),
                    SanitizerSeverity::Info,
                    &sec.key,
                    "Secret appears unreferenced by any Pod, workload, or Ingress",
                    "Verify whether it is unused and safe to prune.",
                ));
            }
        }
    }
}

struct TlsSecretExpiryRule;
impl SanitizerRule for TlsSecretExpiryRule {
    fn rule_id(&self) -> &'static str {
        "CLV-353"
    }
    fn category(&self) -> &'static str {
        "config"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        if ctx.now_epoch_ms <= 0 {
            return;
        }
        for sec in &ctx.secrets {
            let stype = sec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["type"]))
                .or_else(|| sec.extra_columns.get("type").map(String::as_str))
                .unwrap_or("");
            if stype != "kubernetes.io/tls" {
                continue;
            }

            let mut not_after_ms: Option<i64> = None;

            if let Some(j) = sec.summary_json.as_ref() {
                if let Some(data) = j.get("data").and_then(Value::as_object) {
                    let has_crt = data.contains_key("tls.crt");
                    let has_key = data.contains_key("tls.key");
                    if !has_crt || !has_key {
                        out.push(finding(
                            "CLV-355",
                            self.category(),
                            SanitizerSeverity::Error,
                            &sec.key,
                            "TLS Secret is missing 'tls.crt' or 'tls.key'",
                            "Populate both tls.crt and tls.key keys.",
                        ));
                    }
                    if let Some(crt) = data.get("tls.crt").and_then(Value::as_str) {
                        not_after_ms = parse_x509_not_after_ms(crt.as_bytes());
                    }
                } else if let Some(data_keys) = j.get("dataKeys").and_then(Value::as_array) {
                    let has_crt = data_keys.iter().any(|v| v.as_str() == Some("tls.crt"));
                    let has_key = data_keys.iter().any(|v| v.as_str() == Some("tls.key"));
                    if !has_crt || !has_key {
                        out.push(finding(
                            "CLV-355",
                            self.category(),
                            SanitizerSeverity::Error,
                            &sec.key,
                            "TLS Secret is missing 'tls.crt' or 'tls.key'",
                            "Populate both tls.crt and tls.key keys.",
                        ));
                    }
                }

                if not_after_ms.is_none()
                    && let Some(crt) = j
                        .get("publicCerts")
                        .and_then(|p| p.get("tls.crt"))
                        .and_then(Value::as_str)
                {
                    not_after_ms = parse_x509_not_after_ms(crt.as_bytes());
                }
            }

            // Fallback: annotation or extra_column expiry hints (e.g. cert-manager or projected metadata)
            if not_after_ms.is_none() {
                not_after_ms = sec
                    .extra_columns
                    .get("tls_not_after")
                    .or_else(|| sec.annotations.get("clustivo.io/tls-not-after"))
                    .and_then(|s| parse_rfc3339_epoch_ms(s));
            }

            if let Some(exp_ms) = not_after_ms {
                let remaining_days = exp_ms.saturating_sub(ctx.now_epoch_ms) / MS_PER_DAY;
                if exp_ms <= ctx.now_epoch_ms {
                    out.push(finding(
                        "CLV-353",
                        self.category(),
                        SanitizerSeverity::Error,
                        &sec.key,
                        format!(
                            "TLS certificate expired {} day(s) ago",
                            remaining_days.unsigned_abs()
                        ),
                        "Renew the TLS certificate immediately (or inspect cert-manager Certificate status).",
                    ));
                } else if remaining_days < ctx.tls_expiry_warn_days {
                    out.push(finding(
                        "CLV-354",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &sec.key,
                        format!("TLS certificate expires in {remaining_days} day(s)"),
                        "Rotate or renew the TLS certificate before expiration.",
                    ));
                }
            }
        }
    }
}

struct NodeRule;
impl SanitizerRule for NodeRule {
    fn rule_id(&self) -> &'static str {
        "CLV-401"
    }
    fn category(&self) -> &'static str {
        "nodes"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for node in &ctx.nodes {
            if node.status_phase.contains("NotReady")
                || node.health == HealthLevel::Error
                || node.status_phase == "Unknown"
            {
                out.push(finding(
                    "CLV-401",
                    self.category(),
                    SanitizerSeverity::Error,
                    &node.key,
                    format!("Node is unhealthy ({})", node.status_phase),
                    "Check kubelet status, node network connectivity, and cloud instance health.",
                ));
            }

            if let Some(j) = node.summary_json.as_ref() {
                if json_bool(j, &["spec", "unschedulable"]).unwrap_or(false)
                    || node.status_phase.contains("SchedulingDisabled")
                {
                    out.push(finding(
                        "CLV-403",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &node.key,
                        "Node is cordoned (SchedulingDisabled)",
                        "Uncordon the node when maintenance is complete.",
                    ));
                }
                if let Some(conds) = json_at(j, &["status", "conditions"]).and_then(Value::as_array)
                {
                    for cond in conds {
                        let ctype = cond.get("type").and_then(Value::as_str).unwrap_or("");
                        let cstatus = cond.get("status").and_then(Value::as_str).unwrap_or("");
                        if matches!(
                            ctype,
                            "MemoryPressure"
                                | "DiskPressure"
                                | "PIDPressure"
                                | "NetworkUnavailable"
                        ) && cstatus == "True"
                        {
                            out.push(finding(
                                "CLV-402",
                                self.category(),
                                SanitizerSeverity::Error,
                                &node.key,
                                format!("Node reports active condition: {ctype}"),
                                "Investigate node resource pressure and evict or scale workloads.",
                            ));
                        }
                    }
                }
            }

            if let (Some(u), Some(alloc)) = (node.cpu_usage_m, node.cpu_limit_m)
                && alloc > 0
            {
                let pct = (u as f64 / alloc as f64) * 100.0;
                if pct >= 95.0 {
                    out.push(finding(
                        "CLV-404",
                        self.category(),
                        SanitizerSeverity::Error,
                        &node.key,
                        format!("Node CPU utilization critical ({pct:.0}%)"),
                        "Add node capacity or rebalance CPU-intensive workloads.",
                    ));
                } else if pct >= 85.0 {
                    out.push(finding(
                        "CLV-404",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &node.key,
                        format!("Node CPU utilization high ({pct:.0}%)"),
                        "Monitor headroom and consider scaling the node pool.",
                    ));
                }
            }

            if let (Some(u), Some(alloc)) = (node.mem_usage_bytes, node.mem_limit_bytes)
                && alloc > 0
            {
                let pct = (u as f64 / alloc as f64) * 100.0;
                if pct >= 95.0 {
                    out.push(finding(
                        "CLV-404",
                        self.category(),
                        SanitizerSeverity::Error,
                        &node.key,
                        format!("Node memory utilization critical ({pct:.0}%)"),
                        "Add memory capacity immediately to prevent OOM evictions.",
                    ));
                } else if pct >= 85.0 {
                    out.push(finding(
                        "CLV-404",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &node.key,
                        format!("Node memory utilization high ({pct:.0}%)"),
                        "Review Pod memory usage and node headroom.",
                    ));
                }
            }
        }
    }
}

struct RbacRule;
impl SanitizerRule for RbacRule {
    fn rule_id(&self) -> &'static str {
        "CLV-501"
    }
    fn category(&self) -> &'static str {
        "rbac"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        for role in ctx.roles.iter().chain(ctx.cluster_roles.iter()) {
            let is_builtin = role.key.name.starts_with("system:")
                || role.key.name == "cluster-admin"
                || role.key.name == "admin"
                || role.key.name == "edit"
                || role.key.name == "view";

            if !is_builtin
                && let Some(rules) = role
                    .summary_json
                    .as_ref()
                    .and_then(|j| j.get("rules"))
                    .and_then(Value::as_array)
            {
                let has_wildcard = rules.iter().any(|r| {
                    let verbs = r.get("verbs").and_then(Value::as_array);
                    let res = r.get("resources").and_then(Value::as_array);
                    let grps = r.get("apiGroups").and_then(Value::as_array);
                    let star = |arr: Option<&Vec<Value>>| {
                        arr.is_some_and(|v| v.iter().any(|x| x.as_str() == Some("*")))
                    };
                    star(verbs) || star(res) || star(grps)
                });
                if has_wildcard {
                    out.push(finding(
                        "CLV-501",
                        self.category(),
                        SanitizerSeverity::Error,
                        &role.key,
                        format!("{} grants wildcard ('*') permissions", role.key.kind.kind),
                        "Scope apiGroups, resources, and verbs to least privilege.",
                    ));
                }
            }

            if !is_builtin
                && (!ctx.role_bindings.is_empty() || !ctx.cluster_role_bindings.is_empty())
            {
                let key = (
                    if role.key.kind.kind == "Role" {
                        role.key.namespace.clone()
                    } else {
                        None
                    },
                    role.key.kind.kind.clone(),
                    role.key.name.clone(),
                );
                if !ctx.referenced_roles.contains(&key) {
                    out.push(finding(
                        "CLV-503",
                        self.category(),
                        SanitizerSeverity::Info,
                        &role.key,
                        format!("{} is not referenced by any binding", role.key.kind.kind),
                        "Remove unused RBAC roles to reduce policy sprawl.",
                    ));
                }
            }
        }

        let known_roles: HashSet<(Option<String>, String, String)> = ctx
            .roles
            .iter()
            .chain(ctx.cluster_roles.iter())
            .map(|r| {
                (
                    if r.key.kind.kind == "Role" {
                        r.key.namespace.clone()
                    } else {
                        None
                    },
                    r.key.kind.kind.clone(),
                    r.key.name.clone(),
                )
            })
            .collect();
        let check_namespaced_roles = !ctx.roles.is_empty();
        let check_cluster_roles = !ctx.cluster_roles.is_empty();

        for binding in ctx
            .role_bindings
            .iter()
            .chain(ctx.cluster_role_bindings.iter())
        {
            if let Some(j) = binding.summary_json.as_ref()
                && let (Some(rk), Some(rn)) = (
                    json_str(j, &["roleRef", "kind"]),
                    json_str(j, &["roleRef", "name"]),
                )
            {
                if rn == "cluster-admin" {
                    out.push(finding(
                        "CLV-502",
                        self.category(),
                        SanitizerSeverity::Warn,
                        &binding.key,
                        "Binding grants 'cluster-admin' superuser privileges",
                        "Restrict cluster-admin bindings and prefer scoped RBAC roles.",
                    ));
                }
                let should_check = if rk == "ClusterRole" {
                    check_cluster_roles
                } else {
                    check_namespaced_roles
                };
                if should_check {
                    let role_ns = if rk == "Role" {
                        binding.key.namespace.clone()
                    } else {
                        None
                    };
                    if !known_roles.contains(&(role_ns, rk.to_owned(), rn.to_owned())) {
                        out.push(finding(
                            "CLV-504",
                            self.category(),
                            SanitizerSeverity::Error,
                            &binding.key,
                            format!("Binding references missing {rk} '{rn}'"),
                            "Create the referenced role or remove the dangling binding.",
                        ));
                    }
                }
            }
        }
    }
}

struct PdbHpaRule;
impl SanitizerRule for PdbHpaRule {
    fn rule_id(&self) -> &'static str {
        "CLV-551"
    }
    fn category(&self) -> &'static str {
        "resilience"
    }
    fn evaluate(&self, ctx: &SanitizerContext<'_>, out: &mut Vec<SanitizerFinding>) {
        let mut pods_by_ns: std::collections::HashMap<
            Option<&str>,
            Vec<&clustivo_types::ResourceRecord>,
        > = std::collections::HashMap::new();
        if !ctx.pdbs.is_empty() && !ctx.pods.is_empty() {
            for p in &ctx.pods {
                pods_by_ns
                    .entry(p.key.namespace.as_deref())
                    .or_default()
                    .push(*p);
            }
        }
        for pdb in &ctx.pdbs {
            if let Some(sel) = extract_workload_selector(pdb)
                && !sel.is_empty()
                && !ctx.pods.is_empty()
                && !pods_by_ns
                    .get(&pdb.key.namespace.as_deref())
                    .is_some_and(|list| list.iter().any(|p| sel.matches(&p.labels)))
            {
                out.push(finding(
                    "CLV-551",
                    self.category(),
                    SanitizerSeverity::Warn,
                    &pdb.key,
                    "PodDisruptionBudget selector matches 0 Pods",
                    "Update spec.selector to match active workload Pods.",
                ));
            }
            if let Some(j) = pdb.summary_json.as_ref()
                && json_i64(j, &["spec", "maxUnavailable"]) == Some(0)
            {
                out.push(finding(
                    "CLV-552",
                    self.category(),
                    SanitizerSeverity::Warn,
                    &pdb.key,
                    "PodDisruptionBudget sets maxUnavailable: 0 (blocks node drains)",
                    "Set maxUnavailable >= 1 or a percentage so maintenance drains can proceed.",
                ));
            }
        }

        for hpa in &ctx.hpas {
            let Some(ns) = hpa.key.namespace.as_deref() else {
                continue;
            };
            let Some(j) = hpa.summary_json.as_ref() else {
                continue;
            };
            if !ctx.existing_workloads.is_empty()
                && let (Some(tk), Some(tn)) = (
                    json_str(j, &["spec", "scaleTargetRef", "kind"]),
                    json_str(j, &["spec", "scaleTargetRef", "name"]),
                )
                && !ctx
                    .existing_workloads
                    .contains(&(ns.to_owned(), tk.to_owned(), tn.to_owned()))
            {
                out.push(finding(
                    "CLV-553",
                    self.category(),
                    SanitizerSeverity::Error,
                    &hpa.key,
                    format!("HPA scaleTargetRef points to missing {tk} '{tn}'"),
                    "Fix spec.scaleTargetRef or remove the orphaned HPA.",
                ));
            }
            let min_r = json_i64(j, &["spec", "minReplicas"]);
            let max_r = json_i64(j, &["spec", "maxReplicas"]);
            let cur_r = json_i64(j, &["status", "currentReplicas"]);
            if let (Some(mn), Some(mx)) = (min_r, max_r)
                && mn == mx
            {
                out.push(finding(
                    "CLV-554",
                    self.category(),
                    SanitizerSeverity::Info,
                    &hpa.key,
                    format!("HPA minReplicas equals maxReplicas ({mn})"),
                    "Raise maxReplicas to allow autoscaling or remove unnecessary HPA.",
                ));
            }
            if let (Some(cur), Some(mx)) = (cur_r, max_r)
                && mx > 0
                && cur >= mx
            {
                out.push(finding(
                    "CLV-555",
                    self.category(),
                    SanitizerSeverity::Warn,
                    &hpa.key,
                    format!("HPA is maxed out at {cur}/{mx} replicas"),
                    "Increase maxReplicas if load continues to grow.",
                ));
            }
        }
    }
}

/// Yields workload controllers plus standalone Pods (Pods with no ownerReferences).
fn iter_workloads_and_standalone_pods<'a>(
    ctx: &'a SanitizerContext<'a>,
) -> Vec<&'a clustivo_types::ResourceRecord> {
    let mut out = Vec::new();
    for kind in ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"] {
        out.extend(resources_of_kind(ctx.snapshot, kind));
    }
    for pod in &ctx.pods {
        let has_owner = !pod.owner_uids.is_empty()
            || pod
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["metadata", "ownerReferences"]))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
        if !has_owner {
            out.push(*pod);
        }
    }
    out
}

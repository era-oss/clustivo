//! Pure-Rust, zero-I/O DNS & Connectivity Diagnostic Prober (`:dns-probe`).
//!
//! 100% read-only by default (zero pods created):
//! 1. CoreDNS / `kube-dns` control-plane Pod & Service/Endpoint health
//! 2. `Service -> Endpoints/EndpointSlice -> NetworkPolicy -> Pod` readiness matrix
//! 3. Selector mismatch diagnostics with closest-candidate Pod hints
//! 4. Pod `dnsPolicy` / `ndots` / search-domain diagnostics
//! 5. Pure output parser for optional SafetyGuard-gated active ephemeral debug pod probes

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    ActiveDnsProbeResult, ClusterSnapshot, CoreDnsHealthSummary, DnsDiagnosticFinding,
    DnsProbeReport, DnsProbeSeverity, HealthLevel, NdotsDiagnostic, ResourceRecord,
    ServiceDnsMatrixRow,
};
use serde_json::Value;

use crate::helpers::{LabelSelectorSpec, json_at, json_str, resources_of_kind};

const DEFAULT_K8S_NDOTS: u8 = 5;
const MAX_LINUX_RESOLV_SEARCH_DOMAINS: usize = 6;

/// Performs 100% read-only static DNS & connectivity analysis against a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_dns_and_connectivity(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> DnsProbeReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());

    let all_pods = resources_of_kind(snapshot, "Pod");
    let all_services = resources_of_kind(snapshot, "Service");
    let all_endpoints = resources_of_kind(snapshot, "Endpoints");
    let all_endpoint_slices = resources_of_kind(snapshot, "EndpointSlice");
    let all_netpols = resources_of_kind(snapshot, "NetworkPolicy");

    let mut findings: Vec<DnsDiagnosticFinding> = Vec::new();

    // 1. CoreDNS / kube-dns health analysis (always inspects kube-system even if ns filtered)
    let coredns = analyze_coredns_health(
        &all_pods,
        &all_services,
        &all_endpoints,
        &all_endpoint_slices,
        &mut findings,
    );

    // Index pods by namespace
    let mut pods_by_ns: BTreeMap<String, Vec<&ResourceRecord>> = BTreeMap::new();
    for pod in &all_pods {
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        pods_by_ns.entry(ns).or_default().push(*pod);
    }

    // Index EndpointSlices by (namespace, service_name)
    let mut eps_counts_by_svc: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for slice in &all_endpoint_slices {
        let ns = slice
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let svc_name = slice
            .labels
            .get("kubernetes.io/service-name")
            .cloned()
            .or_else(|| {
                slice
                    .key
                    .name
                    .rsplit_once('-')
                    .map(|(prefix, _)| prefix.to_owned())
            });
        let Some(svc) = svc_name else {
            continue;
        };
        let (ready, not_ready) = count_endpoint_slice_addresses(slice.summary_json.as_deref());
        let entry = eps_counts_by_svc.entry((ns, svc)).or_insert((0, 0));
        entry.0 += ready;
        entry.1 += not_ready;
    }

    // Index legacy Endpoints by (namespace, service_name) as fallback
    let mut legacy_ep_counts: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for ep in &all_endpoints {
        let ns = ep
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let counts = count_legacy_endpoints(ep.summary_json.as_deref());
        legacy_ep_counts.insert((ns, ep.key.name.clone()), counts);
    }

    // Parse NetworkPolicies per namespace
    let mut netpols_by_ns: BTreeMap<String, Vec<ParsedNetPol>> = BTreeMap::new();
    for np in &all_netpols {
        let ns = np
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        netpols_by_ns
            .entry(ns)
            .or_default()
            .push(parse_network_policy(np));
    }

    // 2. Service -> Endpoints/EndpointSlice -> NetworkPolicy -> Pod readiness matrix
    let mut service_matrix: Vec<ServiceDnsMatrixRow> = Vec::new();
    let mut services_healthy = 0_usize;
    let mut services_degraded = 0_usize;
    let mut services_broken = 0_usize;

    for svc in &all_services {
        let ns = svc
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if let Some(filter) = ns_filter
            && ns != filter
        {
            continue;
        }
        let row = evaluate_service_row(
            svc,
            &ns,
            pods_by_ns.get(&ns).map(Vec::as_slice).unwrap_or(&[]),
            eps_counts_by_svc
                .get(&(ns.clone(), svc.key.name.clone()))
                .copied(),
            legacy_ep_counts
                .get(&(ns.clone(), svc.key.name.clone()))
                .copied(),
            netpols_by_ns.get(&ns).map(Vec::as_slice).unwrap_or(&[]),
            &mut findings,
        );
        match row.severity {
            DnsProbeSeverity::Healthy => services_healthy += 1,
            DnsProbeSeverity::Warning => services_degraded += 1,
            DnsProbeSeverity::Critical => services_broken += 1,
        }
        service_matrix.push(row);
    }

    // Sort worst severity first, then namespace/name.
    service_matrix.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.service_name.cmp(&b.service_name))
    });

    // 3. Pod ndots & search-domain diagnostics + DNS egress NetworkPolicy check
    let mut ndots_diagnostics: Vec<NdotsDiagnostic> = Vec::new();
    for pod in &all_pods {
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if let Some(filter) = ns_filter
            && ns != filter
        {
            continue;
        }
        if let Some(diag) = evaluate_pod_ndots(pod, &ns, &mut findings) {
            ndots_diagnostics.push(diag);
        }
    }
    ndots_diagnostics.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.pod_name.cmp(&b.pod_name))
    });

    // Check for Egress NetworkPolicies that may block DNS (UDP/TCP 53)
    for (ns, policies) in &netpols_by_ns {
        if let Some(filter) = ns_filter
            && ns != filter
        {
            continue;
        }
        for pol in policies {
            if pol.affects_egress && !pol.allows_dns_port_53 {
                findings.push(DnsDiagnosticFinding {
                    id: format!("dns-egress-block-{ns}-{}", pol.name),
                    severity: DnsProbeSeverity::Warning,
                    category: "NetworkPolicy".to_owned(),
                    namespace: Some(ns.clone()),
                    resource_name: pol.name.clone(),
                    title: format!("Egress NetworkPolicy `{}` may block DNS (UDP/TCP 53)", pol.name),
                    detail: format!(
                        "NetworkPolicy `{ns}/{}` enforces Egress rules without an explicit allow rule for port 53 (UDP/TCP) or unrestricted egress.",
                        pol.name
                    ),
                    remediation: "Add an egress rule permitting UDP & TCP port 53 to namespaceSelector kubernetes.io/metadata.name=kube-system (k8s-app=kube-dns).".to_owned(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.resource_name.cmp(&b.resource_name))
    });

    DnsProbeReport {
        cluster_id: snapshot.cluster_id.clone(),
        namespace_filter: ns_filter.map(str::to_owned),
        coredns,
        service_matrix,
        ndots_diagnostics,
        findings,
        active_probe: None,
        services_healthy,
        services_degraded,
        services_broken,
        analyzed_at_epoch_ms: now_epoch_ms,
    }
}

/// Attaches an executed active probe result to an existing [`DnsProbeReport`].
pub fn attach_active_probe_result(report: &mut DnsProbeReport, result: ActiveDnsProbeResult) {
    if !result.dns_resolved {
        report.findings.insert(
            0,
            DnsDiagnosticFinding {
                id: format!("active-probe-dns-fail-{}", result.target_host),
                severity: DnsProbeSeverity::Critical,
                category: "ActiveProbe".to_owned(),
                namespace: Some(result.namespace.clone()),
                resource_name: result.target_host.clone(),
                title: format!("Active DNS probe failed for `{}`", result.target_host),
                detail: result
                    .error
                    .clone()
                    .unwrap_or_else(|| "DNS lookup returned NXDOMAIN / SERVFAIL or timed out".to_owned()),
                remediation: "Verify CoreDNS pod health, NetworkPolicy egress to UDP/TCP 53, and Service FQDN spelling.".to_owned(),
            },
        );
    } else if result.tcp_reachable == Some(false) {
        report.findings.insert(
            0,
            DnsDiagnosticFinding {
                id: format!("active-probe-tcp-fail-{}", result.target_host),
                severity: DnsProbeSeverity::Critical,
                category: "ActiveProbe".to_owned(),
                namespace: Some(result.namespace.clone()),
                resource_name: result.target_host.clone(),
                title: format!(
                    "DNS resolved but TCP dial failed for `{}:{}`",
                    result.target_host,
                    result.target_port.unwrap_or(0)
                ),
                detail: format!(
                    "Resolved to [{}], but TCP connection was refused or timed out.",
                    result.resolved_ips.join(", ")
                ),
                remediation: "Check target container port binding, readinessProbe, and ingress NetworkPolicies.".to_owned(),
            },
        );
    }
    report.active_probe = Some(result);
}

/// Parses structured output emitted by the active ephemeral debug pod probe script.
#[must_use]
pub fn parse_active_dns_probe_output(
    raw_output: &str,
) -> (bool, Vec<String>, Option<u64>, Option<bool>, Option<u64>) {
    let mut dns_ok = false;
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut dns_ms: Option<u64> = None;
    let mut tcp_ok: Option<bool> = None;
    let mut tcp_ms: Option<u64> = None;

    for line in raw_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("DNS_STATUS=") {
            dns_ok = rest.trim().eq_ignore_ascii_case("OK");
        } else if let Some(rest) = trimmed.strip_prefix("DNS_MS=") {
            dns_ms = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("TCP_STATUS=") {
            tcp_ok = Some(rest.trim().eq_ignore_ascii_case("OK"));
        } else if let Some(rest) = trimmed.strip_prefix("TCP_MS=") {
            tcp_ms = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("RESOLVED_IP=") {
            let ip = rest.trim();
            if !ip.is_empty() {
                ips.insert(ip.to_owned());
            }
        } else if let Some(after) = trimmed.strip_prefix("Address:") {
            // BusyBox / bind nslookup fallback parsing
            let candidate = after.split_whitespace().next().unwrap_or("");
            if candidate.parse::<std::net::IpAddr>().is_ok() {
                ips.insert(candidate.to_owned());
            }
        }
    }

    if !ips.is_empty() && !raw_output.contains("DNS_STATUS=FAIL") {
        dns_ok = true;
    }

    (dns_ok, ips.into_iter().collect(), dns_ms, tcp_ok, tcp_ms)
}

fn analyze_coredns_health(
    all_pods: &[&ResourceRecord],
    all_services: &[&ResourceRecord],
    all_endpoints: &[&ResourceRecord],
    all_endpoint_slices: &[&ResourceRecord],
    findings: &mut Vec<DnsDiagnosticFinding>,
) -> CoreDnsHealthSummary {
    let dns_pods: Vec<&ResourceRecord> = all_pods
        .iter()
        .copied()
        .filter(|p| {
            let ns = p.key.namespace.as_deref().unwrap_or("");
            let name = p.key.name.to_ascii_lowercase();
            let k8s_app = p.labels.get("k8s-app").map(String::as_str);
            ns == "kube-system"
                && (matches!(k8s_app, Some("kube-dns" | "coredns"))
                    || name.starts_with("coredns")
                    || name.starts_with("kube-dns"))
        })
        .collect();

    let provider = if dns_pods
        .iter()
        .any(|p| p.key.name.to_ascii_lowercase().starts_with("coredns"))
    {
        "CoreDNS".to_owned()
    } else if !dns_pods.is_empty() {
        "kube-dns".to_owned()
    } else {
        "Not Detected".to_owned()
    };

    let total_pods = dns_pods.len();
    let ready_pods = dns_pods.iter().filter(|p| is_pod_ready(p)).count();
    let total_restarts: u32 = dns_pods.iter().filter_map(|p| p.restarts).sum();

    let dns_svc = all_services.iter().copied().find(|s| {
        s.key.namespace.as_deref() == Some("kube-system")
            && (s.key.name == "kube-dns" || s.key.name == "coredns")
    });
    let service_cluster_ip = dns_svc.and_then(|s| {
        s.summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["spec", "clusterIP"]))
            .map(str::to_owned)
    });

    let mut service_endpoints_ready = 0_usize;
    if let Some(svc) = dns_svc {
        let mut from_slices = 0_usize;
        for slice in all_endpoint_slices {
            if slice.key.namespace.as_deref() == Some("kube-system")
                && slice
                    .labels
                    .get("kubernetes.io/service-name")
                    .map(String::as_str)
                    == Some(svc.key.name.as_str())
            {
                from_slices += count_endpoint_slice_addresses(slice.summary_json.as_deref()).0;
            }
        }
        if from_slices > 0 {
            service_endpoints_ready = from_slices;
        } else if let Some(ep) = all_endpoints.iter().copied().find(|e| {
            e.key.namespace.as_deref() == Some("kube-system") && e.key.name == svc.key.name
        }) {
            service_endpoints_ready = count_legacy_endpoints(ep.summary_json.as_deref()).0;
        } else {
            service_endpoints_ready = ready_pods;
        }
    }

    let mut notes = Vec::new();
    let status = if total_pods == 0 {
        notes.push("No CoreDNS / kube-dns pods visible in kube-system (RBAC scope or managed control plane).".to_owned());
        DnsProbeSeverity::Warning
    } else if ready_pods == 0 {
        notes.push(format!(
            "0/{total_pods} {provider} pods are Ready — cluster DNS resolution is down!"
        ));
        findings.push(DnsDiagnosticFinding {
            id: "coredns-zero-ready".to_owned(),
            severity: DnsProbeSeverity::Critical,
            category: "CoreDNS".to_owned(),
            namespace: Some("kube-system".to_owned()),
            resource_name: provider.clone(),
            title: format!("{provider} has 0/{total_pods} Ready pods"),
            detail: "Cluster-wide DNS resolution will fail with timeouts or SERVFAIL until at least one CoreDNS replica is Ready.".to_owned(),
            remediation: "Inspect CoreDNS pod events and logs in kube-system (`kubectl -n kube-system logs -l k8s-app=kube-dns`).".to_owned(),
        });
        DnsProbeSeverity::Critical
    } else if ready_pods < total_pods
        || total_restarts >= 5
        || (dns_svc.is_some() && service_endpoints_ready == 0)
    {
        if ready_pods < total_pods {
            notes.push(format!(
                "Degraded: {ready_pods}/{total_pods} {provider} replicas Ready."
            ));
        }
        if total_restarts >= 5 {
            notes.push(format!(
                "Elevated restarts detected ({total_restarts} total restarts across {provider} pods)."
            ));
        }
        if dns_svc.is_some() && service_endpoints_ready == 0 {
            notes.push("kube-dns Service has 0 ready endpoints.".to_owned());
        }
        findings.push(DnsDiagnosticFinding {
            id: "coredns-degraded".to_owned(),
            severity: DnsProbeSeverity::Warning,
            category: "CoreDNS".to_owned(),
            namespace: Some("kube-system".to_owned()),
            resource_name: provider.clone(),
            title: format!(
                "{provider} degraded ({ready_pods}/{total_pods} Ready, {total_restarts} restarts)"
            ),
            detail: notes.join(" "),
            remediation:
                "Check CoreDNS memory limits, upstream forwarder latency, and loop detection logs."
                    .to_owned(),
        });
        DnsProbeSeverity::Warning
    } else {
        notes.push(format!(
            "{ready_pods}/{total_pods} {provider} replicas Ready · {total_restarts} restarts."
        ));
        if total_pods == 1 {
            notes.push(
                "Single CoreDNS replica (consider >= 2 replicas with PodDisruptionBudget for HA)."
                    .to_owned(),
            );
        }
        DnsProbeSeverity::Healthy
    };

    CoreDnsHealthSummary {
        provider,
        namespace: "kube-system".to_owned(),
        ready_pods,
        total_pods,
        total_restarts,
        service_cluster_ip,
        service_endpoints_ready,
        status,
        notes,
    }
}

fn evaluate_service_row(
    svc: &ResourceRecord,
    ns: &str,
    ns_pods: &[&ResourceRecord],
    eps_counts: Option<(usize, usize)>,
    legacy_ep_counts: Option<(usize, usize)>,
    ns_netpols: &[ParsedNetPol],
    findings: &mut Vec<DnsDiagnosticFinding>,
) -> ServiceDnsMatrixRow {
    let json = svc.summary_json.as_ref();
    let service_type = json
        .and_then(|j| json_str(j, &["spec", "type"]))
        .unwrap_or("ClusterIP")
        .to_owned();
    let cluster_ip = json
        .and_then(|j| json_str(j, &["spec", "clusterIP"]))
        .map(str::to_owned);
    let fqdn = format!("{}.{}.svc.cluster.local", svc.key.name, ns);

    let ports = json
        .and_then(|j| json_at(j, &["spec", "ports"]))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let port = p.get("port")?.as_u64()?;
                    let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
                    let target = p.get("targetPort").map(|tp| match tp {
                        Value::Number(n) => n.to_string(),
                        Value::String(s) => s.clone(),
                        _ => port.to_string(),
                    });
                    Some(match target {
                        Some(tp) if tp != port.to_string() => format!("{port}→{tp}/{proto}"),
                        _ => format!("{port}/{proto}"),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut selector = BTreeMap::new();
    if let Some(sel_obj) = json
        .and_then(|j| json_at(j, &["spec", "selector"]))
        .and_then(Value::as_object)
    {
        for (k, v) in sel_obj {
            if let Some(s) = v.as_str() {
                selector.insert(k.clone(), s.to_owned());
            }
        }
    }

    let matched_pods: Vec<&ResourceRecord> = if selector.is_empty() {
        Vec::new()
    } else {
        ns_pods
            .iter()
            .copied()
            .filter(|pod| selector.iter().all(|(k, v)| pod.labels.get(k) == Some(v)))
            .collect()
    };
    let matching_pods_total = matched_pods.len();
    let matching_pods_ready = matched_pods.iter().filter(|p| is_pod_ready(p)).count();

    let (endpoints_ready, endpoints_not_ready) = eps_counts.or(legacy_ep_counts).unwrap_or((
        matching_pods_ready,
        matching_pods_total.saturating_sub(matching_pods_ready),
    ));

    // Evaluate ingress NetworkPolicies targeting matched pods (or namespace default-deny)
    let mut matched_policies = Vec::new();
    let mut has_default_deny_ingress = false;
    let mut has_restrictive_ingress = false;

    for pol in ns_netpols {
        if !pol.affects_ingress {
            continue;
        }
        let applies = if matched_pods.is_empty() {
            pol.pod_selector.is_empty()
        } else {
            matched_pods
                .iter()
                .any(|pod| pol.pod_selector.matches(&pod.labels))
        };
        if applies {
            matched_policies.push(pol.name.clone());
            if pol.ingress_rule_count == 0 {
                has_default_deny_ingress = true;
            } else {
                has_restrictive_ingress = true;
            }
        }
    }

    let network_policy_verdict = if has_default_deny_ingress && !has_restrictive_ingress {
        "Blocked (Default Deny)".to_owned()
    } else if !matched_policies.is_empty() {
        format!("Restricted ({} NetPol)", matched_policies.len())
    } else {
        "Open".to_owned()
    };

    let is_external_name = service_type.eq_ignore_ascii_case("ExternalName");
    let selector_mismatch = !is_external_name && !selector.is_empty() && matching_pods_total == 0;

    let (severity, diagnosis, remediation) = if is_external_name {
        let ext = json
            .and_then(|j| json_str(j, &["spec", "externalName"]))
            .unwrap_or("<unset>");
        (
            DnsProbeSeverity::Healthy,
            format!("ExternalName CNAME → {ext}"),
            None,
        )
    } else if selector_mismatch {
        let hint = find_closest_pod_hint(&selector, ns_pods);
        let detail = match hint {
            Some(ref h) => format!(
                "Service selector `{}` matches 0 Pods in `{ns}`. Closest Pod: {h}.",
                format_selector(&selector)
            ),
            None => format!(
                "Service selector `{}` matches 0 Pods in `{ns}` (0 ready endpoints).",
                format_selector(&selector)
            ),
        };
        let rem = format!(
            "Align `spec.selector` on Service `{ns}/{}` with the target Deployment pod template labels.",
            svc.key.name
        );
        findings.push(DnsDiagnosticFinding {
            id: format!("selector-mismatch-{ns}-{}", svc.key.name),
            severity: DnsProbeSeverity::Critical,
            category: "SelectorMismatch".to_owned(),
            namespace: Some(ns.to_owned()),
            resource_name: svc.key.name.clone(),
            title: format!(
                "Selector mismatch on Service `{ns}/{}` (0 Pods matched)",
                svc.key.name
            ),
            detail: detail.clone(),
            remediation: rem.clone(),
        });
        (DnsProbeSeverity::Critical, detail, Some(rem))
    } else if !selector.is_empty() && endpoints_ready == 0 {
        let detail = format!(
            "{matching_pods_total} Pod(s) match selector, but 0 Endpoints are Ready ({endpoints_not_ready} NotReady)."
        );
        let rem = format!(
            "Inspect failing readinessProbes / container crashes on pods backing `{ns}/{}`.",
            svc.key.name
        );
        findings.push(DnsDiagnosticFinding {
            id: format!("zero-endpoints-{ns}-{}", svc.key.name),
            severity: DnsProbeSeverity::Critical,
            category: "ZeroEndpoints".to_owned(),
            namespace: Some(ns.to_owned()),
            resource_name: svc.key.name.clone(),
            title: format!("Service `{ns}/{}` has 0 Ready Endpoints", svc.key.name),
            detail: detail.clone(),
            remediation: rem.clone(),
        });
        (DnsProbeSeverity::Critical, detail, Some(rem))
    } else if has_default_deny_ingress && !has_restrictive_ingress {
        let detail = format!(
            "{endpoints_ready} Ready endpoint(s), but default-deny ingress NetworkPolicy ({}) blocks inbound traffic.",
            matched_policies.join(", ")
        );
        let rem = format!(
            "Add an allow NetworkPolicy selecting pods behind `{ns}/{}` on ports [{}].",
            svc.key.name,
            ports.join(", ")
        );
        findings.push(DnsDiagnosticFinding {
            id: format!("netpol-default-deny-{ns}-{}", svc.key.name),
            severity: DnsProbeSeverity::Warning,
            category: "NetworkPolicy".to_owned(),
            namespace: Some(ns.to_owned()),
            resource_name: svc.key.name.clone(),
            title: format!(
                "Service `{ns}/{}` isolated by default-deny NetworkPolicy",
                svc.key.name
            ),
            detail: detail.clone(),
            remediation: rem.clone(),
        });
        (DnsProbeSeverity::Warning, detail, Some(rem))
    } else if endpoints_not_ready > 0 || matching_pods_ready < matching_pods_total {
        let detail = format!(
            "Degraded backend: {endpoints_ready} Ready / {endpoints_not_ready} NotReady endpoints ({matching_pods_ready}/{matching_pods_total} Pods Ready)."
        );
        (
            DnsProbeSeverity::Warning,
            detail,
            Some("Inspect NotReady pods for probe failures or slow startup.".to_owned()),
        )
    } else if selector.is_empty() && endpoints_ready == 0 && svc.key.name != "kubernetes" {
        (
            DnsProbeSeverity::Warning,
            "Selectorless Service has 0 manual Endpoints configured.".to_owned(),
            Some("Create matching Endpoints / EndpointSlice or add a pod selector.".to_owned()),
        )
    } else {
        (
            DnsProbeSeverity::Healthy,
            format!(
                "Ready: {endpoints_ready} endpoint(s) · {matching_pods_ready}/{matching_pods_total} Pods · {network_policy_verdict}"
            ),
            None,
        )
    };

    ServiceDnsMatrixRow {
        namespace: ns.to_owned(),
        service_name: svc.key.name.clone(),
        service_type,
        cluster_ip,
        fqdn,
        ports,
        selector,
        matching_pods_total,
        matching_pods_ready,
        endpoints_ready,
        endpoints_not_ready,
        network_policy_verdict,
        matched_policies,
        selector_mismatch,
        severity,
        diagnosis,
        remediation,
    }
}

fn evaluate_pod_ndots(
    pod: &ResourceRecord,
    ns: &str,
    findings: &mut Vec<DnsDiagnosticFinding>,
) -> Option<NdotsDiagnostic> {
    let json = pod.summary_json.as_ref()?;
    let dns_policy = json_str(json, &["spec", "dnsPolicy"])
        .unwrap_or("ClusterFirst")
        .to_owned();

    let dns_config = json_at(json, &["spec", "dnsConfig"]);
    let mut ndots: u8 = if dns_policy.eq_ignore_ascii_case("ClusterFirst")
        || dns_policy.eq_ignore_ascii_case("ClusterFirstWithHostNet")
    {
        DEFAULT_K8S_NDOTS
    } else {
        1
    };
    let mut explicit_ndots = false;
    if let Some(options) = dns_config
        .and_then(|c| c.get("options"))
        .and_then(Value::as_array)
    {
        for opt in options {
            if opt.get("name").and_then(Value::as_str) == Some("ndots")
                && let Some(val) = opt
                    .get("value")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u8>().ok())
            {
                ndots = val;
                explicit_ndots = true;
            }
        }
    }

    let mut searches: Vec<String> = if dns_policy.starts_with("ClusterFirst") {
        vec![
            format!("{ns}.svc.cluster.local"),
            "svc.cluster.local".to_owned(),
            "cluster.local".to_owned(),
        ]
    } else {
        Vec::new()
    };
    if let Some(extra) = dns_config
        .and_then(|c| c.get("searches"))
        .and_then(Value::as_array)
    {
        for s in extra.iter().filter_map(Value::as_str) {
            if !searches.iter().any(|existing| existing == s) {
                searches.push(s.to_owned());
            }
        }
    }

    let nameservers: Vec<String> = dns_config
        .and_then(|c| c.get("nameservers"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    // Flag concrete DNS config pitfalls
    if dns_policy.eq_ignore_ascii_case("None") && nameservers.is_empty() {
        let diag = NdotsDiagnostic {
            namespace: ns.to_owned(),
            pod_name: pod.key.name.clone(),
            dns_policy,
            ndots,
            searches,
            nameservers,
            severity: DnsProbeSeverity::Critical,
            issue: "dnsPolicy is `None` with zero custom nameservers configured".to_owned(),
            recommendation:
                "Add `spec.dnsConfig.nameservers` or switch `dnsPolicy` to `ClusterFirst`."
                    .to_owned(),
        };
        findings.push(DnsDiagnosticFinding {
            id: format!("dns-policy-none-{ns}-{}", pod.key.name),
            severity: DnsProbeSeverity::Critical,
            category: "Ndots".to_owned(),
            namespace: Some(ns.to_owned()),
            resource_name: pod.key.name.clone(),
            title: format!(
                "Pod `{ns}/{}` has dnsPolicy=None without nameservers",
                pod.key.name
            ),
            detail: diag.issue.clone(),
            remediation: diag.recommendation.clone(),
        });
        return Some(diag);
    }

    if searches.len() > MAX_LINUX_RESOLV_SEARCH_DOMAINS {
        let diag = NdotsDiagnostic {
            namespace: ns.to_owned(),
            pod_name: pod.key.name.clone(),
            dns_policy,
            ndots,
            searches: searches.clone(),
            nameservers,
            severity: DnsProbeSeverity::Warning,
            issue: format!(
                "Search domain list has {} entries (Linux glibc resolv.conf limit is {MAX_LINUX_RESOLV_SEARCH_DOMAINS})",
                searches.len()
            ),
            recommendation:
                "Trim `spec.dnsConfig.searches` to <= 6 entries to prevent silent truncation."
                    .to_owned(),
        };
        findings.push(DnsDiagnosticFinding {
            id: format!("dns-search-overflow-{ns}-{}", pod.key.name),
            severity: DnsProbeSeverity::Warning,
            category: "Ndots".to_owned(),
            namespace: Some(ns.to_owned()),
            resource_name: pod.key.name.clone(),
            title: format!("Pod `{ns}/{}` exceeds 6 DNS search domains", pod.key.name),
            detail: diag.issue.clone(),
            remediation: diag.recommendation.clone(),
        });
        return Some(diag);
    }

    if ndots >= 5 && searches.len() >= 3 {
        return Some(NdotsDiagnostic {
            namespace: ns.to_owned(),
            pod_name: pod.key.name.clone(),
            dns_policy,
            ndots,
            searches,
            nameservers,
            severity: if explicit_ndots && ndots > 5 {
                DnsProbeSeverity::Warning
            } else {
                DnsProbeSeverity::Healthy
            },
            issue: if explicit_ndots && ndots > 5 {
                format!("High ndots={ndots} amplifies external DNS queries across search domains")
            } else {
                "Default ndots=5 — external domains without trailing dot trigger 3+ search lookups".to_owned()
            },
            recommendation: "For high-QPS external-egress workloads, consider setting `ndots: 2` or using trailing-dot FQDNs.".to_owned(),
        });
    }

    if explicit_ndots {
        return Some(NdotsDiagnostic {
            namespace: ns.to_owned(),
            pod_name: pod.key.name.clone(),
            dns_policy,
            ndots,
            searches,
            nameservers,
            severity: DnsProbeSeverity::Healthy,
            issue: format!("Custom ndots={ndots} configured"),
            recommendation: "Configuration looks optimal.".to_owned(),
        });
    }

    None
}

fn is_pod_ready(pod: &ResourceRecord) -> bool {
    if let Some((ready, total)) = pod.ready_ratio {
        return total > 0 && ready == total;
    }
    pod.health == HealthLevel::Healthy && pod.status_phase.eq_ignore_ascii_case("Running")
}

fn count_endpoint_slice_addresses(json: Option<&Value>) -> (usize, usize) {
    let Some(endpoints) = json
        .and_then(|j| j.get("endpoints"))
        .and_then(Value::as_array)
    else {
        return (0, 0);
    };
    let mut ready = 0_usize;
    let mut not_ready = 0_usize;
    for ep in endpoints {
        let addr_count = ep
            .get("addresses")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let is_ready = ep
            .get("conditions")
            .and_then(|c| c.get("ready"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if is_ready {
            ready += addr_count;
        } else {
            not_ready += addr_count;
        }
    }
    (ready, not_ready)
}

fn count_legacy_endpoints(json: Option<&Value>) -> (usize, usize) {
    let Some(subsets) = json
        .and_then(|j| j.get("subsets"))
        .and_then(Value::as_array)
    else {
        return (0, 0);
    };
    let mut ready = 0_usize;
    let mut not_ready = 0_usize;
    for sub in subsets {
        ready += sub
            .get("addresses")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        not_ready += sub
            .get("notReadyAddresses")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
    }
    (ready, not_ready)
}

struct ParsedNetPol {
    name: String,
    pod_selector: LabelSelectorSpec,
    affects_ingress: bool,
    affects_egress: bool,
    ingress_rule_count: usize,
    allows_dns_port_53: bool,
}

fn parse_network_policy(rec: &ResourceRecord) -> ParsedNetPol {
    let json = rec.summary_json.as_ref();
    let pod_selector = json
        .and_then(|j| json_at(j, &["spec", "podSelector"]))
        .and_then(LabelSelectorSpec::from_k8s_selector_json)
        .unwrap_or_default();

    let policy_types: Vec<String> = json
        .and_then(|j| json_at(j, &["spec", "policyTypes"]))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let ingress_rules = json
        .and_then(|j| json_at(j, &["spec", "ingress"]))
        .and_then(Value::as_array);
    let egress_rules = json
        .and_then(|j| json_at(j, &["spec", "egress"]))
        .and_then(Value::as_array);

    let affects_ingress = if policy_types.is_empty() {
        true
    } else {
        policy_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case("Ingress"))
    };
    let affects_egress = policy_types
        .iter()
        .any(|t| t.eq_ignore_ascii_case("Egress"))
        || egress_rules.is_some();

    let allows_dns_port_53 = if !affects_egress {
        true
    } else if let Some(rules) = egress_rules {
        rules.iter().any(|rule| {
            // An empty egress rule `{}` or rule without `ports` allows all ports including 53.
            let Some(ports) = rule.get("ports").and_then(Value::as_array) else {
                return true;
            };
            if ports.is_empty() {
                return true;
            }
            ports.iter().any(|p| {
                matches!(
                    p.get("port"),
                    Some(Value::Number(n)) if n.as_u64() == Some(53)
                ) || matches!(
                    p.get("port"),
                    Some(Value::String(s)) if s == "53" || s.eq_ignore_ascii_case("dns")
                )
            })
        })
    } else {
        false
    };

    ParsedNetPol {
        name: rec.key.name.clone(),
        pod_selector,
        affects_ingress,
        affects_egress,
        ingress_rule_count: ingress_rules.map_or(0, Vec::len),
        allows_dns_port_53,
    }
}

fn format_selector(selector: &BTreeMap<String, String>) -> String {
    selector
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn find_closest_pod_hint(
    selector: &BTreeMap<String, String>,
    ns_pods: &[&ResourceRecord],
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for pod in ns_pods {
        let mut score = 0_usize;
        let mut diffs = Vec::new();
        for (k, expected) in selector {
            match pod.labels.get(k) {
                Some(actual) if actual == expected => score += 3,
                Some(actual) => {
                    score += 1;
                    diffs.push(format!("{k}={actual} (expected {expected})"));
                }
                None => diffs.push(format!("missing {k}={expected}")),
            }
        }
        if score > 0 {
            let desc = format!("`{}` [{}]", pod.key.name, diffs.join(", "));
            if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
                best = Some((score, desc));
            }
        }
    }
    best.map(|(_, s)| s)
}

/// Evaluates CoreDNS high-availability posture (replicas, PDB, anti-affinity, HPA) and
/// `ExternalName` / headless Service edge cases.
#[must_use]
pub fn evaluate_coredns_ha_and_service_edge_cases(
    snapshot: &ClusterSnapshot,
) -> Vec<DnsDiagnosticFinding> {
    let mut findings = Vec::new();
    let pdbs = resources_of_kind(snapshot, "PodDisruptionBudget");
    let hpas = resources_of_kind(snapshot, "HorizontalPodAutoscaler");

    for dep in resources_of_kind(snapshot, "Deployment") {
        let is_kube_sys = dep.key.namespace.as_deref() == Some("kube-system");
        let is_coredns = dep.key.name.to_ascii_lowercase().contains("coredns")
            || dep.key.name.eq_ignore_ascii_case("kube-dns");
        if !(is_kube_sys && is_coredns) {
            continue;
        }
        let Some(j) = dep.summary_json.as_deref() else {
            continue;
        };
        let replicas = json_at(j, &["spec", "replicas"])
            .and_then(Value::as_i64)
            .unwrap_or(1);
        if replicas < 2 {
            findings.push(DnsDiagnosticFinding {
                id: format!("coredns-ha-replicas:{}", dep.key.name),
                severity: DnsProbeSeverity::Warning,
                category: "CoreDNS HA".to_owned(),
                namespace: dep.key.namespace.clone(),
                resource_name: dep.key.name.clone(),
                title: format!("CoreDNS '{}' runs with single replica ({replicas})", dep.key.name),
                detail: "A single CoreDNS replica causes cluster-wide DNS outage during restarts or node drains.".to_owned(),
                remediation: "Scale CoreDNS to >= 2 replicas with podAntiAffinity across nodes/zones.".to_owned(),
            });
        }
        let has_anti_affinity = json_at(
            j,
            &["spec", "template", "spec", "affinity", "podAntiAffinity"],
        )
        .is_some();
        if !has_anti_affinity {
            findings.push(DnsDiagnosticFinding {
                id: format!("coredns-ha-antiaffinity:{}", dep.key.name),
                severity: DnsProbeSeverity::Warning,
                category: "CoreDNS HA".to_owned(),
                namespace: dep.key.namespace.clone(),
                resource_name: dep.key.name.clone(),
                title: format!("CoreDNS '{}' lacks podAntiAffinity", dep.key.name),
                detail: "All CoreDNS replicas may co-locate on a single worker node.".to_owned(),
                remediation: "Add podAntiAffinity or topologySpreadConstraints for CoreDNS."
                    .to_owned(),
            });
        }
        let has_pdb = pdbs.iter().any(|p| {
            let name_l = p.key.name.to_ascii_lowercase();
            p.key.namespace.as_deref() == Some("kube-system")
                && (name_l.contains("coredns") || name_l.contains("kube-dns"))
        });
        if !has_pdb {
            findings.push(DnsDiagnosticFinding {
                id: format!("coredns-ha-pdb:{}", dep.key.name),
                severity: DnsProbeSeverity::Warning,
                category: "CoreDNS HA".to_owned(),
                namespace: Some("kube-system".to_owned()),
                resource_name: dep.key.name.clone(),
                title: "No PodDisruptionBudget detected for CoreDNS".to_owned(),
                detail: "Voluntary disruptions could evict all CoreDNS pods simultaneously."
                    .to_owned(),
                remediation: "Create a PodDisruptionBudget with minAvailable: 1 in kube-system."
                    .to_owned(),
            });
        }
        let has_hpa = hpas.iter().any(|h| {
            h.key.namespace.as_deref() == Some("kube-system")
                && h.summary_json
                    .as_deref()
                    .and_then(|hj| json_str(hj, &["spec", "scaleTargetRef", "name"]))
                    == Some(dep.key.name.as_str())
        });
        if !has_hpa {
            findings.push(DnsDiagnosticFinding {
                id: format!("coredns-ha-hpa:{}", dep.key.name),
                severity: DnsProbeSeverity::Warning,
                category: "CoreDNS HA".to_owned(),
                namespace: dep.key.namespace.clone(),
                resource_name: dep.key.name.clone(),
                title: format!("CoreDNS '{}' has no autoscaler (HPA)", dep.key.name),
                detail: "DNS query bursts cannot automatically scale CoreDNS replicas.".to_owned(),
                remediation:
                    "Consider configuring cluster-proportional-autoscaler or an HPA for CoreDNS."
                        .to_owned(),
            });
        }
    }

    for svc in resources_of_kind(snapshot, "Service") {
        let Some(j) = svc.summary_json.as_deref() else {
            continue;
        };
        let svc_type = json_str(j, &["spec", "type"]).unwrap_or("ClusterIP");
        if svc_type.eq_ignore_ascii_case("ExternalName") {
            let target = json_str(j, &["spec", "externalName"]).unwrap_or("<unset>");
            findings.push(DnsDiagnosticFinding {
                id: format!("svc-external-name:{}:{}", svc.key.namespace.as_deref().unwrap_or("default"), svc.key.name),
                severity: DnsProbeSeverity::Healthy,
                category: "Service Edge Case".to_owned(),
                namespace: svc.key.namespace.clone(),
                resource_name: svc.key.name.clone(),
                title: format!("ExternalName Service '{}' -> {target}", svc.key.name),
                detail: "CNAME redirection bypasses kube-proxy ClusterIP and can complicate NetworkPolicy egress rules.".to_owned(),
                remediation: "Verify upstream DNS reachability and egress NetworkPolicies for the external target.".to_owned(),
            });
        } else if json_str(j, &["spec", "clusterIP"]) == Some("None") {
            findings.push(DnsDiagnosticFinding {
                id: format!("svc-headless:{}:{}", svc.key.namespace.as_deref().unwrap_or("default"), svc.key.name),
                severity: DnsProbeSeverity::Healthy,
                category: "Service Edge Case".to_owned(),
                namespace: svc.key.namespace.clone(),
                resource_name: svc.key.name.clone(),
                title: format!("Headless Service '{}' (clusterIP: None)", svc.key.name),
                detail: "Clients receive direct Pod A/AAAA records; short DNS TTLs and stale client caches affect failover.".to_owned(),
                remediation: "Confirm clients re-resolve DNS periodically when StatefulSet/Pod IPs change.".to_owned(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;

    fn make_record(
        kind: &str,
        ns: &str,
        name: &str,
        labels: &[(&str, &str)],
        ready_ratio: Option<(u32, u32)>,
        summary_json: Value,
    ) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::from("test-cluster"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: true,
                    short_names: Vec::new(),
                    category: ResourceCategory::Networking,
                },
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("uid-{ns}-{kind}-{name}")),
            },
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio,
            summary_json: Some(std::sync::Arc::new(summary_json)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn analyzes_coredns_selector_mismatch_default_deny_and_ndots() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::from("prod"),
            cluster_name: "prod".to_owned(),
            ..ClusterSnapshot::default()
        };

        // CoreDNS pods + service
        let coredns_pod = make_record(
            "Pod",
            "kube-system",
            "coredns-78fcd69978-abc",
            &[("k8s-app", "kube-dns")],
            Some((1, 1)),
            json!({"spec": {"dnsPolicy": "Default"}}),
        );
        let coredns_svc = make_record(
            "Service",
            "kube-system",
            "kube-dns",
            &[("k8s-app", "kube-dns")],
            None,
            json!({
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.10",
                    "selector": {"k8s-app": "kube-dns"},
                    "ports": [{"port": 53, "protocol": "UDP"}]
                }
            }),
        );

        // Healthy app pod + service
        let api_pod = make_record(
            "Pod",
            "payments",
            "checkout-api-0",
            &[("app", "checkout-api"), ("tier", "backend")],
            Some((1, 1)),
            json!({
                "spec": {
                    "dnsPolicy": "ClusterFirst",
                    "dnsConfig": {
                        "options": [{"name": "ndots", "value": "6"}]
                    }
                }
            }),
        );
        let api_svc = make_record(
            "Service",
            "payments",
            "checkout-api",
            &[],
            None,
            json!({
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.12.4",
                    "selector": {"app": "checkout-api"},
                    "ports": [{"port": 8080, "targetPort": 8080, "protocol": "TCP"}]
                }
            }),
        );
        let api_eps = make_record(
            "EndpointSlice",
            "payments",
            "checkout-api-abcde",
            &[("kubernetes.io/service-name", "checkout-api")],
            None,
            json!({
                "endpoints": [{"addresses": ["10.244.1.15"], "conditions": {"ready": true}}]
            }),
        );

        // Broken Service with selector mismatch (typo: app=checkout-apiv2)
        let broken_svc = make_record(
            "Service",
            "payments",
            "checkout-broken",
            &[],
            None,
            json!({
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.12.9",
                    "selector": {"app": "checkout-apiv2"},
                    "ports": [{"port": 8080, "protocol": "TCP"}]
                }
            }),
        );

        // Default-deny ingress + DNS-blocking egress NetworkPolicy
        let deny_np = make_record(
            "NetworkPolicy",
            "payments",
            "default-deny-all",
            &[],
            None,
            json!({
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [],
                    "egress": []
                }
            }),
        );

        snap.resources_by_kind.insert(
            "/v1/Pod".to_owned(),
            std::sync::Arc::new(vec![coredns_pod, api_pod]),
        );
        snap.resources_by_kind.insert(
            "/v1/Service".to_owned(),
            std::sync::Arc::new(vec![coredns_svc, api_svc, broken_svc]),
        );
        snap.resources_by_kind.insert(
            "discovery.k8s.io/v1/EndpointSlice".to_owned(),
            std::sync::Arc::new(vec![api_eps]),
        );
        snap.resources_by_kind.insert(
            "networking.k8s.io/v1/NetworkPolicy".to_owned(),
            std::sync::Arc::new(vec![deny_np]),
        );

        let report = analyze_dns_and_connectivity(&snap, Some("payments"), 1_735_000_000_000);
        assert_eq!(report.coredns.provider, "CoreDNS");
        assert_eq!(report.coredns.ready_pods, 1);
        assert_eq!(report.coredns.status, DnsProbeSeverity::Healthy);

        assert_eq!(report.service_matrix.len(), 2);
        let broken = report
            .service_matrix
            .iter()
            .find(|r| r.service_name == "checkout-broken")
            .expect("broken svc row");
        assert!(broken.selector_mismatch);
        assert_eq!(broken.severity, DnsProbeSeverity::Critical);
        assert!(broken.diagnosis.contains("checkout-api-0"));

        let api = report
            .service_matrix
            .iter()
            .find(|r| r.service_name == "checkout-api")
            .expect("api svc row");
        assert_eq!(api.endpoints_ready, 1);
        assert_eq!(api.network_policy_verdict, "Blocked (Default Deny)");
        assert_eq!(api.severity, DnsProbeSeverity::Warning);

        assert_eq!(report.ndots_diagnostics.len(), 1);
        assert_eq!(report.ndots_diagnostics[0].ndots, 6);
        assert_eq!(
            report.ndots_diagnostics[0].severity,
            DnsProbeSeverity::Warning
        );

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == "NetworkPolicy" && f.title.contains("UDP/TCP 53"))
        );
    }

    #[test]
    fn parses_active_dns_probe_output() {
        let raw = "DNS_STATUS=OK\nRESOLVED_IP=10.96.12.4\nDNS_MS=7\nTCP_STATUS=OK\nTCP_MS=3\n";
        let (dns_ok, ips, dns_ms, tcp_ok, tcp_ms) = parse_active_dns_probe_output(raw);
        assert!(dns_ok);
        assert_eq!(ips, vec!["10.96.12.4".to_owned()]);
        assert_eq!(dns_ms, Some(7));
        assert_eq!(tcp_ok, Some(true));
        assert_eq!(tcp_ms, Some(3));
    }

    #[test]
    fn coredns_ha_and_service_edge_case_advisories_detect_single_replica_and_external_name() {
        use clustivo_types::{
            ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
        };
        use serde_json::json;
        use std::sync::Arc;

        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let mk = |kind: &str, ns: &str, name: &str, summary: Value| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: if kind == "Deployment" { "apps" } else { "" }.to_owned(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind}-{name}")),
            },
            summary_json: Some(Arc::new(summary)),
            ..ResourceRecord::default()
        };
        let coredns = mk(
            "Deployment",
            "kube-system",
            "coredns",
            json!({ "spec": { "replicas": 1, "template": { "spec": {} } } }),
        );
        let ext_svc = mk(
            "Service",
            "app",
            "legacy-db",
            json!({ "spec": { "type": "ExternalName", "externalName": "db.corp.local" } }),
        );
        let hl_svc = mk(
            "Service",
            "app",
            "kafka-headless",
            json!({ "spec": { "clusterIP": "None" } }),
        );
        for r in [coredns, ext_svc, hl_svc] {
            let k = r.key.kind.canonical_key();
            snap.kind_records_mut(k).push(r);
        }
        let advisories = evaluate_coredns_ha_and_service_edge_cases(&snap);
        assert!(
            advisories
                .iter()
                .any(|f| f.title.contains("single replica"))
        );
        assert!(advisories.iter().any(|f| f.title.contains("ExternalName")));
        assert!(advisories.iter().any(|f| f.title.contains("Headless")));
    }
}

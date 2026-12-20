//! Round 3 Code Review regression tests for `clustivo-analysis` (`DOM-08`..`DOM-33`).

use clustivo_analysis::{
    LocalPricingConfig, ParsedX509Certificate, RightsizingKind, TopologyOptions, analyze_webhooks,
    assess_workload_reliability, build_topology, build_xray_tree, classify_pod_state,
    compact_timeline_entries, compute_capacity_matrix, compute_event_burst_histogram,
    compute_reachability, compute_rightsizing_recommendations, correlate_timeline,
    detect_local_dev_cluster, diff_cluster_snapshots, eval_jsonpath, evaluate_policy_pack,
    extract_operator_summary, generate_rightsizing_patch_yaml, inspect_tls_certs,
    parse_x509_certificate, render_canonical_yaml, restart_anomaly_score, run_sanitizer,
    scan_upgrade_readiness, strip_volatile_json, triage_pod_with_events, who_can,
};
use clustivo_types::{
    CapacityRowLevel, ChangeTimelineEntry, ChangeTimelineKind, ClusterCatalogEntry, ClusterId,
    ClusterSnapshot, ConfigSnapshotMeta, HealthLevel, ObjectKey, OperatorKind, PolicyPack,
    PolicyRule, PolicyRuleKind, ReachabilityVerdict, ResourceCategory, ResourceKindRef,
    ResourceRecord, ResourceUid, SanitizerSeverity, SnapshotChangeKind, TlsCertStatus,
    TopologyRelationKind, UpgradeSeverity, WebhookRiskLevel,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_776_000_000_000; // 2026-04-12T13:20:00Z

fn kind_ref(group: &str, version: &str, kind: &str, namespaced: bool) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: format!("{}s", kind.to_ascii_lowercase()),
        short_names: Vec::new(),
        namespaced,
        category: ResourceCategory::Custom,
    }
}

fn secret_kind() -> ResourceKindRef {
    kind_ref("", "v1", "Secret", true)
}

fn config_map_kind() -> ResourceKindRef {
    kind_ref("", "v1", "ConfigMap", true)
}

fn empty_snapshot(cluster: &str) -> ClusterSnapshot {
    ClusterSnapshot {
        cluster_id: ClusterId::from(cluster),
        cluster_name: cluster.to_owned(),
        server_version: Some("v1.33.1".to_owned()),
        captured_at_epoch_ms: NOW_MS,
        ..ClusterSnapshot::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_record(
    cluster: &str,
    kind: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    uid: &str,
    status: &str,
    health: HealthLevel,
    summary: Option<Value>,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind,
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::from(uid),
        },
        resource_version: "1".to_owned(),
        created_at_epoch_ms: NOW_MS - 3_600_000,
        status_phase: status.to_owned(),
        health,
        summary_json: summary,
        ..ResourceRecord::default()
    }
}

fn insert_record(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    snap.resources_by_kind
        .entry(rec.key.kind.canonical_key())
        .or_default()
        .push(rec);
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_cn_name(cn: &str, string_tag: u8) -> Vec<u8> {
    let encoded: Vec<u8> = if string_tag == 0x1E {
        cn.encode_utf16().flat_map(u16::to_be_bytes).collect()
    } else {
        cn.as_bytes().to_vec()
    };
    let atv = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(string_tag, &encoded),
        ]
        .concat(),
    );
    der_tlv(0x30, &der_tlv(0x31, &atv))
}

fn build_synthetic_der_cert(
    subject_cn: &str,
    subject_tag: u8,
    not_before_utc: &str,
    not_after_utc: &str,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01, 0x23, 0x45]);
    let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]));
    let issuer = der_cn_name("root-ca", 0x0C);
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, not_before_utc.as_bytes()),
            der_tlv(0x17, not_after_utc.as_bytes()),
        ]
        .concat(),
    );
    let subject = der_cn_name(subject_cn, subject_tag);
    let spki = der_tlv(0x30, &der_tlv(0x05, &[]));
    let tbs = der_tlv(
        0x30,
        &[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
        ]
        .concat(),
    );
    let sig_val = der_tlv(0x03, &[0x00, 0xAA]);
    der_tlv(0x30, &[tbs, sig_alg, sig_val].concat())
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn der_to_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_base64(der)
    )
}

// =========================================================================
// DOM-08: JSONPath slice overflow, depth/result caps, literal boundaries & Event histogram
// =========================================================================

#[test]
fn dom08_jsonpath_slice_overflow_depth_limit_recursive_cap_and_literal_boundary() {
    let arr = json!([0, 1, 2, 3, 4, 5, 6]);
    let hits = eval_jsonpath(&arr, "$[1:5:9223372036854775807]").expect("max positive step");
    assert_eq!(hits, vec![&json!(1)]);

    let neg_hits = eval_jsonpath(&arr, "$[5:1:-9223372036854775807]").expect("max negative step");
    assert_eq!(neg_hits, vec![&json!(5)]);

    let deep_expr = format!("$[?{}@.a{}]", "(".repeat(1000), ")".repeat(1000));
    assert!(
        eval_jsonpath(&json!([{"a": 1}]), &deep_expr).is_err(),
        "deeply nested filter must fail with depth error instead of stack overflow"
    );

    // Chained recursive wildcard must stay bounded (<= 50_000 results) and not OOM
    let mut nested = json!({"leaf": 1});
    for i in 0..8 {
        nested = json!({
            "a": nested,
            "b": { "k": i, "v": [1, 2, 3, 4] },
            "c": [i, i + 1, i + 2]
        });
    }
    let rec_hits = eval_jsonpath(&nested, "$..*..*..*..*").expect("bounded recursive descent");
    assert!(rec_hits.len() <= 50_000);

    // Keyword literal must require a word boundary
    let flag_doc = json!([{"flag": true}, {"flag": "true_flag"}]);
    assert!(
        eval_jsonpath(&flag_doc, "$[?@.flag == true_flag]").is_err(),
        "true_flag must not parse as Bool(true)"
    );
    let ok_true = eval_jsonpath(&flag_doc, "$[?@.flag == true]").expect("true literal");
    assert_eq!(ok_true.len(), 1);
}

#[test]
fn dom08_event_burst_histogram_saturates_overflows_and_reads_series_count() {
    let mut snap = empty_snapshot("ev");
    insert_record(
        &mut snap,
        make_record(
            "ev",
            kind_ref("", "v1", "Event", true),
            Some("default"),
            "ev-max-1",
            "e1",
            "Active",
            HealthLevel::Warning,
            Some(json!({
                "type": "Warning",
                "reason": "BackOff",
                "count": u32::MAX,
                "lastTimestamp": "2026-04-12T13:19:00Z"
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "ev",
            kind_ref("", "v1", "Event", true),
            Some("default"),
            "ev-max-2",
            "e2",
            "Active",
            HealthLevel::Warning,
            Some(json!({
                "type": "Warning",
                "reason": "BackOff",
                "count": u32::MAX,
                "lastTimestamp": "2026-04-12T13:19:30Z"
            })),
        ),
    );

    let hist = compute_event_burst_histogram(&snap, None, false, i64::MAX, 10, NOW_MS);
    assert_eq!(hist.total_warning, u32::MAX);
    assert_eq!(hist.buckets.len(), 10);

    // events.k8s.io/v1 Event with series.count = 15
    let mut v1_snap = empty_snapshot("ev-v1");
    insert_record(
        &mut v1_snap,
        make_record(
            "ev-v1",
            kind_ref("events.k8s.io", "v1", "Event", true),
            Some("prod"),
            "series-ev",
            "e3",
            "Active",
            HealthLevel::Warning,
            Some(json!({
                "type": "Warning",
                "reason": "FailedScheduling",
                "series": { "count": 15 },
                "eventTime": "2026-04-12T13:19:00Z"
            })),
        ),
    );
    let hist_v1 =
        compute_event_burst_histogram(&v1_snap, Some("prod"), false, 3_600_000, 12, NOW_MS);
    assert_eq!(hist_v1.total_warning, 15);
}

// =========================================================================
// DOM-09: NetworkPolicy spec.podSelector emits TopologyRelationKind::NetPol edges
// =========================================================================

#[test]
fn dom09_topology_emits_netpol_edges_for_pod_selector_and_match_all() {
    let mut snap = empty_snapshot("topo");
    let mut pod_api = make_record(
        "topo",
        ResourceKindRef::pod(),
        Some("prod"),
        "api-0",
        "pod-api",
        "Running",
        HealthLevel::Healthy,
        Some(json!({})),
    );
    pod_api.labels.insert("app".to_owned(), "api".to_owned());

    let mut pod_db = make_record(
        "topo",
        ResourceKindRef::pod(),
        Some("prod"),
        "db-0",
        "pod-db",
        "Running",
        HealthLevel::Healthy,
        Some(json!({})),
    );
    pod_db.labels.insert("app".to_owned(), "db".to_owned());

    let np_specific = make_record(
        "topo",
        kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
        Some("prod"),
        "api-only",
        "np-1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "spec": {
                "podSelector": { "matchLabels": { "app": "api" } },
                "policyTypes": ["Ingress"]
            }
        })),
    );
    let np_all = make_record(
        "topo",
        kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
        Some("prod"),
        "default-deny-all",
        "np-2",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"]
            }
        })),
    );

    insert_record(&mut snap, pod_api);
    insert_record(&mut snap, pod_db);
    insert_record(&mut snap, np_specific);
    insert_record(&mut snap, np_all);

    let graph = build_topology(&snap, &TopologyOptions::default());
    let netpol_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|e| e.relation == TopologyRelationKind::NetPol)
        .collect();
    // np-1 -> pod-api (1 edge) + np-2 -> pod-api & pod-db (2 edges) = 3 NetPol edges
    assert_eq!(netpol_edges.len(), 3);
    assert!(
        netpol_edges
            .iter()
            .any(|e| e.from == "np-1" && e.to == "pod-api")
    );
    assert!(
        !netpol_edges
            .iter()
            .any(|e| e.from == "np-1" && e.to == "pod-db")
    );
    assert!(
        netpol_edges
            .iter()
            .any(|e| e.from == "np-2" && e.to == "pod-api")
    );
    assert!(
        netpol_edges
            .iter()
            .any(|e| e.from == "np-2" && e.to == "pod-db")
    );
}

// =========================================================================
// DOM-10: Reachability Cilium deny-only, disjoint ports, unrestricted allow, standalone pods & null podSelector
// =========================================================================

#[test]
fn dom10_reachability_semantics_cilium_deny_disjoint_ports_additive_standalone_and_null_peer() {
    let mk_dep = |name: &str, app: &str| {
        make_record(
            "net",
            ResourceKindRef::deployment(),
            Some("ns"),
            name,
            name,
            "Running",
            HealthLevel::Healthy,
            Some(json!({
                "spec": { "template": { "metadata": { "labels": { "app": app } } } }
            })),
        )
    };

    // (a) Cilium egressDeny-only policy leaves non-denied peers Allow
    let mut snap_a = empty_snapshot("net");
    insert_record(&mut snap_a, mk_dep("client", "client"));
    insert_record(&mut snap_a, mk_dep("allowed-svc", "allowed"));
    insert_record(&mut snap_a, mk_dep("blocked-svc", "blocked"));
    insert_record(
        &mut snap_a,
        make_record(
            "net",
            kind_ref("cilium.io", "v2", "CiliumNetworkPolicy", true),
            Some("ns"),
            "deny-blocked",
            "cnp-deny",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "endpointSelector": { "matchLabels": { "app": "client" } },
                    "egressDeny": [{
                        "toEndpoints": [{ "matchLabels": { "app": "blocked" } }]
                    }]
                }
            })),
        ),
    );
    let m_a = compute_reachability(&snap_a, "ns");
    let cell_a = |s: &str, d: &str| {
        let si = m_a.workloads.iter().position(|w| w == s).unwrap();
        let di = m_a.workloads.iter().position(|w| w == d).unwrap();
        m_a.cells
            .iter()
            .find(|c| c.src_idx == si && c.dst_idx == di)
            .unwrap()
    };
    assert_eq!(
        cell_a("client", "blocked-svc").verdict,
        ReachabilityVerdict::Deny
    );
    assert_eq!(
        cell_a("client", "allowed-svc").verdict,
        ReachabilityVerdict::Allow
    );

    // (b) Egress TCP/80 + Ingress TCP/443 -> Deny (disjoint port intersection)
    let mut snap_b = empty_snapshot("net");
    insert_record(&mut snap_b, mk_dep("src", "src"));
    insert_record(&mut snap_b, mk_dep("dst", "dst"));
    insert_record(
        &mut snap_b,
        make_record(
            "net",
            kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
            Some("ns"),
            "src-egress-80",
            "np-e",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "src" } },
                    "policyTypes": ["Egress"],
                    "egress": [{
                        "to": [{ "podSelector": { "matchLabels": { "app": "dst" } } }],
                        "ports": [{ "protocol": "TCP", "port": 80 }]
                    }]
                }
            })),
        ),
    );
    insert_record(
        &mut snap_b,
        make_record(
            "net",
            kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
            Some("ns"),
            "dst-ingress-443",
            "np-i",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "dst" } },
                    "policyTypes": ["Ingress"],
                    "ingress": [{
                        "from": [{ "podSelector": { "matchLabels": { "app": "src" } } }],
                        "ports": [{ "protocol": "TCP", "port": 443 }]
                    }]
                }
            })),
        ),
    );
    let m_b = compute_reachability(&snap_b, "ns");
    let si = m_b.workloads.iter().position(|w| w == "src").unwrap();
    let di = m_b.workloads.iter().position(|w| w == "dst").unwrap();
    let src_dst_b = m_b
        .cells
        .iter()
        .find(|c| c.src_idx == si && c.dst_idx == di)
        .unwrap();
    assert_eq!(src_dst_b.verdict, ReachabilityVerdict::Deny);
    assert!(src_dst_b.ports.is_empty());

    // (c) Unrestricted allow + port-specific allow yields Allow
    let mut snap_c = empty_snapshot("net");
    insert_record(&mut snap_c, mk_dep("src", "src"));
    insert_record(&mut snap_c, mk_dep("dst", "dst"));
    insert_record(
        &mut snap_c,
        make_record(
            "net",
            kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
            Some("ns"),
            "dst-port-80",
            "np-p80",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "dst" } },
                    "policyTypes": ["Ingress"],
                    "ingress": [
                        {
                            "from": [{ "podSelector": { "matchLabels": { "app": "src" } } }],
                            "ports": [{ "protocol": "TCP", "port": 80 }]
                        },
                        {
                            "from": [{ "podSelector": { "matchLabels": { "app": "src" } } }]
                        }
                    ]
                }
            })),
        ),
    );
    let m_c = compute_reachability(&snap_c, "ns");
    let si_c = m_c.workloads.iter().position(|w| w == "src").unwrap();
    let di_c = m_c.workloads.iter().position(|w| w == "dst").unwrap();
    let cell_c = m_c
        .cells
        .iter()
        .find(|c| c.src_idx == si_c && c.dst_idx == di_c)
        .unwrap();
    assert_eq!(cell_c.verdict, ReachabilityVerdict::Allow);
    assert!(cell_c.ports.is_empty());

    // (d) Standalone Pod coexisting with a Deployment appears in the matrix
    // (e) podSelector: null peer selector matches same-namespace pods
    let mut snap_de = empty_snapshot("net");
    insert_record(&mut snap_de, mk_dep("web", "web"));
    let mut standalone = make_record(
        "net",
        ResourceKindRef::pod(),
        Some("ns"),
        "debug-pod",
        "pod-standalone",
        "Running",
        HealthLevel::Healthy,
        Some(json!({})),
    );
    standalone
        .labels
        .insert("role".to_owned(), "debug".to_owned());
    insert_record(&mut snap_de, standalone);
    insert_record(
        &mut snap_de,
        make_record(
            "net",
            kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
            Some("ns"),
            "allow-same-ns-null-selector",
            "np-null",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "web" } },
                    "policyTypes": ["Ingress"],
                    "ingress": [{
                        "from": [{ "podSelector": null }]
                    }]
                }
            })),
        ),
    );
    let m_de = compute_reachability(&snap_de, "ns");
    assert!(m_de.workloads.contains(&"web".to_owned()));
    assert!(m_de.workloads.contains(&"debug-pod".to_owned()));
    let di_w = m_de.workloads.iter().position(|w| w == "web").unwrap();
    let si_p = m_de
        .workloads
        .iter()
        .position(|w| w == "debug-pod")
        .unwrap();
    let cell_de = m_de
        .cells
        .iter()
        .find(|c| c.src_idx == si_p && c.dst_idx == di_w)
        .unwrap();
    assert_eq!(cell_de.verdict, ReachabilityVerdict::Allow);
}

// =========================================================================
// DOM-11: CNPG unhealthy phase & cert-manager 12h expiry not marked Error
// =========================================================================

#[test]
fn dom11_cnpg_unhealthy_is_error_and_cert_manager_12h_is_not_expired() {
    let mut snap = empty_snapshot("ops");
    insert_record(
        &mut snap,
        make_record(
            "ops",
            kind_ref("postgresql.cnpg.io", "v1", "Cluster", true),
            Some("db"),
            "pg-main",
            "cnpg-1",
            "Cluster in unhealthy state",
            HealthLevel::Unknown,
            Some(json!({
                "spec": { "instances": 3 },
                "status": {
                    "phase": "Cluster in unhealthy state",
                    "instances": 3,
                    "readyInstances": 0
                }
            })),
        ),
    );
    // NOW_MS = 2026-04-12T13:20:00Z -> +12 hours = 2026-04-13T01:20:00Z
    insert_record(
        &mut snap,
        make_record(
            "ops",
            kind_ref("cert-manager.io", "v1", "Certificate", true),
            Some("tls"),
            "expiring-12h",
            "cm-1",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "secretName": "expiring-12h-tls",
                    "issuerRef": { "kind": "ClusterIssuer", "name": "letsencrypt" }
                },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }],
                    "notAfter": "2026-04-13T01:20:00Z"
                }
            })),
        ),
    );

    let cnpg = extract_operator_summary(OperatorKind::CloudNativePg, &snap, NOW_MS)
        .expect("CNPG operator summary");
    assert_eq!(cnpg.rows.len(), 1);
    assert_eq!(cnpg.rows[0].health, HealthLevel::Error);

    let cm = extract_operator_summary(OperatorKind::CertManager, &snap, NOW_MS)
        .expect("cert-manager operator summary");
    assert_eq!(cm.rows.len(), 1);
    assert_ne!(
        cm.rows[0].health,
        HealthLevel::Error,
        "certificate expiring in 12h must not be marked expired Error"
    );
    assert_eq!(cm.rows[0].health, HealthLevel::Warning);
}

// =========================================================================
// DOM-12: Projected Secrets with dataKeys + publicCerts in tls.rs & sanitizer.rs
// =========================================================================

#[test]
fn dom12_projected_secret_with_public_certs_and_data_keys_works_in_tls_and_sanitizer() {
    let expired_pem = der_to_pem(&build_synthetic_der_cert(
        "expired.example.com",
        0x0C,
        "240101000000Z",
        "260401000000Z",
    ));
    let soon_pem = der_to_pem(&build_synthetic_der_cert(
        "soon.example.com",
        0x0C,
        "260101000000Z",
        "260420000000Z",
    ));

    let mut snap = empty_snapshot("tls-proj");
    insert_record(
        &mut snap,
        make_record(
            "tls-proj",
            secret_kind(),
            Some("prod"),
            "expired-tls",
            "sec-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "dataKeys": ["tls.crt", "tls.key"],
                "publicCerts": { "tls.crt": expired_pem }
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "tls-proj",
            secret_kind(),
            Some("prod"),
            "soon-missing-key",
            "sec-2",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "dataKeys": ["tls.crt"],
                "publicCerts": { "tls.crt": soon_pem }
            })),
        ),
    );

    let certs = inspect_tls_certs(&snap, Some("prod"), NOW_MS, 30);
    assert_eq!(certs.len(), 2);
    let exp = certs
        .iter()
        .find(|c| c.key.name == "expired-tls")
        .expect("expired-tls parsed from publicCerts");
    assert_eq!(exp.status, TlsCertStatus::Expired);
    assert_eq!(exp.subject, "CN=expired.example.com");

    let soon = certs
        .iter()
        .find(|c| c.key.name == "soon-missing-key")
        .expect("soon-missing-key parsed from publicCerts");
    assert_eq!(soon.status, TlsCertStatus::ExpiringSoon);

    let report = run_sanitizer(&snap, NOW_MS);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-353" && f.target.name == "expired-tls")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-355" && f.target.name == "expired-tls")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-354" && f.target.name == "soon-missing-key")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-355" && f.target.name == "soon-missing-key")
    );
}

// =========================================================================
// DOM-17: capacity.rs overflow, 3-pod node usage rollup, unscheduled group,
//         Succeeded Job skip, immutable Job patch & multi-PDB reliability
// =========================================================================

#[test]
fn dom17_capacity_overflow_node_rollup_unscheduled_job_skip_and_multi_pdb() {
    // 1. Rightsizing with u64::MAX / 2 memory usage must not panic
    let mut snap_big = empty_snapshot("cap-big");
    let mut pod_missing = make_record(
        "cap-big",
        ResourceKindRef::pod(),
        Some("prod"),
        "huge-missing",
        "p-big-1",
        "Running",
        HealthLevel::Healthy,
        Some(json!({ "status": { "phase": "Running" } })),
    );
    pod_missing.cpu_usage_m = Some(u64::MAX / 2);
    pod_missing.mem_usage_bytes = Some(u64::MAX / 2);

    let mut pod_oom = make_record(
        "cap-big",
        ResourceKindRef::pod(),
        Some("prod"),
        "huge-oom",
        "p-big-2",
        "Running",
        HealthLevel::Healthy,
        Some(json!({ "status": { "phase": "Running" } })),
    );
    pod_oom.cpu_request_m = Some(100);
    pod_oom.mem_request_bytes = Some(u64::MAX / 2);
    pod_oom.mem_limit_bytes = Some(u64::MAX - 10);
    pod_oom.mem_usage_bytes = Some(u64::MAX - 20);

    // Succeeded Job pod must be skipped in rightsizing
    let mut pod_done = make_record(
        "cap-big",
        ResourceKindRef::pod(),
        Some("prod"),
        "job-done-abc",
        "p-done",
        "Succeeded",
        HealthLevel::Healthy,
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "kind": "Job", "name": "migrate", "uid": "job-1" }]
            },
            "status": { "phase": "Succeeded" }
        })),
    );
    pod_done.cpu_request_m = Some(0);
    pod_done.mem_request_bytes = Some(0);

    // Running Job pod must not emit an invalid `kind: Job` spec.template patch
    let pod_running_job = make_record(
        "cap-big",
        ResourceKindRef::pod(),
        Some("prod"),
        "job-active-xyz",
        "p-job-run",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "kind": "Job", "name": "migrate", "uid": "job-1" }]
            },
            "status": { "phase": "Running" }
        })),
    );

    insert_record(&mut snap_big, pod_missing);
    insert_record(&mut snap_big, pod_oom);
    insert_record(&mut snap_big, pod_done);
    insert_record(&mut snap_big, pod_running_job);

    let recs = compute_rightsizing_recommendations(&[&snap_big], &LocalPricingConfig::default());
    assert!(recs.iter().any(|r| r.pod_name == "huge-missing"));
    assert!(
        recs.iter()
            .any(|r| r.pod_name == "huge-oom" && r.kind == RightsizingKind::OomRisk)
    );
    assert!(
        !recs.iter().any(|r| r.pod_name == "job-done-abc"),
        "Succeeded Job pod must be skipped"
    );
    let running_job_rec = recs
        .iter()
        .find(|r| r.pod_name == "job-active-xyz")
        .expect("active Job pod still evaluated");
    assert!(
        running_job_rec.patch_yaml.is_none(),
        "immutable Job must not attach a spec.template patch"
    );

    let job_patch = generate_rightsizing_patch_yaml(
        "Job",
        "migrate",
        "prod",
        "worker",
        200,
        256 * 1024 * 1024,
        None,
        None,
    );
    assert!(!job_patch.contains("kind: Job"));
    assert!(!job_patch.contains("spec:\n  template:"));

    // 2. Node CPU/memory fallback sums ALL 3 pods + unscheduled group emitted
    let mut snap_cap = empty_snapshot("cap-node");
    let node = make_record(
        "cap-node",
        ResourceKindRef::node(),
        None,
        "node-1",
        "n-1",
        "Ready",
        HealthLevel::Healthy,
        Some(json!({
            "status": { "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" } }
        })),
    );
    insert_record(&mut snap_cap, node);
    for (idx, (cpu, mem)) in [(100u64, 1000u64), (250, 2000), (150, 3000)]
        .into_iter()
        .enumerate()
    {
        let mut p = make_record(
            "cap-node",
            ResourceKindRef::pod(),
            Some("default"),
            &format!("pod-{idx}"),
            &format!("p-{idx}"),
            "Running",
            HealthLevel::Healthy,
            None,
        );
        p.node_name = Some("node-1".to_owned());
        p.cpu_usage_m = Some(cpu);
        p.mem_usage_bytes = Some(mem);
        insert_record(&mut snap_cap, p);
    }
    let mut pending_pod = make_record(
        "cap-node",
        ResourceKindRef::pod(),
        Some("default"),
        "pending-pod",
        "p-unsched",
        "Pending",
        HealthLevel::Pending,
        None,
    );
    pending_pod.cpu_request_m = Some(500);
    pending_pod.mem_request_bytes = Some(4096);
    insert_record(&mut snap_cap, pending_pod);

    let rows = compute_capacity_matrix(&[&snap_cap]);
    let node_row = rows
        .iter()
        .find(|r| r.level == CapacityRowLevel::Node && r.name == "node-1")
        .expect("node-1 row");
    assert_eq!(node_row.cpu_usage_m, Some(500));
    assert_eq!(node_row.mem_usage_bytes, Some(6000));

    let unsched_node = rows
        .iter()
        .find(|r| r.level == CapacityRowLevel::Node && r.name == "unscheduled")
        .expect("unscheduled group must be emitted");
    assert_eq!(unsched_node.pod_count, 1);
    assert_eq!(unsched_node.cpu_request_m, 500);
    assert!(
        rows.iter()
            .any(|r| r.level == CapacityRowLevel::Pod && r.name == "pending-pod")
    );
    let cluster_row = rows
        .iter()
        .find(|r| r.level == CapacityRowLevel::Cluster)
        .expect("cluster row");
    assert_eq!(cluster_row.pod_count, 4);
    assert_eq!(cluster_row.cpu_request_m, 500);

    // 3. Pod matched by 2 PDBs where second has disruptionsAllowed: 0
    let mut snap_pdb = empty_snapshot("pdb");
    let mut pod = make_record(
        "pdb",
        ResourceKindRef::pod(),
        Some("prod"),
        "web-0",
        "pod-w0",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod.labels.insert("app".to_owned(), "web".to_owned());
    let pdb1 = make_record(
        "pdb",
        kind_ref("policy", "v1", "PodDisruptionBudget", true),
        Some("prod"),
        "pdb-allowing",
        "pdb-1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "selector": { "matchLabels": { "app": "web" } }, "minAvailable": 1 },
            "status": { "disruptionsAllowed": 2 }
        })),
    );
    let pdb2 = make_record(
        "pdb",
        kind_ref("policy", "v1", "PodDisruptionBudget", true),
        Some("prod"),
        "pdb-blocking",
        "pdb-2",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "selector": { "matchLabels": { "app": "web" } }, "minAvailable": 2 },
            "status": { "disruptionsAllowed": 0 }
        })),
    );
    insert_record(&mut snap_pdb, pod.clone());
    insert_record(&mut snap_pdb, pdb1);
    insert_record(&mut snap_pdb, pdb2);

    let g = assess_workload_reliability(&snap_pdb, &pod);
    assert!(g.pdb_protected);
    assert!(g.pdb_blocks_disruption);
    assert_eq!(g.pdb_name.as_deref(), Some("pdb-blocking"));
}

// =========================================================================
// DOM-18: PolicyRuleKind::CustomJsonPathEquals filter brackets & invalid JSONPath
// =========================================================================

#[test]
fn dom18_custom_jsonpath_policy_handles_filter_equals_and_invalid_syntax() {
    let mut snap = empty_snapshot("pol");
    insert_record(
        &mut snap,
        make_record(
            "pol",
            ResourceKindRef::pod(),
            Some("prod"),
            "priv-pod",
            "pod-priv",
            "Running",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "image": "nginx:1.25",
                            "securityContext": { "privileged": true }
                        }
                    ]
                }
            })),
        ),
    );

    let pack = PolicyPack {
        id: "custom-pack".to_owned(),
        name: "Custom Pack".to_owned(),
        version: "1.0.0".to_owned(),
        enabled: true,
        rules: vec![
            PolicyRule {
                id: "NO-PRIV-APP".to_owned(),
                name: "App must not be privileged".to_owned(),
                description: "Checks app container privileged flag".to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::CustomJsonPathEquals,
                param: "$.spec.containers[?@.name=='app'].securityContext.privileged=false"
                    .to_owned(),
                target_kinds: vec!["Pod".to_owned()],
                remediation: "Set privileged: false".to_owned(),
            },
            PolicyRule {
                id: "BAD-SYNTAX".to_owned(),
                name: "Invalid JSONPath".to_owned(),
                description: "Malformed expression must not silently pass".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::CustomJsonPathEquals,
                param: "$.spec.containers[???=false".to_owned(),
                target_kinds: vec!["Pod".to_owned()],
                remediation: "Fix JSONPath syntax".to_owned(),
            },
        ],
    };

    let report = evaluate_policy_pack(&snap, &pack, NOW_MS);
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.rule_id == "NO-PRIV-APP" && v.target.name == "priv-pod"),
        "filter predicate with == inside brackets must not break outer = split"
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.rule_id == "BAD-SYNTAX" && v.message.contains("Malformed JSONPath")),
        "invalid JSONPath must emit an explicit violation rather than silently passing"
    );
}

// =========================================================================
// DOM-21: Extreme i64::MAX / i64::MIN timestamp arithmetic never panics
// =========================================================================

#[test]
fn dom21_extreme_i64_timestamps_never_panic_across_analysis_modules() {
    // restart_anomaly_score
    let mut pod = make_record(
        "c",
        ResourceKindRef::pod(),
        Some("ns"),
        "p",
        "u1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod.restarts = Some(3);
    pod.created_at_epoch_ms = i64::MIN;
    let a1 = restart_anomaly_score(&pod, i64::MAX);
    assert!(a1.score.is_finite());
    pod.created_at_epoch_ms = i64::MAX;
    let a2 = restart_anomaly_score(&pod, i64::MIN);
    assert!(a2.score.is_finite());

    // compact_timeline_entries & correlate_timeline
    let e1 = ChangeTimelineEntry {
        id: "1".to_owned(),
        cluster_id: ClusterId::from("c"),
        timestamp_epoch_ms: i64::MIN,
        kind: ChangeTimelineKind::Rollout,
        namespace: Some("ns".to_owned()),
        target_name: "api".to_owned(),
        target_uid: Some(ResourceUid::from("u-api")),
        summary: "Rollout".to_owned(),
        detail: None,
        health: HealthLevel::Healthy,
    };
    let e2 = ChangeTimelineEntry {
        id: "2".to_owned(),
        cluster_id: ClusterId::from("c"),
        timestamp_epoch_ms: i64::MAX,
        kind: ChangeTimelineKind::KubernetesEvent,
        namespace: Some("ns".to_owned()),
        target_name: "api".to_owned(),
        target_uid: Some(ResourceUid::from("u-api")),
        summary: "Crash".to_owned(),
        detail: None,
        health: HealthLevel::Error,
    };
    let e3 = ChangeTimelineEntry {
        id: "3".to_owned(),
        timestamp_epoch_ms: i64::MAX,
        ..e1.clone()
    };
    let compacted = compact_timeline_entries(vec![e1.clone(), e3.clone()], 60_000);
    assert_eq!(compacted.len(), 2);
    let correlated = correlate_timeline(&[e1, e2, e3], 60_000, i64::MAX);
    assert_eq!(correlated.len(), 3);

    // ParsedX509Certificate::days_remaining
    let cert_min = ParsedX509Certificate {
        not_after_epoch_ms: i64::MIN,
        ..ParsedX509Certificate::default()
    };
    assert!(cert_min.days_remaining(i64::MAX) < 0);
    let cert_max = ParsedX509Certificate {
        not_after_epoch_ms: i64::MAX,
        ..ParsedX509Certificate::default()
    };
    assert!(cert_max.days_remaining(i64::MIN) > 0);

    // TlsSecretExpiryRule via run_sanitizer with extreme now_epoch_ms = i64::MAX
    let mut snap = empty_snapshot("c");
    let mut sec = make_record(
        "c",
        secret_kind(),
        Some("ns"),
        "ancient-tls",
        "s1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({ "type": "kubernetes.io/tls" })),
    );
    sec.extra_columns.insert(
        "tls_not_after".to_owned(),
        "1900-01-01T00:00:00Z".to_owned(),
    );
    insert_record(&mut snap, sec);
    let report = run_sanitizer(&snap, i64::MAX);
    assert!(report.findings.iter().any(|f| f.rule_id == "CLV-353"));
}

// =========================================================================
// DOM-28: RBAC who_can & Sanitizer optional refs / partial ClusterRoles
// =========================================================================

#[test]
fn dom28_rbac_who_can_attribution_resource_names_subresources_and_sanitizer_guards() {
    let mut snap = empty_snapshot("rbac");
    insert_record(
        &mut snap,
        make_record(
            "rbac",
            kind_ref("rbac.authorization.k8s.io", "v1", "Role", true),
            Some("dev"),
            "viewer",
            "r-view",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "rules": [
                    { "apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"] },
                    { "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["only-one"] },
                    { "apiGroups": [""], "resources": ["pods/*"], "verbs": ["create"] }
                ]
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "rbac",
            kind_ref("rbac.authorization.k8s.io", "v1", "RoleBinding", true),
            Some("dev"),
            "dev-viewer",
            "rb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "Role", "name": "viewer" },
                "subjects": [
                    { "kind": "User", "name": "alice" },
                    { "kind": "User", "name": "bob" }
                ]
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "rbac",
            kind_ref(
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRoleBinding",
                false,
            ),
            None,
            "alice-admin",
            "crb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "User", "name": "alice" }]
            })),
        ),
    );

    // 1. cluster-admin attribution belongs ONLY to alice-admin, NOT dev-viewer
    let del_secrets = who_can(&snap, "delete", "secrets", Some("dev"));
    assert_eq!(del_secrets.len(), 1);
    assert_eq!(del_secrets[0].subject_name, "alice");
    assert_eq!(del_secrets[0].via_binding, "alice-admin");

    // 2. bob's resourceNames-restricted secret rule is surfaced with explicit `(only: only-one)` annotation
    let get_secrets = who_can(&snap, "get", "secrets", Some("dev"));
    let bob_match = get_secrets
        .iter()
        .find(|m| m.subject_name == "bob")
        .expect("resourceNames-scoped secret reader must not be silently hidden");
    assert!(
        bob_match.via_role.contains("(only: only-one)"),
        "expected resourceNames annotation, got: {}",
        bob_match.via_role
    );

    // 3. pods/* matches pods/exec
    let exec_pods = who_can(&snap, "create", "pods/exec", Some("dev"));
    assert!(
        exec_pods
            .iter()
            .any(|m| m.subject_name == "bob" && m.via_binding == "dev-viewer")
    );

    // 4. Sanitizer: optional: true ConfigMap/Secret refs emit zero CLV-115;
    //    RoleBinding -> ClusterRole/view with empty ctx.cluster_roles emits zero CLV-504
    let mut s_snap = empty_snapshot("san");
    insert_record(
        &mut s_snap,
        make_record(
            "san",
            config_map_kind(),
            Some("dev"),
            "existing-cm",
            "cm-ex",
            "Active",
            HealthLevel::Healthy,
            None,
        ),
    );
    insert_record(
        &mut s_snap,
        make_record(
            "san",
            secret_kind(),
            Some("dev"),
            "existing-sec",
            "sec-ex",
            "Active",
            HealthLevel::Healthy,
            None,
        ),
    );
    insert_record(
        &mut s_snap,
        make_record(
            "san",
            ResourceKindRef::pod(),
            Some("dev"),
            "opt-pod",
            "p-opt",
            "Running",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "volumes": [
                        { "name": "v1", "configMap": { "name": "missing-opt-cm", "optional": true } },
                        { "name": "v2", "secret": { "secretName": "missing-opt-sec", "optional": true } },
                        { "name": "v3", "configMap": { "name": "existing-cm", "optional": true } }
                    ],
                    "containers": [{
                        "name": "app",
                        "image": "nginx:1.25",
                        "envFrom": [
                            { "configMapRef": { "name": "missing-envfrom-cm", "optional": true } },
                            { "secretRef": { "name": "missing-envfrom-sec", "optional": true } }
                        ],
                        "env": [
                            { "name": "A", "valueFrom": { "configMapKeyRef": { "name": "missing-key-cm", "key": "k", "optional": true } } },
                            { "name": "B", "valueFrom": { "secretKeyRef": { "name": "missing-key-sec", "key": "k", "optional": true } } }
                        ]
                    }]
                }
            })),
        ),
    );
    // Partial RBAC: Role present, ClusterRole empty
    insert_record(
        &mut s_snap,
        make_record(
            "san",
            kind_ref("rbac.authorization.k8s.io", "v1", "Role", true),
            Some("dev"),
            "local-role",
            "r-local",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "rules": [] })),
        ),
    );
    insert_record(
        &mut s_snap,
        make_record(
            "san",
            kind_ref("rbac.authorization.k8s.io", "v1", "RoleBinding", true),
            Some("dev"),
            "bind-builtin-view",
            "rb-view",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "view" },
                "subjects": [{ "kind": "User", "name": "dev" }]
            })),
        ),
    );

    let report = run_sanitizer(&s_snap, NOW_MS);
    assert!(
        !report.findings.iter().any(|f| f.rule_id == "CLV-115"),
        "optional: true ConfigMap/Secret refs must not emit CLV-115"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-301" && f.target.name == "existing-cm"),
        "existing ConfigMap referenced via optional: true must still count as referenced"
    );
    assert!(
        !report.findings.iter().any(|f| f.rule_id == "CLV-504"),
        "RoleBinding -> ClusterRole/view must not emit CLV-504 when ClusterRoles were not loaded"
    );
}

// =========================================================================
// DOM-29: snapshot_diff API group collision, last-applied redaction, \r & YAML booleans;
//         xray cycle fallback & worst_health rank
// =========================================================================

#[test]
fn dom29_snapshot_diff_and_xray_fixes() {
    let mut left = empty_snapshot("diff");
    let mut right = empty_snapshot("diff");

    // Istio Gateway + Gateway API Gateway with the exact same ns/name
    let istio_gw = make_record(
        "diff",
        kind_ref("networking.istio.io", "v1beta1", "Gateway", true),
        Some("edge"),
        "main",
        "gw-istio",
        "Active",
        HealthLevel::Healthy,
        Some(json!({ "spec": { "selector": { "istio": "ingressgateway" } } })),
    );
    let k8s_gw = make_record(
        "diff",
        kind_ref("gateway.networking.k8s.io", "v1", "Gateway", true),
        Some("edge"),
        "main",
        "gw-k8s",
        "Active",
        HealthLevel::Healthy,
        Some(json!({ "spec": { "gatewayClassName": "envoy" } })),
    );
    insert_record(&mut left, istio_gw.clone());
    insert_record(&mut right, istio_gw);
    insert_record(&mut right, k8s_gw);

    let meta = ConfigSnapshotMeta {
        id: "m".to_owned(),
        cluster_id: ClusterId::from("diff"),
        label: "m".to_owned(),
        created_at_epoch_ms: NOW_MS,
        resource_count: 2,
    };
    let diff = diff_cluster_snapshots(meta.clone(), &left, meta, &right);
    assert_eq!(diff.entries.len(), 1);
    assert_eq!(diff.entries[0].change, SnapshotChangeKind::Added);
    assert!(
        diff.entries[0]
            .object_ref
            .contains("gateway.networking.k8s.io"),
        "canonical key must include API group"
    );

    // Strip kubectl.kubernetes.io/last-applied-configuration on Secrets
    let raw_secret = json!({
        "metadata": {
            "name": "db-creds",
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"password\":\"c3VwZXJzZWNyZXQ=\"}}"
            }
        },
        "data": { "password": "c3VwZXJzZWNyZXQ=" }
    });
    let stripped = strip_volatile_json(&raw_secret, true);
    let stripped_str = serde_json::to_string(&stripped).unwrap();
    assert!(!stripped_str.contains("c3VwZXJzZWNyZXQ"));
    assert!(!stripped_str.contains("last-applied-configuration"));

    // YAML escaping of \r and case-insensitive booleans/nulls
    let yaml = render_canonical_yaml(&json!({
        "cr": "line1\r\nline2",
        "b_true": "True",
        "b_false": "FALSE",
        "b_null": "Null",
        "b_on": "ON",
        "b_off": "Off",
        "b_yes": "YES"
    }));
    assert!(yaml.contains("cr: \"line1\\r\\nline2\""));
    assert!(yaml.contains("b_true: \"True\""));
    assert!(yaml.contains("b_false: \"FALSE\""));
    assert!(yaml.contains("b_null: \"Null\""));
    assert!(yaml.contains("b_on: \"ON\""));
    assert!(yaml.contains("b_off: \"Off\""));
    assert!(yaml.contains("b_yes: \"YES\""));

    // XRay cycle fallback & worst_health rank (Warning > Pending)
    let mut xsnap = empty_snapshot("xr");
    let mut a = make_record(
        "xr",
        kind_ref("example.io", "v1", "Widget", true),
        Some("cyc"),
        "alpha",
        "u-a",
        "Active",
        HealthLevel::Pending,
        None,
    );
    a.owner_uids.push(ResourceUid::from("u-b"));
    let mut b = make_record(
        "xr",
        kind_ref("example.io", "v1", "Widget", true),
        Some("cyc"),
        "beta",
        "u-b",
        "Active",
        HealthLevel::Warning,
        None,
    );
    b.owner_uids.push(ResourceUid::from("u-a"));
    insert_record(&mut xsnap, a);
    insert_record(&mut xsnap, b);

    let trees = build_xray_tree(&xsnap, Some("cyc"), None);
    assert_eq!(trees.len(), 1);
    assert_eq!(trees[0].key.name, "alpha");
    assert_eq!(trees[0].children.len(), 1);
    assert_eq!(trees[0].children[0].key.name, "beta");
    assert_eq!(
        trees[0].health,
        HealthLevel::Warning,
        "Warning (3) must outrank Pending (2)"
    );
}

// =========================================================================
// DOM-31: Healthy Running + Ready Pod with historical OOMKilled lastState
// =========================================================================

#[test]
fn dom31_running_ready_pod_with_historical_oom_last_state_is_healthy() {
    let pod = make_record(
        "t",
        ResourceKindRef::pod(),
        Some("prod"),
        "recovered-api",
        "p-rec",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "api",
                    "ready": true,
                    "restartCount": 1,
                    "state": { "running": { "startedAt": "2026-04-12T09:00:00Z" } },
                    "lastState": {
                        "terminated": {
                            "reason": "OOMKilled",
                            "exitCode": 137
                        }
                    }
                }]
            }
        })),
    );

    assert_eq!(
        classify_pod_state(&pod),
        ("Running".to_owned(), HealthLevel::Healthy)
    );
    assert!(
        triage_pod_with_events(&pod, &[]).is_none(),
        "recovered Running+Ready pod must not produce an active OOMKilled triage card"
    );
}

// =========================================================================
// DOM-32: X.509 BMPString UTF-16BE decoding through parse_x509_certificate
// =========================================================================

#[test]
fn dom32_x509_certificate_decodes_bmp_string_subject_cn() {
    let der = build_synthetic_der_cert("corp-ca", 0x1E, "250101000000Z", "280101000000Z");
    let parsed = parse_x509_certificate(&der).expect("valid DER with BMPString CN");
    assert_eq!(parsed.subject_cn.as_deref(), Some("corp-ca"));
    assert_eq!(parsed.subject_dn, "CN=corp-ca");
}

// =========================================================================
// DOM-33: Capitalized Node extra_columns["Version"] & opt-in webhook matchLabels
// =========================================================================

#[test]
fn dom33_version_column_casing_and_opt_in_webhook_namespace_selector() {
    // 1. upgrade.rs detects kubelet skew from capitalized extra_columns["Version"]
    let mut up_snap = empty_snapshot("up");
    let mut node = make_record(
        "up",
        ResourceKindRef::node(),
        None,
        "worker-old",
        "n-old",
        "Ready",
        HealthLevel::Healthy,
        None,
    );
    node.extra_columns
        .insert("Version".to_owned(), "v1.26.0".to_owned());
    insert_record(&mut up_snap, node);

    let report = scan_upgrade_readiness(&up_snap, "v1.30", NOW_MS);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == UpgradeSeverity::SkewWarning),
        "capitalized Version column must be read for kubelet skew detection"
    );

    // 2. local_dev.rs detects local distro from capitalized extra_columns["Version"]
    let mut ld_snap = empty_snapshot("ld");
    let mut ld_node = make_record(
        "ld",
        ResourceKindRef::node(),
        None,
        "worker-0",
        "n-ld",
        "Ready",
        HealthLevel::Healthy,
        None,
    );
    ld_node
        .extra_columns
        .insert("Version".to_owned(), "v1.30.2+k3s1".to_owned());
    insert_record(&mut ld_snap, ld_node);

    let catalog_entry = ClusterCatalogEntry {
        cluster_id: ClusterId::from("ld"),
        context_name: "dev-cluster".to_owned(),
        server_url: "https://127.0.0.1:6443".to_owned(),
        ..ClusterCatalogEntry::default()
    };
    let detected = detect_local_dev_cluster(&catalog_entry, Some(&ld_snap));
    assert!(
        detected.is_some_and(|info| info.badge_label == "Local k3s"),
        "capitalized Version column must feed local_dev kubelet version signals"
    );

    // 3. webhooks.rs recognizes opt-in namespaceSelector.matchLabels as excluding kube-system
    let mut wh_snap = empty_snapshot("wh");
    let svc = make_record(
        "wh",
        ResourceKindRef::service(),
        Some("istio-system"),
        "istiod",
        "svc-istiod",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    let eps = make_record(
        "wh",
        kind_ref("discovery.k8s.io", "v1", "EndpointSlice", true),
        Some("istio-system"),
        "istiod-abc",
        "eps-istiod",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "metadata": { "labels": { "kubernetes.io/service-name": "istiod" } },
            "endpoints": [{ "conditions": { "ready": true } }]
        })),
    );
    let wh_opt_in = make_record(
        "wh",
        kind_ref(
            "admissionregistration.k8s.io",
            "v1",
            "MutatingWebhookConfiguration",
            false,
        ),
        None,
        "istio-sidecar-injector",
        "wh-1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "webhooks": [{
                "name": "sidecar-injector.istio.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "namespaceSelector": {
                    "matchLabels": { "istio-injection": "enabled" }
                },
                "rules": [{ "operations": ["CREATE"], "apiGroups": [""], "resources": ["pods"] }],
                "clientConfig": {
                    "service": { "namespace": "istio-system", "name": "istiod", "port": 443 }
                }
            }]
        })),
    );
    insert_record(&mut wh_snap, svc);
    insert_record(&mut wh_snap, eps);
    insert_record(&mut wh_snap, wh_opt_in);

    let wh_report = analyze_webhooks(&wh_snap, NOW_MS);
    assert_eq!(wh_report.entries.len(), 1);
    assert_eq!(wh_report.entries[0].risk, WebhookRiskLevel::Healthy);
    assert!(
        !wh_report.entries[0].finding.contains("kube-system"),
        "opt-in matchLabels must exclude kube-system"
    );
}

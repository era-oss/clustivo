//! Comprehensive pure-Rust unit & invariant tests for Round 1 Wave 2 Track R1-B modules:
//! - `upgrade` (Offline Upgrade Readiness & API-Deprecation Scanner `v1.25..v1.36+`)
//! - `tls` (Structured X.509 DER/PEM Certificate Inspector & `cert-manager.io` correlation)
//! - `cloud_iam` (AWS IRSA / Pod Identity / `aws-auth`, GCP WIF, Azure AKS Workload ID)
//! - `rightsizing` + `capacity` (VPA parser, PR-ready strategic-merge patch, PDB/single-replica guardrails)
//! - `local_dev` (k3d, kind, minikube, OrbStack, Colima, Rancher Desktop, Docker Desktop, vCluster)
//! - `policy` (Custom Policy / Guardrail Rule Packs & OASIS SARIF 2.1.0 export)
//! - `templates` (36 built-in YAML templates across 6 groups w/ cluster-aware dimming)
//! - `sweep` (`:all` sweep filter, RFC 9535 JSONPath engine + CSV/JSON export, Event Burst Histogram)
//! - `heatmap` (Pod/Node tile heatmap grouping & coloring)
//! - `snapshot_diff` (Point-in-time Cluster Config Snapshot structural diff w/ volatile stripping)

use std::collections::{BTreeMap, HashSet};

use clustivo_analysis::{
    BUILTIN_TEMPLATE_COUNT, HeatmapColorBy, HeatmapGroupBy, HeatmapSeverity, K8sVersion,
    LocalPricingConfig, PolicyEvalOptions, RightsizingKind, analyze_cloud_iam,
    assess_drain_pdb_risks, assess_workload_reliability, build_node_heatmap, build_pod_heatmap,
    builtin_yaml_templates, compute_event_burst_histogram, compute_rightsizing_recommendations,
    default_pod_security_policy_pack, deprecation_matrix, detect_local_dev_cluster,
    detect_local_dev_clusters, detect_local_dev_from_signals, diff_cluster_snapshots,
    eval_jsonpath, evaluate_policy_pack, evaluate_policy_pack_with_options,
    event_histogram_to_json, export_jsonpath_csv, export_jsonpath_json, export_sarif_2_1_0,
    export_sarif_2_1_0_string, generate_rightsizing_patch_yaml, inspect_tls_certs,
    list_yaml_templates, lookup_deprecation_rule, matches_label_selector_str, parse_k8s_version,
    parse_vpa_recommendations, parse_x509_certificate, render_canonical_yaml, run_jsonpath_query,
    run_sanitizer, scan_upgrade_readiness, strip_volatile_json, summarize_cloud_iam_by_provider,
    summarize_reliability_guardrails, sweep_all_resources,
};
use clustivo_types::{
    CloudIamProvider, ClusterCatalogEntry, ClusterId, ClusterSnapshot, ConfigSnapshotMeta,
    HealthLevel, LocalDevClusterKind, ObjectKey, PolicyPack, PolicyRule, PolicyRuleKind,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, SanitizerSeverity,
    SnapshotChangeKind, SweepAllFilter, TlsCertStatus, UpgradeSeverity, YamlTemplateCategory,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z
const DAY_MS: i64 = 86_400_000;

fn kind_ref(group: &str, version: &str, kind: &str, namespaced: bool) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: format!("{}s", kind.to_ascii_lowercase()),
        namespaced,
        short_names: Vec::new(),
        category: ResourceCategory::Workloads,
    }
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

// =========================================================================
// Minimal DER / PEM X.509 v3 builder for pure-Rust TLS inspector tests
// =========================================================================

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

fn der_name(cn: &str, org: Option<&str>) -> Vec<u8> {
    let mut seq = Vec::new();
    let cn_atv = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ]
        .concat(),
    );
    seq.extend_from_slice(&der_tlv(0x31, &cn_atv));
    if let Some(o) = org {
        let o_atv = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x0A]),
                der_tlv(0x0C, o.as_bytes()),
            ]
            .concat(),
        );
        seq.extend_from_slice(&der_tlv(0x31, &o_atv));
    }
    der_tlv(0x30, &seq)
}

fn der_san_extension(dns_names: &[&str], ipv4s: &[[u8; 4]], uris: &[&str]) -> Vec<u8> {
    let mut gn = Vec::new();
    for dns in dns_names {
        gn.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
    }
    for uri in uris {
        gn.extend_from_slice(&der_tlv(0x86, uri.as_bytes()));
    }
    for ip in ipv4s {
        gn.extend_from_slice(&der_tlv(0x87, ip));
    }
    let gn_seq = der_tlv(0x30, &gn);
    let ext_val = der_tlv(0x04, &gn_seq);
    let san_ext = der_tlv(
        0x30,
        &[der_tlv(0x06, &[0x55, 0x1D, 0x11]), ext_val].concat(),
    );
    let exts_seq = der_tlv(0x30, &san_ext);
    der_tlv(0xA3, &exts_seq)
}

struct SyntheticCertSpec<'a> {
    subject_cn: &'a str,
    subject_org: Option<&'a str>,
    issuer_cn: &'a str,
    issuer_org: Option<&'a str>,
    not_before_utc: &'a str,
    not_after_tag: u8,
    not_after_str: &'a str,
    dns_sans: &'a [&'a str],
    ipv4_sans: &'a [[u8; 4]],
    uri_sans: &'a [&'a str],
}

fn build_synthetic_x509_der(spec: &SyntheticCertSpec<'_>) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x12, 0x34, 0xAB]);
    let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48]));
    let issuer = der_name(spec.issuer_cn, spec.issuer_org);
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, spec.not_before_utc.as_bytes()),
            der_tlv(spec.not_after_tag, spec.not_after_str.as_bytes()),
        ]
        .concat(),
    );
    let subject = der_name(spec.subject_cn, spec.subject_org);
    let spki = der_tlv(0x30, &[0x05, 0x00]);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(&spki);
    if !spec.dns_sans.is_empty() || !spec.ipv4_sans.is_empty() || !spec.uri_sans.is_empty() {
        tbs_body.extend_from_slice(&der_san_extension(
            spec.dns_sans,
            spec.ipv4_sans,
            spec.uri_sans,
        ));
    }
    let tbs = der_tlv(0x30, &tbs_body);
    let cert_body = [tbs, sig_alg, der_tlv(0x03, &[0x00, 0x01])].concat();
    der_tlv(0x30, &cert_body)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, usize::from);
        let b2 = chunk.get(2).copied().map_or(0, usize::from);
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn wrap_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_base64(der)
    )
}

// =========================================================================
// 1. Offline Upgrade Readiness & API-Deprecation Scanner (`upgrade.rs`)
// =========================================================================

#[test]
fn upgrade_version_parser_and_deprecation_matrix_coverage() {
    assert_eq!(
        parse_k8s_version("v1.34.2"),
        Some(K8sVersion::new(1, 34, 2))
    );
    assert_eq!(parse_k8s_version("1.35"), Some(K8sVersion::new(1, 35, 0)));
    assert_eq!(
        parse_k8s_version("v1.31.4-eks-123456"),
        Some(K8sVersion::new(1, 31, 4))
    );
    assert_eq!(
        parse_k8s_version("v1.32.0+k3s1"),
        Some(K8sVersion::new(1, 32, 0))
    );
    assert_eq!(parse_k8s_version("not-a-version"), None);

    // Matrix must cover v1.25 through v1.36+ key APIs
    assert!(deprecation_matrix().len() >= 30);
    for (api, kind) in [
        ("policy/v1beta1", "PodSecurityPolicy"),
        ("policy/v1beta1", "PodDisruptionBudget"),
        ("batch/v1beta1", "CronJob"),
        ("networking.k8s.io/v1beta1", "Ingress"),
        ("autoscaling/v2beta2", "HorizontalPodAutoscaler"),
        ("storage.k8s.io/v1beta1", "CSIStorageCapacity"),
        ("discovery.k8s.io/v1beta1", "EndpointSlice"),
        (
            "admissionregistration.k8s.io/v1beta1",
            "ValidatingWebhookConfiguration",
        ),
        ("flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema"),
        ("flowcontrol.apiserver.k8s.io/v1beta3", "FlowSchema"),
        ("resource.k8s.io/v1alpha2", "ResourceClaim"),
        ("resource.k8s.io/v1alpha3", "ResourceSlice"),
        ("resource.k8s.io/v1beta1", "DeviceClass"),
        ("v1", "Endpoints"),
    ] {
        assert!(
            lookup_deprecation_rule(api, kind).is_some(),
            "missing deprecation rule for {api} {kind}"
        );
    }
}

#[test]
fn upgrade_scanner_detects_removed_deprecated_last_applied_skew_and_drain_blockers() {
    let mut snap = empty_snapshot("prod-eks");
    snap.server_version = Some("v1.33.1-eks-abc".to_owned());

    // 1. Live DRA v1beta1 -> Deprecated in v1.35, Removed in v1.36
    let dra_rec = make_record(
        "prod-eks",
        kind_ref("resource.k8s.io", "v1beta1", "ResourceClaim", true),
        Some("ml"),
        "gpu-claim",
        "dra-1",
        "Bound",
        HealthLevel::Healthy,
        None,
    );
    insert_record(&mut snap, dra_rec);

    // 2. Live CronJob on batch/v1, but last-applied-configuration still uses removed batch/v1beta1!
    let mut cj = make_record(
        "prod-eks",
        kind_ref("batch", "v1", "CronJob", true),
        Some("ops"),
        "nightly",
        "cj-1",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    cj.annotations.insert(
        "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
        r#"{"apiVersion":"batch/v1beta1","kind":"CronJob","metadata":{"name":"nightly"}}"#
            .to_owned(),
    );
    insert_record(&mut snap, cj);

    // 3. Nodes: one healthy v1.34 kubelet (within skew for v1.36) and one stale v1.32 kubelet (>2 minor behind v1.36)
    insert_record(
        &mut snap,
        make_record(
            "prod-eks",
            ResourceKindRef::node(),
            None,
            "node-ok",
            "n-1",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({"status":{"nodeInfo":{"kubeletVersion":"v1.34.1"}}})),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "prod-eks",
            ResourceKindRef::node(),
            None,
            "node-stale",
            "n-2",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({"status":{"nodeInfo":{"kubeletVersion":"v1.32.0"}}})),
        ),
    );

    // 4. PDB with disruptionsAllowed == 0
    insert_record(
        &mut snap,
        make_record(
            "prod-eks",
            kind_ref("policy", "v1", "PodDisruptionBudget", true),
            Some("payments"),
            "checkout-pdb",
            "pdb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": { "minAvailable": 2 },
                "status": { "disruptionsAllowed": 0, "expectedPods": 2 }
            })),
        ),
    );

    // 5. Single-replica production Deployment
    insert_record(
        &mut snap,
        make_record(
            "prod-eks",
            ResourceKindRef::deployment(),
            Some("payments"),
            "ledger",
            "dep-1",
            "Running",
            HealthLevel::Healthy,
            Some(json!({"spec": {"replicas": 1}})),
        ),
    );

    // Target v1.35: DRA v1beta1 is Deprecated (not Removed yet)
    let r135 = scan_upgrade_readiness(&snap, "v1.35", NOW_MS);
    assert!(r135.findings.iter().any(|f| {
        f.api_version == "resource.k8s.io/v1beta1" && f.severity == UpgradeSeverity::Deprecated
    }));
    // last-applied batch/v1beta1 is already Removed
    assert!(r135.findings.iter().any(|f| {
        f.api_version == "batch/v1beta1"
            && f.severity == UpgradeSeverity::Removed
            && f.message.contains("last-applied-configuration")
    }));
    // Target v1.35: node-stale v1.32 is 3 minor behind -> SkewWarning
    assert_eq!(r135.kubelet_skew_nodes.len(), 1);
    assert_eq!(r135.kubelet_skew_nodes[0].0, "node-stale");

    // Target v1.36: DRA v1beta1 becomes Removed!
    let r136 = scan_upgrade_readiness(&snap, "1.36", NOW_MS);
    assert!(!r136.ready);
    assert!(r136.findings.iter().any(|f| {
        f.api_version == "resource.k8s.io/v1beta1" && f.severity == UpgradeSeverity::Removed
    }));
    assert!(r136.findings.iter().any(|f| {
        f.severity == UpgradeSeverity::DrainBlocker && f.message.contains("checkout-pdb")
    }));
    assert!(
        r136.findings.iter().any(|f| {
            f.severity == UpgradeSeverity::DrainBlocker && f.message.contains("ledger")
        })
    );

    // Clean cluster is upgrade-ready
    let mut clean = empty_snapshot("clean");
    insert_record(
        &mut clean,
        make_record(
            "clean",
            ResourceKindRef::node(),
            None,
            "node-a",
            "na",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({"status":{"nodeInfo":{"kubeletVersion":"v1.34.0"}}})),
        ),
    );
    insert_record(
        &mut clean,
        make_record(
            "clean",
            ResourceKindRef::deployment(),
            Some("apps"),
            "api",
            "d-ok",
            "Running",
            HealthLevel::Healthy,
            Some(json!({"spec":{"replicas": 3}})),
        ),
    );
    let clean_report = scan_upgrade_readiness(&clean, "v1.35", NOW_MS);
    assert!(clean_report.ready);
    assert!(clean_report.findings.is_empty());
}

// =========================================================================
// 2. Structured X.509 TLS Certificate Inspector (`tls.rs`)
// =========================================================================

#[test]
fn tls_x509_parser_extracts_dn_sans_dates_self_signed_and_chain() {
    // Valid CA-signed cert expiring 2027-06-01 (GeneralizedTime)
    let leaf_der = build_synthetic_x509_der(&SyntheticCertSpec {
        subject_cn: "api.clustivo.dev",
        subject_org: Some("Clustivo Inc"),
        issuer_cn: "LetsEncrypt R10",
        issuer_org: Some("Let's Encrypt"),
        not_before_utc: "250101000000Z",
        not_after_tag: 0x18,
        not_after_str: "20270601000000Z",
        dns_sans: &["api.clustivo.dev", "*.clustivo.dev"],
        ipv4_sans: &[[10, 0, 1, 5]],
        uri_sans: &["spiffe://cluster.local/ns/default/sa/api"],
    });
    let root_der = build_synthetic_x509_der(&SyntheticCertSpec {
        subject_cn: "LetsEncrypt R10",
        subject_org: Some("Let's Encrypt"),
        issuer_cn: "LetsEncrypt R10",
        issuer_org: Some("Let's Encrypt"),
        not_before_utc: "240101000000Z",
        not_after_tag: 0x17,
        not_after_str: "300101000000Z",
        dns_sans: &[],
        ipv4_sans: &[],
        uri_sans: &[],
    });

    let chain_pem = format!("{}{}", wrap_pem(&leaf_der), wrap_pem(&root_der));
    let Ok(parsed) = parse_x509_certificate(chain_pem.as_bytes()) else {
        panic!("expected valid X.509 PEM chain");
    };
    assert_eq!(parsed.subject_cn.as_deref(), Some("api.clustivo.dev"));
    assert_eq!(parsed.subject_org.as_deref(), Some("Clustivo Inc"));
    assert_eq!(parsed.issuer_cn.as_deref(), Some("LetsEncrypt R10"));
    assert_eq!(parsed.issuer_org.as_deref(), Some("Let's Encrypt"));
    assert_eq!(parsed.dns_sans, vec!["api.clustivo.dev", "*.clustivo.dev"]);
    assert_eq!(parsed.ip_sans, vec!["10.0.1.5"]);
    assert_eq!(
        parsed.uri_sans,
        vec!["spiffe://cluster.local/ns/default/sa/api"]
    );
    assert!(!parsed.is_self_signed);
    assert_eq!(parsed.chain_length, 2);
    assert_eq!(parsed.status(NOW_MS, 30), TlsCertStatus::Valid);
    assert!(parsed.days_remaining(NOW_MS) > 365);

    // Self-signed root cert
    let Ok(root_parsed) = parse_x509_certificate(&root_der) else {
        panic!("expected valid DER cert");
    };
    assert!(root_parsed.is_self_signed);
    assert_eq!(root_parsed.serial_hex, "1234ab");
}

#[test]
fn tls_inspector_scans_secrets_and_correlates_cert_manager_crds() {
    let mut snap = empty_snapshot("tls-cluster");

    // 1. Expired TLS Secret (base64-encoded PEM, expired 2025-12-01)
    let expired_der = build_synthetic_x509_der(&SyntheticCertSpec {
        subject_cn: "old.example.com",
        subject_org: None,
        issuer_cn: "Internal CA",
        issuer_org: None,
        not_before_utc: "240101000000Z",
        not_after_tag: 0x17,
        not_after_str: "251201000000Z",
        dns_sans: &["old.example.com"],
        ipv4_sans: &[],
        uri_sans: &[],
    });
    let expired_b64 = encode_base64(wrap_pem(&expired_der).as_bytes());
    insert_record(
        &mut snap,
        make_record(
            "tls-cluster",
            kind_ref("", "v1", "Secret", true),
            Some("web"),
            "expired-tls",
            "sec-exp",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "data": { "tls.crt": expired_b64 }
            })),
        ),
    );

    // 2. Expiring-soon TLS Secret (<30d: expires 2026-01-15) backed by cert-manager Certificate + failing ClusterIssuer
    let soon_der = build_synthetic_x509_der(&SyntheticCertSpec {
        subject_cn: "checkout.example.com",
        subject_org: Some("Acme"),
        issuer_cn: "Acme CA",
        issuer_org: Some("Acme"),
        not_before_utc: "251015000000Z",
        not_after_tag: 0x17,
        not_after_str: "260115000000Z",
        dns_sans: &["checkout.example.com"],
        ipv4_sans: &[],
        uri_sans: &[],
    });
    let soon_b64 = encode_base64(wrap_pem(&soon_der).as_bytes());
    insert_record(
        &mut snap,
        make_record(
            "tls-cluster",
            kind_ref("", "v1", "Secret", true),
            Some("web"),
            "checkout-tls",
            "sec-soon",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "data": { "tls.crt": soon_b64 }
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "tls-cluster",
            kind_ref("cert-manager.io", "v1", "Certificate", true),
            Some("web"),
            "checkout-cert",
            "cm-1",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "secretName": "checkout-tls",
                    "dnsNames": ["checkout.example.com"],
                    "issuerRef": { "kind": "ClusterIssuer", "name": "letsencrypt-prod" }
                },
                "status": {
                    "notBefore": "2025-10-15T00:00:00Z",
                    "notAfter": "2026-01-15T00:00:00Z",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "tls-cluster",
            kind_ref("cert-manager.io", "v1", "ClusterIssuer", false),
            None,
            "letsencrypt-prod",
            "ci-1",
            "NotReady",
            HealthLevel::Error,
            Some(json!({
                "status": {
                    "conditions": [{
                        "type": "Ready",
                        "status": "False",
                        "message": "ACME account registration failed"
                    }]
                }
            })),
        ),
    );

    // 3. Standalone cert-manager Certificate CRD (Secret payload not in snapshot)
    insert_record(
        &mut snap,
        make_record(
            "tls-cluster",
            kind_ref("cert-manager.io", "v1", "Certificate", true),
            Some("api"),
            "api-cert",
            "cm-2",
            "Ready",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "secretName": "api-tls",
                    "commonName": "api.example.com",
                    "dnsNames": ["api.example.com"],
                    "issuerRef": { "kind": "Issuer", "name": "vault-issuer" }
                },
                "status": {
                    "notBefore": "2025-12-01T00:00:00Z",
                    "notAfter": "2026-06-01T00:00:00Z",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            })),
        ),
    );

    let certs = inspect_tls_certs(&snap, None, NOW_MS, 30);
    assert_eq!(certs.len(), 3);
    // Sorted: Expired first, then ExpiringSoon, then Valid
    assert_eq!(certs[0].status, TlsCertStatus::Expired);
    assert_eq!(certs[0].key.name, "expired-tls");
    assert!(certs[0].days_remaining.is_some_and(|d| d < 0));

    assert_eq!(certs[1].status, TlsCertStatus::ExpiringSoon);
    assert_eq!(certs[1].key.name, "checkout-tls");
    assert!(certs[1].is_cert_manager);
    assert!(
        certs[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("letsencrypt-prod") && e.contains("not Ready"))
    );

    assert_eq!(certs[2].status, TlsCertStatus::Valid);
    assert!(certs[2].is_cert_manager);
    assert_eq!(certs[2].subject, "CN=api.example.com");
}

// =========================================================================
// 3. Cloud IAM <-> RBAC Analyzer (`cloud_iam.rs`)
// =========================================================================

#[test]
fn cloud_iam_correlates_irsa_pod_identity_aws_auth_gcp_and_azure() {
    let mut snap = empty_snapshot("hybrid-cloud");

    // ClusterRoleBinding granting cluster-admin to payments/default SA
    insert_record(
        &mut snap,
        make_record(
            "hybrid-cloud",
            kind_ref(
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRoleBinding",
                false,
            ),
            None,
            "risky-admin",
            "crb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "ServiceAccount", "name": "default", "namespace": "payments" }]
            })),
        ),
    );

    // 1. AWS EKS IRSA on default SA with admin role + cluster-admin
    let mut irsa_sa = make_record(
        "hybrid-cloud",
        kind_ref("", "v1", "ServiceAccount", true),
        Some("payments"),
        "default",
        "sa-irsa",
        "Active",
        HealthLevel::Healthy,
        Some(json!({"automountServiceAccountToken": false})),
    );
    irsa_sa.annotations.insert(
        "eks.amazonaws.com/role-arn".to_owned(),
        "arn:aws:iam::123456789012:role/PaymentsAdministratorAccess".to_owned(),
    );
    insert_record(&mut snap, irsa_sa);

    // 2. AWS EKS PodIdentityAssociation CRD
    insert_record(
        &mut snap,
        make_record(
            "hybrid-cloud",
            kind_ref(
                "eks.services.k8s.aws",
                "v1alpha1",
                "PodIdentityAssociation",
                true,
            ),
            Some("orders"),
            "orders-pia",
            "pia-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "namespace": "orders",
                    "serviceAccount": "orders-sa",
                    "roleARN": "arn:aws:iam::123456789012:role/orders-app"
                }
            })),
        ),
    );

    // 3. AWS `kube-system/aws-auth` ConfigMap with system:masters + mapUsers
    insert_record(
        &mut snap,
        make_record(
            "hybrid-cloud",
            kind_ref("", "v1", "ConfigMap", true),
            Some("kube-system"),
            "aws-auth",
            "cm-aws-auth",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "data": {
                    "mapRoles": "- rolearn: arn:aws:iam::123456789012:role/PlatformAdmin\n  username: platform-admin\n  groups:\n    - system:masters\n",
                    "mapUsers": "- userarn: arn:aws:iam::123456789012:user/ci-bot\n  username: ci-bot\n  groups: [\"ci-deployers\"]\n"
                }
            })),
        ),
    );

    // 4. GCP GKE Workload Identity
    let mut gcp_sa = make_record(
        "hybrid-cloud",
        kind_ref("", "v1", "ServiceAccount", true),
        Some("analytics"),
        "bq-writer",
        "sa-gcp",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    gcp_sa.annotations.insert(
        "iam.gke.io/gcp-service-account".to_owned(),
        "bq-writer@my-gcp-project.iam.gserviceaccount.com".to_owned(),
    );
    insert_record(&mut snap, gcp_sa);

    // 5. Azure AKS Workload Identity with pod missing required `azure.workload.identity/use=true` label
    let mut aks_sa = make_record(
        "hybrid-cloud",
        kind_ref("", "v1", "ServiceAccount", true),
        Some("storage"),
        "blob-reader",
        "sa-aks",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    aks_sa.annotations.insert(
        "azure.workload.identity/client-id".to_owned(),
        "12345678-1234-1234-1234-1234567890ab".to_owned(),
    );
    insert_record(&mut snap, aks_sa);
    insert_record(
        &mut snap,
        make_record(
            "hybrid-cloud",
            ResourceKindRef::pod(),
            Some("storage"),
            "blob-pod-0",
            "pod-aks",
            "Running",
            HealthLevel::Healthy,
            Some(json!({"spec":{"serviceAccountName":"blob-reader"}})),
        ),
    );

    let report = analyze_cloud_iam(&snap, NOW_MS);
    assert_eq!(report.bindings.len(), 6);

    let irsa = report
        .bindings
        .iter()
        .find(|b| b.provider == CloudIamProvider::AwsIrsa);
    assert!(irsa.is_some());
    if let Some(b) = irsa {
        assert!(b.has_cluster_admin);
        assert!(b.notes.as_deref().is_some_and(|n| {
            n.contains("default") && n.contains("automountServiceAccountToken=false")
        }));
    }

    let aws_auth_admin = report.bindings.iter().find(|b| {
        b.provider == CloudIamProvider::AwsAuthConfigMap && b.service_account == "platform-admin"
    });
    assert!(aws_auth_admin.is_some_and(|b| b.has_cluster_admin));

    let aks = report
        .bindings
        .iter()
        .find(|b| b.provider == CloudIamProvider::AzureWorkloadIdentity);
    assert!(aks.is_some_and(|b| {
        b.notes
            .as_deref()
            .is_some_and(|n| n.contains("azure.workload.identity/use=true"))
    }));

    let counts = summarize_cloud_iam_by_provider(&report);
    assert_eq!(counts.get("AWS EKS IRSA"), Some(&1));
    assert_eq!(counts.get("AWS EKS Pod Identity"), Some(&1));
    assert_eq!(counts.get("AWS aws-auth"), Some(&2));
    assert_eq!(counts.get("GCP Workload Identity"), Some(&1));
    assert_eq!(counts.get("Azure Workload Identity"), Some(&1));
}

// =========================================================================
// 4. VPA, PR-Ready Rightsizing Patches & PDB Reliability Guardrails
// =========================================================================

#[test]
fn rightsizing_vpa_patch_yaml_and_pdb_reliability_guardrails() {
    let mut snap = empty_snapshot("finops");

    // Deployment (single-replica!) -> ReplicaSet -> Pod
    insert_record(
        &mut snap,
        make_record(
            "finops",
            ResourceKindRef::deployment(),
            Some("checkout"),
            "checkout-api",
            "dep-co",
            "Running",
            HealthLevel::Healthy,
            Some(json!({"spec": {"replicas": 1}})),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "finops",
            kind_ref("apps", "v1", "ReplicaSet", true),
            Some("checkout"),
            "checkout-api-7f9b",
            "rs-co",
            "Running",
            HealthLevel::Healthy,
            Some(json!({
                "metadata": {
                    "ownerReferences": [{ "uid": "dep-co", "kind": "Deployment", "name": "checkout-api" }]
                }
            })),
        ),
    );

    let mut pod = make_record(
        "finops",
        ResourceKindRef::pod(),
        Some("checkout"),
        "checkout-api-7f9b-xyz",
        "pod-co",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "metadata": {
                "ownerReferences": [{ "uid": "rs-co", "kind": "ReplicaSet", "name": "checkout-api-7f9b" }]
            },
            "spec": {
                "containers": [{ "name": "api", "image": "ghcr.io/org/api:1.2.3" }]
            }
        })),
    );
    pod.node_name = Some("worker-1".to_owned());
    pod.labels.insert("app".to_owned(), "checkout".to_owned());
    pod.cpu_request_m = Some(2000);
    pod.mem_request_bytes = Some(2 * 1024 * 1024 * 1024);
    pod.cpu_usage_m = Some(150);
    pod.mem_usage_bytes = Some(256 * 1024 * 1024);
    insert_record(&mut snap, pod.clone());

    // Blocking PDB covering checkout pod
    insert_record(
        &mut snap,
        make_record(
            "finops",
            kind_ref("policy", "v1", "PodDisruptionBudget", true),
            Some("checkout"),
            "checkout-pdb",
            "pdb-co",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": { "minAvailable": 1, "selector": { "matchLabels": { "app": "checkout" } } },
                "status": { "disruptionsAllowed": 0, "expectedPods": 1 }
            })),
        ),
    );

    // VPA recommending 250m CPU / 384Mi memory
    insert_record(
        &mut snap,
        make_record(
            "finops",
            kind_ref("autoscaling.k8s.io", "v1", "VerticalPodAutoscaler", true),
            Some("checkout"),
            "checkout-vpa",
            "vpa-co",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "targetRef": { "apiVersion": "apps/v1", "kind": "Deployment", "name": "checkout-api" },
                    "updatePolicy": { "updateMode": "Off" }
                },
                "status": {
                    "recommendation": {
                        "containerRecommendations": [{
                            "containerName": "api",
                            "lowerBound": { "cpu": "100m", "memory": "256Mi" },
                            "target": { "cpu": "250m", "memory": "384Mi" },
                            "uncappedTarget": { "cpu": "260m", "memory": "400Mi" },
                            "upperBound": { "cpu": "1", "memory": "1Gi" }
                        }]
                    }
                }
            })),
        ),
    );

    let vpas = parse_vpa_recommendations(&snap);
    assert_eq!(vpas.len(), 1);
    assert_eq!(vpas[0].total_target_cpu_m(), Some(250));
    assert_eq!(vpas[0].total_target_mem_bytes(), Some(384 * 1024 * 1024));
    assert_eq!(vpas[0].container_recommendations[0].lower_cpu_m, Some(100));
    assert_eq!(vpas[0].container_recommendations[0].upper_cpu_m, Some(1000));

    let guardrail = assess_workload_reliability(&snap, &pod);
    assert_eq!(guardrail.owner_kind, "Deployment");
    assert_eq!(guardrail.owner_name, "checkout-api");
    assert!(guardrail.single_replica_risk);
    assert!(guardrail.pdb_protected);
    assert!(guardrail.pdb_blocks_disruption);

    let drain_risks = assess_drain_pdb_risks(&snap, "worker-1");
    assert_eq!(drain_risks.len(), 1);
    assert!(drain_risks[0].is_single_replica);
    assert_eq!(drain_risks[0].pdb_name.as_deref(), Some("checkout-pdb"));

    let summary = summarize_reliability_guardrails(&snap);
    assert_eq!(summary.get("single_replica_pods"), Some(&1));
    assert_eq!(summary.get("blocking_pdb_pods"), Some(&1));

    let recs = compute_rightsizing_recommendations(&[&snap], &LocalPricingConfig::default());
    assert_eq!(recs.len(), 1);
    let rec = &recs[0];
    assert_eq!(rec.kind, RightsizingKind::Overprovisioned);
    assert_eq!(rec.vpa_target_cpu_m, Some(250));
    assert_eq!(rec.vpa_target_mem_bytes, Some(384 * 1024 * 1024));
    assert_eq!(rec.suggested_cpu_request_m, 250);
    assert!(rec.single_replica_risk);
    assert!(rec.pdb_protected);
    assert!(rec.estimated_monthly_savings_usd > 0.0);
    let Some(patch) = rec.patch_yaml.as_deref() else {
        panic!("expected strategic-merge patch_yaml");
    };
    assert!(patch.contains("kind: Deployment"));
    assert!(patch.contains("name: checkout-api"));
    assert!(patch.contains("name: api"));
    assert!(patch.contains("cpu: \"250m\""));
    assert!(patch.contains("memory: \"384Mi\""));

    // Standalone Pod patch helper
    let pod_patch = generate_rightsizing_patch_yaml(
        "Pod",
        "solo",
        "default",
        "worker",
        500,
        256 * 1024 * 1024,
        Some(1000),
        Some(512 * 1024 * 1024),
    );
    assert!(pod_patch.contains("kind: Pod"));
    assert!(pod_patch.contains("limits:"));
}

// =========================================================================
// 5. Local Dev Cluster Detector (`local_dev.rs`)
// =========================================================================

#[test]
fn local_dev_detector_recognizes_all_8_distros_and_ignores_cloud() {
    let cases = [
        (
            "k3d-dev",
            "https://0.0.0.0:6443",
            LocalDevClusterKind::K3d,
            "k3d",
        ),
        (
            "kind-local",
            "https://127.0.0.1:41234",
            LocalDevClusterKind::Kind,
            "kind",
        ),
        (
            "minikube",
            "https://192.168.49.2:8443",
            LocalDevClusterKind::Minikube,
            "minikube",
        ),
        (
            "orbstack",
            "https://127.0.0.1:26443",
            LocalDevClusterKind::OrbStack,
            "OrbStack",
        ),
        (
            "colima",
            "https://127.0.0.1:6443",
            LocalDevClusterKind::Colima,
            "Colima",
        ),
        (
            "rancher-desktop",
            "https://127.0.0.1:6443",
            LocalDevClusterKind::Other,
            "Rancher Desktop",
        ),
        (
            "docker-desktop",
            "https://kubernetes.docker.internal:6443",
            LocalDevClusterKind::DockerDesktop,
            "Docker Desktop",
        ),
        (
            "vcluster_team-a_ns_host",
            "https://localhost:8443",
            LocalDevClusterKind::VCluster,
            "vCluster",
        ),
    ];

    for (ctx, url, expected_kind, expected_badge) in cases {
        let entry = ClusterCatalogEntry {
            cluster_id: ClusterId::from(ctx),
            context_name: ctx.to_owned(),
            server_url: url.to_owned(),
            ..ClusterCatalogEntry::default()
        };
        let detected = detect_local_dev_cluster(&entry, None);
        assert!(detected.is_some(), "failed to detect {ctx}");
        if let Some(info) = detected {
            assert_eq!(info.kind, expected_kind, "wrong kind for {ctx}");
            assert_eq!(info.badge_label, expected_badge, "wrong badge for {ctx}");
        }
    }

    // Detection via node labels/kubelet even with renamed context
    let mut orb_labels = BTreeMap::new();
    orb_labels.insert("orbstack.dev/machine".to_owned(), "k8s".to_owned());
    let from_labels = detect_local_dev_from_signals(
        &ClusterId::from("my-dev"),
        "my-dev",
        "https://127.0.0.1:6443",
        &["my-node"],
        &[&orb_labels],
        &["v1.33.0+k3s1"],
    );
    assert_eq!(
        from_labels.map(|i| i.kind),
        Some(LocalDevClusterKind::OrbStack)
    );

    // Managed cloud EKS cluster must NOT be flagged as local dev
    let eks = ClusterCatalogEntry {
        cluster_id: ClusterId::from("prod-eks"),
        context_name: "arn:aws:eks:us-east-1:123456789012:cluster/prod".to_owned(),
        server_url: "https://ABCD1234.gr7.us-east-1.eks.amazonaws.com".to_owned(),
        ..ClusterCatalogEntry::default()
    };
    assert!(detect_local_dev_cluster(&eks, None).is_none());

    let catalog = vec![
        eks,
        ClusterCatalogEntry {
            cluster_id: ClusterId::from("kind-ci"),
            context_name: "kind-ci".to_owned(),
            server_url: "https://127.0.0.1:50000".to_owned(),
            ..ClusterCatalogEntry::default()
        },
    ];
    let list = detect_local_dev_clusters(&catalog, &BTreeMap::new());
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].kind, LocalDevClusterKind::Kind);
}

// =========================================================================
// 6. Custom Policy Packs & SARIF 2.1.0 Export (`policy.rs`)
// =========================================================================

#[test]
fn policy_pack_evaluates_all_rule_kinds_and_exports_valid_sarif_2_1_0() {
    let mut snap = empty_snapshot("sec-prod");

    let mut bad_deploy = make_record(
        "sec-prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "unsafe-svc",
        "dep-unsafe",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "spec": {
                "replicas": 2,
                "template": {
                    "spec": {
                        "hostNetwork": true,
                        "containers": [{
                            "name": "app",
                            "image": "docker.io/untrusted/app:latest",
                            "securityContext": {
                                "privileged": true,
                                "readOnlyRootFilesystem": false
                            }
                        }]
                    }
                }
            }
        })),
    );
    bad_deploy
        .labels
        .insert("tier".to_owned(), "backend".to_owned());
    insert_record(&mut snap, bad_deploy);

    let pack = PolicyPack {
        id: "corp-guardrails".to_owned(),
        name: "Corp Guardrails".to_owned(),
        version: "1.0.0".to_owned(),
        enabled: true,
        rules: vec![
            PolicyRule {
                id: "CORP-001".to_owned(),
                name: "Require owner label".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::RequireLabel,
                target_kinds: vec!["Deployment".to_owned()],
                param: "owner".to_owned(),
                remediation: "Add metadata.labels.owner".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-002".to_owned(),
                name: "Allowed registries".to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::AllowedRegistryPrefix,
                target_kinds: vec!["Deployment".to_owned()],
                param: "ghcr.io/corp/,gcr.io/corp/".to_owned(),
                remediation: "Mirror image into ghcr.io/corp/".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-003".to_owned(),
                name: "Deny privileged".to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::DenyPrivileged,
                target_kinds: vec!["Deployment".to_owned()],
                remediation: "Disable privileged".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-004".to_owned(),
                name: "Require resource limits".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::RequireResourceLimits,
                target_kinds: vec!["Deployment".to_owned()],
                param: "with_requests".to_owned(),
                remediation: "Set requests and limits".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-005".to_owned(),
                name: "Require RO rootfs".to_owned(),
                severity: SanitizerSeverity::Warn,
                kind: PolicyRuleKind::RequireReadOnlyRootFs,
                target_kinds: vec!["Deployment".to_owned()],
                remediation: "Set readOnlyRootFilesystem: true".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-006".to_owned(),
                name: "Deny host namespaces".to_owned(),
                severity: SanitizerSeverity::Error,
                kind: PolicyRuleKind::DenyHostNamespace,
                target_kinds: vec!["Deployment".to_owned()],
                remediation: "Remove hostNetwork".to_owned(),
                ..PolicyRule::default()
            },
            PolicyRule {
                id: "CORP-007".to_owned(),
                name: "Require 3 replicas in prod".to_owned(),
                severity: SanitizerSeverity::Info,
                kind: PolicyRuleKind::CustomJsonPathEquals,
                target_kinds: vec!["Deployment".to_owned()],
                param: "$.spec.replicas=3".to_owned(),
                remediation: "Scale to 3 replicas".to_owned(),
                ..PolicyRule::default()
            },
        ],
    };

    let policy_report = evaluate_policy_pack(&snap, &pack, NOW_MS);
    assert_eq!(policy_report.checked_resources, 1);
    assert_eq!(policy_report.violations.len(), 7);

    // Platform namespace exclusion works
    let excluded = evaluate_policy_pack_with_options(
        &snap,
        &default_pod_security_policy_pack(),
        &PolicyEvalOptions {
            exclude_namespaces: HashSet::from(["payments".to_owned()]),
            ..PolicyEvalOptions::default()
        },
        NOW_MS,
    );
    assert_eq!(excluded.violations.len(), 0);

    // Combined SARIF 2.1.0 export with Sanitizer + Policy reports
    let sanitizer_report = run_sanitizer(&snap, NOW_MS);
    let sarif = export_sarif_2_1_0(Some(&sanitizer_report), &[&policy_report]);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let Some(runs) = sarif["runs"].as_array() else {
        panic!("expected SARIF runs array");
    };
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["tool"]["driver"]["name"], "Clustivo");
    let Some(rules) = runs[0]["tool"]["driver"]["rules"].as_array() else {
        panic!("expected SARIF rules array");
    };
    let Some(results) = runs[0]["results"].as_array() else {
        panic!("expected SARIF results array");
    };
    assert!(rules.len() >= 7);
    assert_eq!(
        results.len(),
        sanitizer_report.findings.len() + policy_report.violations.len()
    );
    assert!(results.iter().any(|r| {
        r["ruleId"] == "CORP-002"
            && r["level"] == "error"
            && r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == "k8s://sec-prod/payments/Deployment/unsafe-svc"
    }));

    let sarif_str = export_sarif_2_1_0_string(Some(&sanitizer_report), &[&policy_report]);
    assert!(sarif_str.contains("\"version\": \"2.1.0\""));
}

// =========================================================================
// 7. 36 Built-In YAML Templates Catalog (`templates.rs`)
// =========================================================================

#[test]
fn yaml_templates_catalog_has_36_templates_across_6_groups_with_dimming() {
    let all = builtin_yaml_templates();
    assert_eq!(all.len(), BUILTIN_TEMPLATE_COUNT);
    assert_eq!(all.len(), 36);

    let mut ids = HashSet::new();
    let mut per_cat: BTreeMap<String, usize> = BTreeMap::new();
    for t in &all {
        assert!(ids.insert(t.id.clone()), "duplicate template id {}", t.id);
        assert!(
            t.yaml.contains(&format!("apiVersion: {}", t.api_version)),
            "template {} yaml missing matching apiVersion {}",
            t.id,
            t.api_version
        );
        assert!(
            t.yaml.contains(&format!("kind: {}", t.kind)),
            "template {} yaml missing matching kind {}",
            t.id,
            t.kind
        );
        assert!(t.supported_in_cluster);
        *per_cat.entry(format!("{:?}", t.category)).or_insert(0) += 1;
    }

    assert_eq!(per_cat.len(), 6);
    for cat in [
        YamlTemplateCategory::Workloads,
        YamlTemplateCategory::Networking,
        YamlTemplateCategory::ConfigAndSecrets,
        YamlTemplateCategory::Storage,
        YamlTemplateCategory::Rbac,
        YamlTemplateCategory::PoliciesAndQuotas,
    ] {
        assert_eq!(
            per_cat.get(&format!("{cat:?}")),
            Some(&6),
            "expected 6 templates in {cat:?}"
        );
    }

    // Cluster-aware dimming: cluster serving only core Pod + apps/v1 Deployment dims Gateway/VPA/Certificate
    let discovered = vec![ResourceKindRef::pod(), ResourceKindRef::deployment()];
    let filtered = list_yaml_templates(Some(&discovered));
    assert!(
        filtered
            .iter()
            .find(|t| t.id == "workload-deployment")
            .is_some_and(|t| t.supported_in_cluster)
    );
    assert!(
        filtered
            .iter()
            .find(|t| t.id == "net-gateway")
            .is_some_and(|t| !t.supported_in_cluster)
    );
    assert!(
        filtered
            .iter()
            .find(|t| t.id == "policy-vpa")
            .is_some_and(|t| !t.supported_in_cluster)
    );
}

// =========================================================================
// 8. `:all` Sweep, RFC 9535 JSONPath & Event Burst Histogram (`sweep.rs`)
// =========================================================================

#[test]
fn sweep_all_filters_by_kind_namespace_labels_time_and_truncates() {
    let mut snap = empty_snapshot("c1");
    let mut pod_new = make_record(
        "c1",
        ResourceKindRef::pod(),
        Some("prod"),
        "web-1",
        "p-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod_new.created_at_epoch_ms = NOW_MS - 300_000; // 5m ago
    pod_new.labels.insert("app".to_owned(), "web".to_owned());
    pod_new.labels.insert("env".to_owned(), "prod".to_owned());

    let mut pod_old = make_record(
        "c1",
        ResourceKindRef::pod(),
        Some("prod"),
        "web-old",
        "p-2",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod_old.created_at_epoch_ms = NOW_MS - 10_000_000; // >2h ago
    pod_old.labels.insert("app".to_owned(), "web".to_owned());

    let mut svc = make_record(
        "c1",
        ResourceKindRef::service(),
        Some("prod"),
        "web-svc",
        "s-1",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    svc.created_at_epoch_ms = NOW_MS - 120_000;
    svc.labels.insert("app".to_owned(), "web".to_owned());

    insert_record(&mut snap, pod_new);
    insert_record(&mut snap, pod_old);
    insert_record(&mut snap, svc);

    assert!(matches_label_selector_str(
        "app=web,env!=dev,!canary",
        &BTreeMap::from([
            ("app".to_owned(), "web".to_owned()),
            ("env".to_owned(), "prod".to_owned()),
        ])
    ));

    let res = sweep_all_resources(
        &[&snap],
        &SweepAllFilter {
            cluster_ids: vec![ClusterId::from("c1")],
            namespace: Some("prod".to_owned()),
            exclude_kinds: vec!["svc".to_owned()], // exclude by short name!
            label_selector: Some("app=web".to_owned()),
            since_seconds: Some(900), // last 15m
        },
        NOW_MS,
        100,
    );
    assert_eq!(res.records.len(), 1);
    assert_eq!(res.records[0].key.name, "web-1");
    assert_eq!(res.scanned_kinds, 2);
    assert!(!res.truncated);
}

#[test]
fn jsonpath_rfc9535_eval_projection_and_exports() {
    let mut pod = make_record(
        "c1",
        ResourceKindRef::pod(),
        Some("apps"),
        "checkout-0",
        "p-1",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "spec": {
                "containers": [
                    { "name": "api", "image": "ghcr.io/org/api:1.0", "ports": [{ "containerPort": 8080 }] },
                    { "name": "envoy", "image": "envoyproxy/envoy:v1.31", "ports": [{ "containerPort": 15001 }] }
                ]
            }
        })),
    );
    pod.labels
        .insert("app.kubernetes.io/name".to_owned(), "checkout".to_owned());

    // Quoted bracket key for dotted/slashed K8s label
    let Ok(lbl_res) = run_jsonpath_query(&[&pod], "$.metadata.labels['app.kubernetes.io/name']")
    else {
        panic!("expected valid quoted bracket JSONPath");
    };
    assert_eq!(lbl_res.matched_count, 1);
    assert_eq!(lbl_res.rows[0].values, vec!["checkout"]);

    // Filter predicate + child projection
    let Ok(filter_res) = run_jsonpath_query(&[&pod], "$.spec.containers[?@.name == 'envoy'].image")
    else {
        panic!("expected valid filter JSONPath");
    };
    assert_eq!(filter_res.rows[0].values, vec!["envoyproxy/envoy:v1.31"]);

    // Negative index & recursive descent
    let sample = json!({
        "items": [
            { "id": 1, "port": 80 },
            { "id": 2, "port": 443 },
            { "id": 3, "port": 8443 }
        ]
    });
    assert_eq!(
        eval_jsonpath(&sample, "$.items[-1].id"),
        Ok(vec![&json!(3)])
    );
    assert_eq!(
        eval_jsonpath(&sample, "$..port"),
        Ok(vec![&json!(80), &json!(443), &json!(8443)])
    );
    assert_eq!(
        eval_jsonpath(&sample, "$.items[?@.port >= 443 && @.id < 3].id"),
        Ok(vec![&json!(2)])
    );
    assert_eq!(
        eval_jsonpath(&sample, "$.items[0:2].id"),
        Ok(vec![&json!(1), &json!(2)])
    );
    assert!(eval_jsonpath(&sample, "invalid[path").is_err());

    // CSV & JSON export
    let csv = export_jsonpath_csv(&filter_res);
    assert!(csv.contains("cluster,namespace,kind,name,value"));
    assert!(csv.contains("c1,apps,Pod,checkout-0,envoyproxy/envoy:v1.31"));
    let json_out = export_jsonpath_json(&filter_res);
    assert!(json_out.contains("envoyproxy/envoy:v1.31"));
}

#[test]
fn event_burst_histogram_buckets_and_detects_spikes() {
    let mut snap = empty_snapshot("ev-c");
    // 10-minute window, 10 buckets of 60s each; put 12 Warning events in the last bucket -> burst!
    for i in 0..12 {
        let mut ev = make_record(
            "ev-c",
            kind_ref("", "v1", "Event", true),
            Some("prod"),
            &format!("ev-warn-{i}"),
            &format!("e-{i}"),
            "Warning",
            HealthLevel::Warning,
            Some(json!({
                "type": "Warning",
                "reason": "BackOff",
                "count": 1
            })),
        );
        ev.created_at_epoch_ms = NOW_MS - 15_000;
        insert_record(&mut snap, ev);
    }
    let mut norm = make_record(
        "ev-c",
        kind_ref("", "v1", "Event", true),
        Some("prod"),
        "ev-norm-1",
        "en-1",
        "Normal",
        HealthLevel::Healthy,
        Some(json!({ "type": "Normal", "reason": "Scheduled", "count": 1 })),
    );
    norm.created_at_epoch_ms = NOW_MS - 300_000;
    insert_record(&mut snap, norm);

    let hist = compute_event_burst_histogram(&snap, Some("prod"), false, 600_000, 10, NOW_MS);
    assert_eq!(hist.buckets.len(), 10);
    assert_eq!(hist.total_warning, 12);
    assert_eq!(hist.total_normal, 1);
    assert!(hist.burst_detected);
    assert_eq!(hist.peak_bucket_index, Some(9));
    assert_eq!(hist.buckets[9].top_reasons[0], ("BackOff".to_owned(), 12));

    let warn_only = compute_event_burst_histogram(&snap, Some("prod"), true, 600_000, 10, NOW_MS);
    assert_eq!(warn_only.total_normal, 0);
    assert_eq!(warn_only.total_warning, 12);
    assert!(event_histogram_to_json(&warn_only)["burst_detected"] == true);
}

// =========================================================================
// 9. Pod/Node Tile Heatmap (`heatmap.rs`)
// =========================================================================

#[test]
fn pod_and_node_heatmap_grouping_and_coloring() {
    let mut snap = empty_snapshot("hm");

    let mut node_a = make_record(
        "hm",
        ResourceKindRef::node(),
        None,
        "node-a",
        "n-a",
        "Ready",
        HealthLevel::Healthy,
        Some(json!({"status":{"allocatable":{"cpu":"4","memory":"8Gi","pods":"110"}}})),
    );
    node_a.labels.insert(
        "topology.kubernetes.io/zone".to_owned(),
        "us-east-1a".to_owned(),
    );
    node_a.cpu_usage_m = Some(3800); // 95% -> Critical
    insert_record(&mut snap, node_a);

    let mut pod_hot = make_record(
        "hm",
        ResourceKindRef::pod(),
        Some("checkout"),
        "api-hot",
        "p-hot",
        "CrashLoopBackOff",
        HealthLevel::Error,
        None,
    );
    pod_hot.node_name = Some("node-a".to_owned());
    pod_hot.restarts = Some(9);
    pod_hot.cpu_limit_m = Some(1000);
    pod_hot.cpu_usage_m = Some(950);
    pod_hot
        .labels
        .insert("team".to_owned(), "payments".to_owned());

    let mut pod_ok = make_record(
        "hm",
        ResourceKindRef::pod(),
        Some("checkout"),
        "api-ok",
        "p-ok",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod_ok.node_name = Some("node-a".to_owned());
    pod_ok.restarts = Some(0);
    pod_ok.cpu_limit_m = Some(1000);
    pod_ok.cpu_usage_m = Some(150);
    pod_ok
        .labels
        .insert("team".to_owned(), "payments".to_owned());

    insert_record(&mut snap, pod_hot);
    insert_record(&mut snap, pod_ok);

    // Group by Zone, color by CpuPercent
    let by_zone = build_pod_heatmap(
        &snap,
        HeatmapGroupBy::Zone,
        HeatmapColorBy::CpuPercent,
        None,
    );
    assert_eq!(by_zone.total_tiles, 2);
    assert_eq!(by_zone.groups[0].group_key, "us-east-1a");
    assert_eq!(by_zone.groups[0].critical_count, 1);
    assert_eq!(by_zone.groups[0].healthy_count, 1);
    // Hottest tile sorted first
    assert_eq!(by_zone.groups[0].tiles[0].name, "api-hot");
    assert_eq!(
        by_zone.groups[0].tiles[0].severity,
        HeatmapSeverity::Critical
    );

    // Group by Label, color by Restarts
    let by_label = build_pod_heatmap(
        &snap,
        HeatmapGroupBy::Label("team".to_owned()),
        HeatmapColorBy::Restarts,
        Some("checkout"),
    );
    assert_eq!(by_label.groups[0].group_key, "payments");
    assert_eq!(by_label.groups[0].tiles[0].restarts, 9);

    // Node heatmap
    let node_hm = build_node_heatmap(&snap, HeatmapGroupBy::Zone, HeatmapColorBy::CpuPercent);
    assert_eq!(node_hm.total_tiles, 1);
    assert_eq!(
        node_hm.groups[0].tiles[0].severity,
        HeatmapSeverity::Critical
    );
}

// =========================================================================
// 10. Cluster Config Snapshot Structural Diff (`snapshot_diff.rs`)
// =========================================================================

#[test]
fn snapshot_diff_strips_volatiles_redacts_secrets_and_detects_drift() {
    let mut left = empty_snapshot("prod");
    let mut right = empty_snapshot("prod");

    // 1. Unchanged Deployment except volatile fields (resourceVersion, uid, status, revision annotation)
    let mut dep_l = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("app"),
        "web",
        "uid-old",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "metadata": { "generation": 1, "managedFields": [{"manager": "kubectl"}] },
            "spec": { "replicas": 3 },
            "status": { "readyReplicas": 3 }
        })),
    );
    dep_l.resource_version = "100".to_owned();
    dep_l.annotations.insert(
        "deployment.kubernetes.io/revision".to_owned(),
        "4".to_owned(),
    );

    let mut dep_r = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("app"),
        "web",
        "uid-new",
        "Progressing",
        HealthLevel::Warning,
        Some(json!({
            "metadata": { "generation": 2, "managedFields": [{"manager": "argocd"}] },
            "spec": { "replicas": 3 },
            "status": { "readyReplicas": 2 }
        })),
    );
    dep_r.resource_version = "205".to_owned();
    dep_r.annotations.insert(
        "deployment.kubernetes.io/revision".to_owned(),
        "5".to_owned(),
    );

    insert_record(&mut left, dep_l);
    insert_record(&mut right, dep_r);

    // 2. Modified ConfigMap
    insert_record(
        &mut left,
        make_record(
            "prod",
            kind_ref("", "v1", "ConfigMap", true),
            Some("app"),
            "cfg",
            "cm-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "data": { "LOG_LEVEL": "info" } })),
        ),
    );
    insert_record(
        &mut right,
        make_record(
            "prod",
            kind_ref("", "v1", "ConfigMap", true),
            Some("app"),
            "cfg",
            "cm-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "data": { "LOG_LEVEL": "debug" } })),
        ),
    );

    // 3. Removed Service & Added Secret (redacted payload!)
    insert_record(
        &mut left,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("app"),
            "old-svc",
            "svc-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "spec": { "type": "ClusterIP" } })),
        ),
    );
    insert_record(
        &mut right,
        make_record(
            "prod",
            kind_ref("", "v1", "Secret", true),
            Some("app"),
            "new-secret",
            "sec-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "data": { "TOKEN": "c3VwZXItc2VjcmV0" } })),
        ),
    );

    let diff = diff_cluster_snapshots(
        ConfigSnapshotMeta {
            id: "snap-1".to_owned(),
            cluster_id: ClusterId::from("prod"),
            label: "before".to_owned(),
            resource_count: 3,
            created_at_epoch_ms: NOW_MS - DAY_MS,
        },
        &left,
        ConfigSnapshotMeta {
            id: "snap-2".to_owned(),
            cluster_id: ClusterId::from("prod"),
            label: "after".to_owned(),
            resource_count: 3,
            created_at_epoch_ms: NOW_MS,
        },
        &right,
    );

    // Deployment 'web' must NOT appear because only volatile fields changed!
    assert_eq!(diff.entries.len(), 3);
    assert!(diff.entries.iter().any(|e| {
        e.object_ref == "ConfigMap/app/cfg"
            && e.change == SnapshotChangeKind::Modified
            && e.left_yaml.as_deref().is_some_and(|y| y.contains("info"))
            && e.right_yaml.as_deref().is_some_and(|y| y.contains("debug"))
    }));
    assert!(diff.entries.iter().any(|e| {
        e.object_ref == "Service/app/old-svc" && e.change == SnapshotChangeKind::Removed
    }));
    let added_secret = diff
        .entries
        .iter()
        .find(|e| e.object_ref == "Secret/app/new-secret");
    assert!(added_secret.is_some());
    if let Some(sec) = added_secret {
        assert_eq!(sec.change, SnapshotChangeKind::Added);
        let Some(yaml) = sec.right_yaml.as_deref() else {
            panic!("expected right_yaml for added Secret");
        };
        assert!(yaml.contains("<redacted>"));
        assert!(!yaml.contains("c3VwZXItc2VjcmV0"));
    }

    // Direct strip_volatile_json + render_canonical_yaml determinism check
    let stripped = strip_volatile_json(
        &json!({
            "kind": "ConfigMap",
            "metadata": { "name": "a", "uid": "123", "resourceVersion": "9" },
            "status": { "phase": "Active" },
            "data": { "z": "1", "a": "2" }
        }),
        false,
    );
    let yaml = render_canonical_yaml(&stripped);
    assert!(!yaml.contains("resourceVersion"));
    assert!(!yaml.contains("status"));
    assert!(
        yaml.find("a:")
            .is_some_and(|ai| yaml.find("z:").is_some_and(|zi| ai < zi))
    );
}

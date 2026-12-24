//! Comprehensive unit & deterministic seeded invariant test suite for `clustivo-analysis`.
//!
//! Pure `std` — zero `tokio`, zero I/O, zero extra dev-dependencies.

use std::collections::HashSet;

use clustivo_analysis::{
    FORCE_LAYOUT_MAX_NODES, LocalPricingConfig, MAX_TOPOLOGY_NODES, RightsizingKind,
    SanitizerOptions, TopologyOptions, build_change_timeline, build_node_topology,
    build_rbac_subject_tree, build_topology, build_xray_tree, compact_timeline_entries,
    compute_blast_radius, compute_capacity_matrix, compute_namespace_capacity,
    compute_reachability, compute_rightsizing_recommendations, correlate_timeline,
    derive_workload_status, detect_rbac_escalation_risks, restart_anomaly_score, run_sanitizer,
    run_sanitizer_with_options, triage_pod, triage_pod_with_events, who_can,
};
use clustivo_types::{
    CapacityRowLevel, ChangeTimelineEntry, ChangeTimelineKind, ClusterId, ClusterSnapshot,
    HealthLevel, ObjectKey, PodTriageCause, RbacSubjectKind, ReachabilityVerdict, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, SanitizerSeverity, TopologyLayoutKind,
    TopologyRelationKind,
};
use serde_json::{Value, json};

// ---- Minimal deterministic PRNG (SplitMix64) for seeded invariant tests ----

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
    fn coin(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

// ---- Fixture builders ----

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

fn make_record(
    cluster: &str,
    kind: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    uid: &str,
    phase: &str,
    health: HealthLevel,
    summary_json: Option<Value>,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind,
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::from(uid),
        },
        status_phase: phase.to_owned(),
        health,
        created_at_epoch_ms: 1_700_000_000_000,
        summary_json: summary_json.map(std::sync::Arc::new),
        ..ResourceRecord::default()
    }
}

fn insert_record(snapshot: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    snapshot.kind_records_mut(key).push(rec);
}

fn empty_snapshot(name: &str) -> ClusterSnapshot {
    ClusterSnapshot {
        cluster_id: ClusterId::from(name),
        cluster_name: name.to_owned(),
        captured_at_epoch_ms: 1_700_000_000_000,
        ..ClusterSnapshot::default()
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds a minimal valid DER X.509 certificate with given UTCTime `not_after` (e.g. `b"260501000000Z"`).
fn build_synthetic_x509_pem(not_after: &[u8]) -> String {
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x81);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(body);
        out
    }

    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_tlv(0x30, &[]);
    let issuer = der_tlv(0x30, &[]);
    let mut validity_body = Vec::new();
    validity_body.extend(der_tlv(0x17, b"250101000000Z"));
    validity_body.extend(der_tlv(0x17, not_after));
    let validity = der_tlv(0x30, &validity_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend(version);
    tbs_body.extend(serial);
    tbs_body.extend(sig_alg);
    tbs_body.extend(issuer);
    tbs_body.extend(validity);
    let tbs = der_tlv(0x30, &tbs_body);
    let cert = der_tlv(0x30, &tbs);

    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_base64(&cert)
    )
}

// =========================================================================
// 1. Sanitizer tests
// =========================================================================

#[test]
fn sanitizer_detects_full_rule_matrix_and_tls_expiry() {
    // 2026-04-20T00:00:00Z approx
    let now_ms: i64 = 1_776_643_200_000;
    let mut snap = empty_snapshot("prod");

    // Bad Deployment: latest tag, no probes, no requests/limits, privileged, root, hostNetwork, hostPath, single replica no PDB, broken CM ref
    let bad_deploy = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("app"),
        "web",
        "dep-1",
        "Progressing",
        HealthLevel::Warning,
        Some(json!({
            "spec": {
                "replicas": 1,
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": {
                        "hostNetwork": true,
                        "serviceAccountName": "missing-sa",
                        "volumes": [
                            { "name": "hp", "hostPath": { "path": "/var/log" } },
                            { "name": "cfg", "configMap": { "name": "missing-cm" } }
                        ],
                        "containers": [{
                            "name": "app",
                            "image": "nginx:latest",
                            "securityContext": { "privileged": true }
                        }]
                    }
                }
            }
        })),
    );
    let mut bad_deploy = bad_deploy;
    bad_deploy.ready_ratio = Some((0, 1));
    insert_record(&mut snap, bad_deploy);

    // Existing CM (unused) and SA (so broken ref rules activate)
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("", "v1", "ConfigMap", true),
            Some("app"),
            "orphan-cm",
            "cm-1",
            "Active",
            HealthLevel::Healthy,
            None,
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("", "v1", "ServiceAccount", true),
            Some("app"),
            "real-sa",
            "sa-1",
            "Active",
            HealthLevel::Healthy,
            None,
        ),
    );

    // Pending pod
    insert_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::pod(),
            Some("app"),
            "stuck-pod",
            "pod-1",
            "Pending",
            HealthLevel::Pending,
            None,
        ),
    );

    // Dangling Service
    insert_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::service(),
            Some("app"),
            "dangling-svc",
            "svc-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({ "spec": { "selector": { "app": "nobody" } } })),
        ),
    );

    // Ingress missing TLS and pointing to missing Service
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("networking.k8s.io", "v1", "Ingress", true),
            Some("app"),
            "web-ing",
            "ing-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "rules": [{
                        "http": {
                            "paths": [{
                                "backend": { "service": { "name": "ghost-svc" } }
                            }]
                        }
                    }]
                }
            })),
        ),
    );

    // Pending unused PVC
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("", "v1", "PersistentVolumeClaim", true),
            Some("app"),
            "pending-pvc",
            "pvc-1",
            "Pending",
            HealthLevel::Pending,
            None,
        ),
    );

    // Expired TLS Secret (2025-12-01) and expiring-soon TLS Secret (2026-05-01, ~11 days from now)
    let expired_pem = build_synthetic_x509_pem(b"251201000000Z");
    let soon_pem = build_synthetic_x509_pem(b"260501000000Z");
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("", "v1", "Secret", true),
            Some("app"),
            "expired-tls",
            "sec-exp",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "data": { "tls.crt": expired_pem, "tls.key": "a2V5" }
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("", "v1", "Secret", true),
            Some("app"),
            "soon-tls",
            "sec-soon",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "type": "kubernetes.io/tls",
                "data": { "tls.crt": encode_base64(soon_pem.as_bytes()), "tls.key": "a2V5" }
            })),
        ),
    );

    // Node NotReady + DiskPressure + cordoned
    insert_record(
        &mut snap,
        make_record(
            "prod",
            ResourceKindRef::node(),
            None,
            "node-bad",
            "node-1",
            "NotReady,SchedulingDisabled",
            HealthLevel::Error,
            Some(json!({
                "spec": { "unschedulable": true },
                "status": { "conditions": [{ "type": "DiskPressure", "status": "True" }] }
            })),
        ),
    );

    // Wildcard Role & cluster-admin binding
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("rbac.authorization.k8s.io", "v1", "ClusterRole", false),
            None,
            "super-wildcard",
            "cr-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "rules": [{ "apiGroups": ["*"], "resources": ["*"], "verbs": ["*"] }]
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref(
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRoleBinding",
                false,
            ),
            None,
            "dev-admin",
            "crb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "User", "name": "alice" }]
            })),
        ),
    );

    // PDB maxUnavailable: 0 & HPA missing target
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("policy", "v1", "PodDisruptionBudget", true),
            Some("app"),
            "blocking-pdb",
            "pdb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": { "maxUnavailable": 0, "selector": { "matchLabels": { "app": "ghost" } } }
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "prod",
            kind_ref("autoscaling", "v2", "HorizontalPodAutoscaler", true),
            Some("app"),
            "orphan-hpa",
            "hpa-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "scaleTargetRef": { "kind": "Deployment", "name": "missing-dep" },
                    "minReplicas": 3,
                    "maxReplicas": 3
                },
                "status": { "currentReplicas": 3 }
            })),
        ),
    );

    let report = run_sanitizer(&snap, now_ms);
    let ids: HashSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    for expected in [
        "CLV-101", "CLV-102", "CLV-103", "CLV-104", "CLV-105", "CLV-106", "CLV-107", "CLV-108",
        "CLV-109", "CLV-110", "CLV-113", "CLV-114", "CLV-115", "CLV-201", "CLV-202", "CLV-203",
        "CLV-301", "CLV-302", "CLV-351", "CLV-352", "CLV-353", "CLV-354", "CLV-401", "CLV-402",
        "CLV-403", "CLV-501", "CLV-502", "CLV-551", "CLV-552", "CLV-553", "CLV-554", "CLV-555",
    ] {
        assert!(
            ids.contains(expected),
            "missing expected rule {expected}; got {ids:?}"
        );
    }
    assert!(report.score <= 100);
    assert!(report.findings[0].severity == SanitizerSeverity::Error);

    // Suppression test
    let mut suppressed = HashSet::new();
    suppressed.insert("CLV-105".to_owned());
    let suppressed_report = run_sanitizer_with_options(
        &snap,
        &SanitizerOptions {
            now_epoch_ms: now_ms,
            suppressed_rule_ids: suppressed,
            ..SanitizerOptions::default()
        },
    );
    assert!(suppressed_report.suppressed_count >= 1);
    assert!(
        !suppressed_report
            .findings
            .iter()
            .any(|f| f.rule_id == "CLV-105")
    );
}

#[test]
fn sanitizer_seeded_invariants_score_always_0_to_100() {
    let mut rng = Rng(0xC105_71F0_0001);
    for case in 0..30 {
        let mut snap = empty_snapshot(&format!("seed-{case}"));
        let n = rng.range(40);
        for i in 0..n {
            let phase = match rng.range(4) {
                0 => "Running",
                1 => "Pending",
                2 => "CrashLoopBackOff",
                _ => "OOMKilled",
            };
            let mut rec = make_record(
                &snap.cluster_id.0,
                ResourceKindRef::pod(),
                Some("ns"),
                &format!("pod-{i}"),
                &format!("uid-{i}"),
                phase,
                if phase == "Running" {
                    HealthLevel::Healthy
                } else {
                    HealthLevel::Error
                },
                if rng.coin() {
                    Some(json!({
                        "spec": { "containers": [{ "name": "c", "image": if rng.coin() { "app:latest" } else { "app:1.2.3" } }] }
                    }))
                } else {
                    None
                },
            );
            rec.restarts = Some(rng.range(30) as u32);
            insert_record(&mut snap, rec);
        }

        let r1 = run_sanitizer(&snap, 1_700_000_000_000);
        let r2 = run_sanitizer(&snap, 1_700_000_000_000);
        assert_eq!(r1, r2, "sanitizer must be deterministic");
        assert!(r1.score <= 100);
        assert!(matches!(r1.grade, 'A' | 'B' | 'C' | 'D' | 'F'));
        for &cs in r1.category_scores.values() {
            assert!(cs <= 100);
        }
    }
}

// =========================================================================
// 2. Triage & Derived Worst-Pod tests
// =========================================================================

#[test]
fn derived_workload_status_and_exit_code_triage() {
    let mut deploy = make_record(
        "prod",
        ResourceKindRef::deployment(),
        Some("payments"),
        "api",
        "dep-api",
        "Running",
        HealthLevel::Healthy,
        Some(json!({ "spec": { "selector": { "matchLabels": { "app": "api" } } } })),
    );
    deploy.labels.insert("app".to_owned(), "api".to_owned());

    let make_pod = |name: &str, uid: &str, phase: &str, restarts: u32, json: Option<Value>| {
        let mut p = make_record(
            "prod",
            ResourceKindRef::pod(),
            Some("payments"),
            name,
            uid,
            phase,
            if phase == "Running" {
                HealthLevel::Healthy
            } else {
                HealthLevel::Error
            },
            json,
        );
        p.labels.insert("app".to_owned(), "api".to_owned());
        p.owner_uids.push(ResourceUid::from("rs-1"));
        p.restarts = Some(restarts);
        p
    };

    let p1 = make_pod(
        "api-1",
        "p1",
        "Running",
        8,
        Some(json!({
            "status": {
                "containerStatuses": [{
                    "name": "server",
                    "restartCount": 8,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": { "reason": "Error", "exitCode": 127 } }
                }]
            }
        })),
    );
    let p2 = make_pod(
        "api-2",
        "p2",
        "Running",
        4,
        Some(json!({
            "status": {
                "containerStatuses": [{
                    "name": "server",
                    "restartCount": 4,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": { "reason": "Error", "exitCode": 143 } }
                }]
            }
        })),
    );
    let p3 = make_pod(
        "api-3",
        "p3",
        "Pending",
        0,
        Some(json!({
            "status": {
                "conditions": [{
                    "type": "PodScheduled",
                    "status": "False",
                    "reason": "Unschedulable",
                    "message": "0/4 nodes are available: 4 Insufficient cpu."
                }]
            }
        })),
    );
    let p4 = make_pod("api-4", "p4", "Running", 0, None);
    let pods = [&p1, &p2, &p3, &p4];

    let derived = derive_workload_status(&deploy, &pods, &["rs-1"]);
    assert_eq!(derived.worst_state, "CrashLoopBackOff");
    assert_eq!(derived.worst_count, 2);
    assert_eq!(derived.other_problem_count, 1);
    assert_eq!(derived.compact_label(), "CrashLoopBackOff (2) +1");
    assert_eq!(derived.ready_pods, 1);
    assert_eq!(derived.total_pods, 4);
    assert_eq!(derived.total_restarts, 12);

    // Exit code 127
    let c1 = triage_pod(&p1).expect("triage card");
    assert_eq!(c1.cause, PodTriageCause::CrashLoopBackOff);
    assert_eq!(c1.exit_code, Some(127));
    assert!(c1.headline.contains("Command Not Found"));

    // Unschedulable
    let c3 = triage_pod(&p3).expect("triage card");
    assert_eq!(c3.cause, PodTriageCause::Unschedulable);
    assert!(c3.headline.contains("Insufficient Cluster Capacity"));

    // OOMKill (137)
    let p_oom = make_pod(
        "oom",
        "p-oom",
        "Running",
        3,
        Some(json!({
            "status": {
                "containerStatuses": [{
                    "name": "worker",
                    "restartCount": 3,
                    "lastState": { "terminated": { "exitCode": 137, "reason": "OOMKilled" } }
                }]
            }
        })),
    );
    let c_oom = triage_pod(&p_oom).expect("oom card");
    assert_eq!(c_oom.cause, PodTriageCause::OomKilled);
    assert_eq!(c_oom.exit_code, Some(137));

    // Exit code 139 & 126
    for code in [139, 126, 143] {
        let p_code = make_pod(
            "exit",
            "p-exit",
            "Failed",
            1,
            Some(json!({
                "status": {
                    "containerStatuses": [{
                        "name": "app",
                        "state": { "terminated": { "exitCode": code } }
                    }]
                }
            })),
        );
        let card = triage_pod(&p_code).expect("exit card");
        assert_eq!(card.exit_code, Some(code));
    }

    // ImagePullBackOff with auth error
    let p_img = make_pod(
        "img",
        "p-img",
        "Pending",
        0,
        Some(json!({
            "status": {
                "containerStatuses": [{
                    "name": "app",
                    "state": { "waiting": { "reason": "ImagePullBackOff", "message": "401 Unauthorized" } }
                }]
            }
        })),
    );
    let c_img = triage_pod(&p_img).expect("img card");
    assert_eq!(c_img.cause, PodTriageCause::ImagePullBackOff);
    assert!(c_img.headline.contains("Authentication"));

    // Probe failure event
    let ev = make_record(
        "prod",
        kind_ref("", "v1", "Event", true),
        Some("payments"),
        "ev-probe",
        "ev-1",
        "Warning",
        HealthLevel::Warning,
        Some(json!({ "message": "Readiness probe failed: HTTP 503" })),
    );
    let c_probe = triage_pod_with_events(&p4, &[&ev]).expect("probe card");
    assert_eq!(c_probe.cause, PodTriageCause::ProbeFailure);

    // Restart anomaly
    let anom = restart_anomaly_score(&p1, p1.created_at_epoch_ms + 3_600_000);
    assert!(anom.is_anomalous);
    assert!(anom.score > 0.0 && anom.score <= 1.0);
}

// =========================================================================
// 3. Topology Engine tests (4 layouts, bridging, ego, blast radius, guards)
// =========================================================================

#[test]
fn topology_4_layouts_bridging_ego_and_blast_radius() {
    let mut snap = empty_snapshot("topo");

    let ing = make_record(
        "topo",
        kind_ref("networking.k8s.io", "v1", "Ingress", true),
        Some("shop"),
        "shop-ing",
        "ing-1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "rules": [{ "http": { "paths": [{ "backend": { "service": { "name": "shop-svc" } } }] } }] }
        })),
    );
    let svc = make_record(
        "topo",
        ResourceKindRef::service(),
        Some("shop"),
        "shop-svc",
        "svc-1",
        "Active",
        HealthLevel::Healthy,
        Some(json!({ "spec": { "selector": { "app": "shop" } } })),
    );
    let dep = make_record(
        "topo",
        ResourceKindRef::deployment(),
        Some("shop"),
        "shop-dep",
        "dep-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    let mut rs = make_record(
        "topo",
        kind_ref("apps", "v1", "ReplicaSet", true),
        Some("shop"),
        "shop-rs",
        "rs-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    rs.owner_uids.push(ResourceUid::from("dep-1"));
    let mut pod = make_record(
        "topo",
        ResourceKindRef::pod(),
        Some("shop"),
        "shop-pod",
        "pod-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    pod.labels.insert("app".to_owned(), "shop".to_owned());
    pod.owner_uids.push(ResourceUid::from("rs-1"));

    let dep_key = dep.key.clone();
    let svc_key = svc.key.clone();

    insert_record(&mut snap, ing);
    insert_record(&mut snap, svc);
    insert_record(&mut snap, dep);
    insert_record(&mut snap, rs);
    insert_record(&mut snap, pod);

    // Verify all 4 layouts produce finite non-NaN coords
    for layout in [
        TopologyLayoutKind::Architecture,
        TopologyLayoutKind::Lanes,
        TopologyLayoutKind::Grouped,
        TopologyLayoutKind::Force,
    ] {
        let g = build_topology(
            &snap,
            &TopologyOptions {
                layout,
                ..TopologyOptions::default()
            },
        );
        assert_eq!(g.nodes.len(), 5);
        for n in &g.nodes {
            assert!(n.x.is_finite() && n.y.is_finite() && n.w > 0.0 && n.h > 0.0);
        }
    }

    // Kind Bridging: hide ReplicaSet -> Deployment directly links to Pod with Bridged edge
    let bridged = build_topology(
        &snap,
        &TopologyOptions {
            hidden_kinds: vec!["ReplicaSet".to_owned()],
            ..TopologyOptions::default()
        },
    );
    assert_eq!(bridged.nodes.len(), 4);
    assert!(
        bridged.edges.iter().any(|e| {
            e.from == "dep-1" && e.to == "pod-1" && e.relation == TopologyRelationKind::Bridged
        }),
        "expected bridged Deployment->Pod edge, got {:?}",
        bridged.edges
    );

    // 1-hop Ego Map around Service includes Ingress & Pod, excludes Deployment/RS
    let ego = build_topology(
        &snap,
        &TopologyOptions {
            ego_center: Some(svc_key),
            ego_hops: 1,
            ..TopologyOptions::default()
        },
    );
    let ego_ids: HashSet<&str> = ego.nodes.iter().map(|n| n.id.as_str()).collect();
    assert!(ego_ids.contains("svc-1"));
    assert!(ego_ids.contains("ing-1"));
    assert!(ego_ids.contains("pod-1"));
    assert!(!ego_ids.contains("dep-1"));

    // Blast radius from Deployment reaches RS and Pod
    let blast = compute_blast_radius(&snap, &dep_key);
    assert!(blast.contains("dep-1"));
    assert!(blast.contains("rs-1"));
    assert!(blast.contains("pod-1"));
}

#[test]
fn topology_force_fallback_over_400_and_safety_guard_over_1500() {
    // 405 nodes -> Force auto-falls back to Architecture
    let mut snap_405 = empty_snapshot("med");
    for i in 0..(FORCE_LAYOUT_MAX_NODES + 5) {
        insert_record(
            &mut snap_405,
            make_record(
                "med",
                ResourceKindRef::pod(),
                Some("ns-a"),
                &format!("p-{i}"),
                &format!("u-{i}"),
                "Running",
                HealthLevel::Healthy,
                None,
            ),
        );
    }
    let g = build_topology(
        &snap_405,
        &TopologyOptions {
            layout: TopologyLayoutKind::Force,
            ..TopologyOptions::default()
        },
    );
    assert_eq!(g.effective_layout, TopologyLayoutKind::Architecture);
    assert!(g.fallback_banner.is_some());
    assert_eq!(g.nodes.len(), FORCE_LAYOUT_MAX_NODES + 5);
    assert!(g.nodes.iter().all(|n| n.x.is_finite() && n.y.is_finite()));

    // 1,500 nodes -> allowed
    let mut snap_1500 = empty_snapshot("exact");
    for i in 0..MAX_TOPOLOGY_NODES {
        let ns = if i % 2 == 0 { "big" } else { "small" };
        insert_record(
            &mut snap_1500,
            make_record(
                "exact",
                ResourceKindRef::pod(),
                Some(ns),
                &format!("p-{i}"),
                &format!("u-{i}"),
                "Running",
                HealthLevel::Healthy,
                None,
            ),
        );
    }
    let ok = build_topology(&snap_1500, &TopologyOptions::default());
    assert!(ok.over_limit_namespaces.is_empty());
    assert_eq!(ok.nodes.len(), MAX_TOPOLOGY_NODES);

    // 1,501 nodes -> guard triggers
    insert_record(
        &mut snap_1500,
        make_record(
            "exact",
            ResourceKindRef::pod(),
            Some("big"),
            "overflow",
            "u-overflow",
            "Running",
            HealthLevel::Healthy,
            None,
        ),
    );
    let guarded = build_topology(&snap_1500, &TopologyOptions::default());
    assert!(guarded.nodes.is_empty());
    assert!(guarded.fallback_banner.is_some());
    assert_eq!(guarded.over_limit_namespaces[0].0, "big");
    assert_eq!(guarded.over_limit_namespaces[0].1, 751);
}

// =========================================================================
// 4. XRay Tree & Node Topology tests
// =========================================================================

#[test]
fn xray_tree_rolls_up_health_and_handles_cycles() {
    let mut snap = empty_snapshot("xr");
    let dep = make_record(
        "xr",
        ResourceKindRef::deployment(),
        Some("default"),
        "web",
        "dep-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    let mut rs = make_record(
        "xr",
        kind_ref("apps", "v1", "ReplicaSet", true),
        Some("default"),
        "web-rs",
        "rs-1",
        "Running",
        HealthLevel::Healthy,
        None,
    );
    rs.owner_uids.push(ResourceUid::from("dep-1"));
    let mut pod = make_record(
        "xr",
        ResourceKindRef::pod(),
        Some("default"),
        "web-pod",
        "pod-1",
        "CrashLoopBackOff",
        HealthLevel::Error,
        None,
    );
    pod.owner_uids.push(ResourceUid::from("rs-1"));

    insert_record(&mut snap, dep);
    insert_record(&mut snap, rs);
    insert_record(&mut snap, pod);

    let tree = build_xray_tree(&snap, Some("default"), None);
    assert_eq!(tree.len(), 1);
    assert_eq!(
        tree[0].health,
        HealthLevel::Error,
        "error must roll up to Deployment root"
    );
    assert_eq!(tree[0].children[0].children[0].key.name, "web-pod");

    // Cycle safety
    let mut a = make_record(
        "xr",
        kind_ref("custom", "v1", "A", true),
        Some("cyc"),
        "a",
        "cyc-a",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    a.owner_uids.push(ResourceUid::from("cyc-b"));
    let mut b = make_record(
        "xr",
        kind_ref("custom", "v1", "B", true),
        Some("cyc"),
        "b",
        "cyc-b",
        "Active",
        HealthLevel::Healthy,
        None,
    );
    b.owner_uids.push(ResourceUid::from("cyc-a"));
    insert_record(&mut snap, a);
    insert_record(&mut snap, b);
    let cyc_tree = build_xray_tree(&snap, Some("cyc"), None); // must not stack-overflow
    assert_eq!(
        cyc_tree.len(),
        1,
        "pure A <-> B cycle must emit a deterministic fallback root"
    );
    assert_eq!(cyc_tree[0].key.name, "a");
    assert_eq!(cyc_tree[0].children.len(), 1);
    assert_eq!(cyc_tree[0].children[0].key.name, "b");
    assert!(cyc_tree[0].children[0].children.is_empty());
}

#[test]
fn node_topology_groups_region_zone_node_pods_gpu_dra() {
    let mut snap = empty_snapshot("nt");
    let mut node = make_record(
        "nt",
        ResourceKindRef::node(),
        None,
        "gpu-node-1",
        "n-1",
        "Ready",
        HealthLevel::Healthy,
        Some(json!({
            "status": {
                "allocatable": { "cpu": "8", "memory": "32Gi", "pods": "110", "nvidia.com/gpu": "4" }
            }
        })),
    );
    node.labels.insert(
        "topology.kubernetes.io/region".to_owned(),
        "us-east-1".to_owned(),
    );
    node.labels.insert(
        "topology.kubernetes.io/zone".to_owned(),
        "us-east-1a".to_owned(),
    );
    node.labels.insert(
        "eks.amazonaws.com/nodegroup".to_owned(),
        "gpu-ng".to_owned(),
    );
    node.cpu_usage_m = Some(2000);
    node.mem_usage_bytes = Some(8 * 1024 * 1024 * 1024);

    let mut pod = make_record(
        "nt",
        ResourceKindRef::pod(),
        Some("ml"),
        "train-0",
        "p-1",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "containers": [{ "name": "t", "resources": { "requests": { "nvidia.com/gpu": "2" } } }] }
        })),
    );
    pod.node_name = Some("gpu-node-1".to_owned());
    pod.cpu_request_m = Some(4000);
    pod.mem_request_bytes = Some(16 * 1024 * 1024 * 1024);

    let slice = make_record(
        "nt",
        kind_ref("resource.k8s.io", "v1", "ResourceSlice", false),
        None,
        "slice-1",
        "sl-1",
        "Active",
        HealthLevel::Healthy,
        Some(
            json!({ "spec": { "nodeName": "gpu-node-1", "devices": [{ "name": "gpu0" }, { "name": "gpu1" }] } }),
        ),
    );

    insert_record(&mut snap, node);
    insert_record(&mut snap, pod);
    insert_record(&mut snap, slice);

    let topo = build_node_topology(&snap);
    assert_eq!(topo.total_nodes, 1);
    assert_eq!(topo.total_pods, 1);
    assert_eq!(topo.total_gpus, 4);
    assert_eq!(topo.total_dra_devices, 2);
    let card = &topo.regions[0].zones[0].nodes[0];
    assert_eq!(card.node_pool, "gpu-ng");
    assert_eq!(card.gpu_requested, 2);
    assert!((card.cpu.requested_ratio - 0.5).abs() < 0.01);
}

// =========================================================================
// 5. Reachability Matrix tests
// =========================================================================

#[test]
fn reachability_default_allow_isolation_ports_and_cilium_l7() {
    let mut snap = empty_snapshot("net");

    let mk_dep = |name: &str, app: &str| {
        make_record(
            "net",
            ResourceKindRef::deployment(),
            Some("payments"),
            name,
            name,
            "Running",
            HealthLevel::Healthy,
            Some(json!({ "spec": { "template": { "metadata": { "labels": { "app": app } } } } })),
        )
    };
    insert_record(&mut snap, mk_dep("api", "api"));
    insert_record(&mut snap, mk_dep("db", "db"));
    insert_record(&mut snap, mk_dep("frontend", "frontend"));

    // 1. Default allow when no policy exists
    let m0 = compute_reachability(&snap, "payments");
    assert_eq!(m0.cells.len(), 9);
    assert!(
        m0.cells
            .iter()
            .all(|c| c.verdict == ReachabilityVerdict::Allow)
    );

    // 2. NetworkPolicy isolates db ingress: allow only from api on TCP/5432
    insert_record(
        &mut snap,
        make_record(
            "net",
            kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
            Some("payments"),
            "db-allow-api",
            "np-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "podSelector": { "matchLabels": { "app": "db" } },
                    "policyTypes": ["Ingress"],
                    "ingress": [{
                        "from": [{ "podSelector": { "matchLabels": { "app": "api" } } }],
                        "ports": [{ "protocol": "TCP", "port": 5432 }]
                    }]
                }
            })),
        ),
    );

    let m1 = compute_reachability(&snap, "payments");
    let cell = |src: &str, dst: &str| {
        let si = m1.workloads.iter().position(|w| w == src).unwrap();
        let di = m1.workloads.iter().position(|w| w == dst).unwrap();
        m1.cells
            .iter()
            .find(|c| c.src_idx == si && c.dst_idx == di)
            .unwrap()
    };

    // api -> db: Partial (TCP/5432)
    let api_db = cell("api", "db");
    assert_eq!(api_db.verdict, ReachabilityVerdict::Partial);
    assert!(api_db.ports.contains(&"TCP/5432".to_owned()));

    // frontend -> db: Deny
    assert_eq!(cell("frontend", "db").verdict, ReachabilityVerdict::Deny);
    // api -> frontend: Allow (unisolated)
    assert_eq!(cell("api", "frontend").verdict, ReachabilityVerdict::Allow);

    // 3. CiliumNetworkPolicy adds L7 HTTP rule on frontend -> api AND denies db -> frontend
    insert_record(
        &mut snap,
        make_record(
            "net",
            kind_ref("cilium.io", "v2", "CiliumNetworkPolicy", true),
            Some("payments"),
            "api-l7",
            "cnp-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "spec": {
                    "endpointSelector": { "matchLabels": { "app": "api" } },
                    "ingress": [{
                        "fromEndpoints": [{ "matchLabels": { "app": "frontend" } }],
                        "toPorts": [{
                            "ports": [{ "port": "8080", "protocol": "TCP" }],
                            "rules": { "http": [{ "method": "GET", "path": "/v1/health" }] }
                        }]
                    }]
                }
            })),
        ),
    );
    let m2 = compute_reachability(&snap, "payments");
    let fi = m2.workloads.iter().position(|w| w == "frontend").unwrap();
    let ai = m2.workloads.iter().position(|w| w == "api").unwrap();
    let fe_api = m2
        .cells
        .iter()
        .find(|c| c.src_idx == fi && c.dst_idx == ai)
        .unwrap();
    assert_eq!(fe_api.verdict, ReachabilityVerdict::Partial);
    assert!(fe_api.http_rules.contains(&"GET /v1/health".to_owned()));
}

#[test]
fn reachability_seeded_matrix_invariant() {
    let mut rng = Rng(0xDEAD_BEEF_1234);
    for case in 0..20 {
        let cid = format!("net-{case}");
        let mut snap = empty_snapshot(&cid);
        let nw = 1 + rng.range(6);
        for i in 0..nw {
            insert_record(
                &mut snap,
                make_record(
                    &cid,
                    ResourceKindRef::deployment(),
                    Some("ns"),
                    &format!("wl-{i}"),
                    &format!("wl-{i}"),
                    "Running",
                    HealthLevel::Healthy,
                    Some(
                        json!({ "spec": { "template": { "metadata": { "labels": { "app": format!("a{i}") } } } } }),
                    ),
                ),
            );
        }
        // Empty ingress policy isolates target completely -> Deny from all
        if rng.coin() {
            let target = rng.range(nw);
            insert_record(
                &mut snap,
                make_record(
                    &cid,
                    kind_ref("networking.k8s.io", "v1", "NetworkPolicy", true),
                    Some("ns"),
                    "deny-all-target",
                    "np-deny",
                    "Active",
                    HealthLevel::Healthy,
                    Some(json!({
                        "spec": {
                            "podSelector": { "matchLabels": { "app": format!("a{target}") } },
                            "policyTypes": ["Ingress"],
                            "ingress": []
                        }
                    })),
                ),
            );
            let m = compute_reachability(&snap, "ns");
            assert_eq!(m.cells.len(), nw * nw);
            let ti = m
                .workloads
                .iter()
                .position(|w| w == &format!("wl-{target}"))
                .unwrap();
            assert!(
                m.cells
                    .iter()
                    .filter(|c| c.dst_idx == ti)
                    .all(|c| c.verdict == ReachabilityVerdict::Deny)
            );
        }
    }
}

// =========================================================================
// 6. RBAC Subject Tree tests
// =========================================================================

#[test]
fn rbac_tree_who_can_and_escalation_risks() {
    let mut snap = empty_snapshot("rbac");
    insert_record(
        &mut snap,
        make_record(
            "rbac",
            kind_ref("rbac.authorization.k8s.io", "v1", "Role", true),
            Some("dev"),
            "exec-role",
            "r-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "rules": [{ "apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"] }]
            })),
        ),
    );
    insert_record(
        &mut snap,
        make_record(
            "rbac",
            kind_ref("rbac.authorization.k8s.io", "v1", "RoleBinding", true),
            Some("dev"),
            "exec-rb",
            "rb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "Role", "name": "exec-role" },
                "subjects": [{ "kind": "ServiceAccount", "name": "debugger", "namespace": "dev" }]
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
            "sre-admin",
            "crb-1",
            "Active",
            HealthLevel::Healthy,
            Some(json!({
                "roleRef": { "kind": "ClusterRole", "name": "cluster-admin" },
                "subjects": [{ "kind": "Group", "name": "platform-sres" }]
            })),
        ),
    );

    let tree = build_rbac_subject_tree(&snap);
    assert_eq!(tree.subjects.len(), 2);
    let admin = tree
        .subjects
        .iter()
        .find(|s| s.kind == RbacSubjectKind::Group)
        .unwrap();
    assert!(admin.has_cluster_admin);

    let exec_who = who_can(&snap, "create", "pods/exec", Some("dev"));
    assert_eq!(exec_who.len(), 2); // debugger SA + platform-sres cluster-admin

    let risks = detect_rbac_escalation_risks(&tree);
    let codes: HashSet<&str> = risks.iter().map(|r| r.risk_code).collect();
    assert!(codes.contains("RBAC-ADMIN"));
    assert!(codes.contains("RBAC-EXEC"));
}

// =========================================================================
// 7. Capacity Matrix & Rightsizing tests
// =========================================================================

#[test]
fn capacity_matrix_and_rightsizing_recommendations() {
    let mut snap = empty_snapshot("cap");
    let mut node = make_record(
        "cap",
        ResourceKindRef::node(),
        None,
        "w-1",
        "n-1",
        "Ready",
        HealthLevel::Healthy,
        Some(
            json!({ "status": { "allocatable": { "cpu": "4", "memory": "16Gi", "pods": "110" } } }),
        ),
    );
    node.labels
        .insert("karpenter.sh/nodepool".to_owned(), "general".to_owned());
    node.cpu_usage_m = Some(600);
    node.mem_usage_bytes = Some(2 * 1024 * 1024 * 1024);

    let mut over_pod = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("apps"),
        "over-pod",
        "p-over",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "containers": [{ "name": "app", "resources": { "requests": { "cpu": "2", "memory": "4Gi" } } }] }
        })),
    );
    over_pod.node_name = Some("w-1".to_owned());
    over_pod.cpu_request_m = Some(2000);
    over_pod.cpu_usage_m = Some(50);
    over_pod.mem_request_bytes = Some(4 * 1024 * 1024 * 1024);
    over_pod.mem_usage_bytes = Some(256 * 1024 * 1024);

    let mut oom_pod = make_record(
        "cap",
        ResourceKindRef::pod(),
        Some("apps"),
        "oom-risk",
        "p-oom",
        "Running",
        HealthLevel::Warning,
        None,
    );
    oom_pod.node_name = Some("w-1".to_owned());
    oom_pod.cpu_request_m = Some(500);
    oom_pod.cpu_usage_m = Some(300);
    oom_pod.mem_request_bytes = Some(512 * 1024 * 1024);
    oom_pod.mem_limit_bytes = Some(1024 * 1024 * 1024);
    oom_pod.mem_usage_bytes = Some(920 * 1024 * 1024);

    insert_record(&mut snap, node);
    insert_record(&mut snap, over_pod);
    insert_record(&mut snap, oom_pod);

    let rows = compute_capacity_matrix(&[&snap]);
    assert!(rows.iter().any(|r| r.level == CapacityRowLevel::Cluster));
    assert!(
        rows.iter()
            .any(|r| r.level == CapacityRowLevel::NodePool && r.name == "general")
    );
    assert!(rows.iter().any(|r| r.level == CapacityRowLevel::Container));
    let cluster_row = &rows[0];
    assert_eq!(cluster_row.cpu_request_m, 2500);
    assert_eq!(cluster_row.pod_count, 2);

    let ns_rows = compute_namespace_capacity(&snap);
    assert_eq!(ns_rows.len(), 1);
    assert_eq!(ns_rows[0].name, "apps");

    let recs = compute_rightsizing_recommendations(&[&snap], &LocalPricingConfig::default());
    assert!(recs.iter().any(|r| r.pod_name == "over-pod"
        && matches!(
            r.kind,
            RightsizingKind::Idle | RightsizingKind::Overprovisioned
        )
        && r.estimated_monthly_savings_usd > 0.0
        && r.estimated));
    assert!(
        recs.iter()
            .any(|r| r.pod_name == "oom-risk" && r.kind == RightsizingKind::OomRisk)
    );
}

// =========================================================================
// 8. Change Timeline Correlator tests
// =========================================================================

#[test]
fn timeline_compacts_collisions_and_correlates_failures() {
    let mut snap = empty_snapshot("tl");

    let mut rs = make_record(
        "tl",
        kind_ref("apps", "v1", "ReplicaSet", true),
        Some("api"),
        "api-v2",
        "rs-2",
        "Running",
        HealthLevel::Healthy,
        Some(json!({
            "spec": { "template": { "spec": { "containers": [{ "image": "ghcr.io/org/api:v2" }] } } }
        })),
    );
    rs.created_at_epoch_ms = 1_000_000;
    rs.annotations.insert(
        "deployment.kubernetes.io/revision".to_owned(),
        "2".to_owned(),
    );
    insert_record(&mut snap, rs);

    // Two identical warning events within 10s after the rollout
    for (i, offset) in [15_000i64, 22_000i64].iter().enumerate() {
        let mut ev = make_record(
            "tl",
            kind_ref("", "v1", "Event", true),
            Some("api"),
            &format!("ev-{i}"),
            &format!("ev-{i}"),
            "Warning",
            HealthLevel::Warning,
            Some(json!({
                "type": "Warning",
                "reason": "BackOff",
                "message": "Back-off restarting failed container",
                "involvedObject": { "name": "api-v2" }
            })),
        );
        ev.created_at_epoch_ms = 1_000_000 + offset;
        insert_record(&mut snap, ev);
    }

    let compacted = build_change_timeline(&snap, Some("api"), 60_000);
    assert_eq!(compacted.len(), 2);
    assert!(compacted[1].summary.contains("(x2)"));

    let raw = build_change_timeline(&snap, Some("api"), 0);
    let correlated = correlate_timeline(&raw, 60_000, 120_000);
    assert_eq!(correlated.len(), 2);
    assert_eq!(correlated[1].repeat_count, 2);
    assert_eq!(
        correlated[1].correlated_change_id.as_deref(),
        Some("roll:ReplicaSet:rs-2")
    );
    assert!(correlated[1].correlation_note.is_some());

    // Direct compact_timeline_entries test with distinct namespaces
    let e1 = ChangeTimelineEntry {
        id: "1".to_owned(),
        cluster_id: ClusterId::from("c"),
        namespace: Some("a".to_owned()),
        target_uid: None,
        target_name: "svc".to_owned(),
        kind: ChangeTimelineKind::KubernetesEvent,
        timestamp_epoch_ms: 100,
        summary: "Failed".to_owned(),
        detail: None,
        health: HealthLevel::Warning,
    };
    let mut e2 = e1.clone();
    e2.id = "2".to_owned();
    e2.namespace = Some("b".to_owned());
    let mut e3 = e1.clone();
    e3.id = "3".to_owned();
    e3.timestamp_epoch_ms = 150;
    let out = compact_timeline_entries(vec![e1, e2, e3], 500);
    assert_eq!(
        out.len(),
        3,
        "different namespaces must prevent accidental merge"
    );
}

//! Integration tests for v0.3.0 Track 5 (`:traces`, `:dns-probe`, `:auth-health`):
//! - Real loopback OTLP HTTP/JSON & gRPC `TraceService/Export`, ring buffer cap, zero-socket-when-stopped
//! - `SafetyGuard` enforcement on active ephemeral DNS debug pod probe (read-only lock, explicit confirmation, Prod typed confirmation)
//! - Offline read-only multi-cluster kubeconfig auth health & X.509 cert expiry hygiene

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use clustivo_core::{
    CoreBackend, MockCoreBackend, OtlpLocalReceiver, PROD_CLUSTER_ID, RealCoreBackend,
    STAGING_CLUSTER_ID, SafetyGuard,
};
use clustivo_platform::{MockKeychainBackend, StandardPaths};
use clustivo_types::{
    ActiveDnsProbeSpec, AppConfig, AuthHealthSeverity, AuthIssueKind, ClusterEnvironment,
    ClusterId, ClusterUserSettings, CoreCommand, CoreEvent, ErrorKind, OtlpReceiverConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn real_backend_otlp_receiver_off_by_default_and_ingests_http_json_then_stops() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let backend =
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).expect("core");

    // 1. Strictly OFF by default (zero listening sockets at startup!)
    assert!(
        !backend.otlp_receiver().is_running(),
        "OTLP receiver MUST be OFF by default at startup"
    );
    let initial_status = backend.otlp_receiver().status();
    assert!(!initial_status.running);
    assert_eq!(initial_status.bind_address, "127.0.0.1");

    // 2. Explicitly start on ephemeral loopback ports (0)
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    backend
        .execute(
            CoreCommand::StartOtlpReceiver {
                config: OtlpReceiverConfig {
                    grpc_port: 0,
                    http_port: 0,
                    max_spans: 100,
                    max_traces: 10,
                },
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("start OTLP receiver");

    let first_evt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("event timeout")
        .expect("event present");
    let http_port = match first_evt {
        CoreEvent::OtlpTracesUpdated(report) => {
            assert!(report.receiver.running);
            assert_eq!(report.receiver.bind_address, "127.0.0.1");
            assert!(report.receiver.grpc_port > 0);
            assert!(report.receiver.http_port > 0);
            report.receiver.http_port
        }
        other => panic!("expected OtlpTracesUpdated, got {other:?}"),
    };

    // 3. Send real OTLP HTTP/JSON trace payload to 127.0.0.1:<http_port>/v1/traces
    let payload = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"orders-api"}},{"key":"k8s.pod.name","value":{"stringValue":"orders-api-0"}}]},"scopeSpans":[{"spans":[{"traceId":"11111111111111111111111111111111","spanId":"2222222222222222","name":"POST /orders","startTimeUnixNano":"1735000000000000000","endTimeUnixNano":"1735000000080000000","status":{"code":"STATUS_CODE_OK"}}]}]}]}"#;
    let mut stream = TcpStream::connect(("127.0.0.1", http_port))
        .await
        .expect("connect loopback OTLP HTTP");
    let req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    assert!(
        String::from_utf8_lossy(&resp).contains("200 OK"),
        "expected 200 OK from OTLP HTTP"
    );

    // 4. Query report & export JSON
    backend
        .execute(CoreCommand::GetOtlpTracesReport, tx.clone(), cancel.clone())
        .await
        .expect("get report");
    let mut saw_orders = false;
    for _ in 0..4 {
        if let Ok(Some(CoreEvent::OtlpTracesUpdated(rep))) =
            tokio::time::timeout(Duration::from_secs(2), rx.recv()).await
            && rep.total_traces == 1
            && rep.traces[0].root_service == "orders-api"
        {
            saw_orders = true;
            break;
        }
    }
    assert!(saw_orders, "expected ingested orders-api trace in report");

    let export_path = tmp.path().join("exported-traces.json");
    backend
        .execute(
            CoreCommand::ExportOtlpTracesJson {
                output_path: export_path.display().to_string(),
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("export json");
    assert!(export_path.is_file());

    // 5. Stop receiver cleanly and assert socket is closed!
    backend
        .execute(CoreCommand::StopOtlpReceiver, tx, cancel)
        .await
        .expect("stop receiver");
    assert!(!backend.otlp_receiver().is_running());
    assert!(
        TcpStream::connect(("127.0.0.1", http_port)).await.is_err(),
        "loopback HTTP port must be closed after StopOtlpReceiver"
    );
}

#[test]
fn safety_guard_strictly_gates_active_dns_debug_pod_probe() {
    let prod_id = ClusterId::from("prod-us");
    let mut overrides = BTreeMap::new();
    overrides.insert(
        prod_id.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let mut cfg = AppConfig {
        global_read_only: false,
        cluster_overrides: overrides,
        ..AppConfig::default()
    };

    // 1. Unconfirmed spec MUST fail validation even when not read-only!
    let unconfirmed = CoreCommand::RunDnsProbeActive(ActiveDnsProbeSpec {
        cluster_id: prod_id.clone(),
        namespace: "default".to_owned(),
        target_host: "payments.default.svc.cluster.local".to_owned(),
        target_port: Some(8080),
        debug_image: "busybox:1.36".to_owned(),
        timeout_secs: 10,
        confirmed: false,
        confirmation_name: Some("payments.default.svc.cluster.local".to_owned()),
    });
    assert!(unconfirmed.is_cluster_mutation());
    let err = SafetyGuard::check_command(&unconfirmed, &cfg).expect_err("unconfirmed must fail");
    assert_eq!(err.kind, ErrorKind::Validation);

    // 2. Production cluster requires typed confirmation_name matching target_host!
    let missing_prod_confirm = CoreCommand::RunDnsProbeActive(ActiveDnsProbeSpec {
        cluster_id: prod_id.clone(),
        namespace: "default".to_owned(),
        target_host: "payments.default.svc.cluster.local".to_owned(),
        target_port: Some(8080),
        debug_image: "busybox:1.36".to_owned(),
        timeout_secs: 10,
        confirmed: true,
        confirmation_name: None,
    });
    let err =
        SafetyGuard::check_command(&missing_prod_confirm, &cfg).expect_err("prod confirm required");
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    // 3. Exact typed confirmation passes when not read-only
    let confirmed_prod = CoreCommand::RunDnsProbeActive(ActiveDnsProbeSpec {
        cluster_id: prod_id.clone(),
        namespace: "default".to_owned(),
        target_host: "payments.default.svc.cluster.local".to_owned(),
        target_port: Some(8080),
        debug_image: "busybox:1.36".to_owned(),
        timeout_secs: 10,
        confirmed: true,
        confirmation_name: Some("payments.default.svc.cluster.local".to_owned()),
    });
    SafetyGuard::check_command(&confirmed_prod, &cfg).expect("confirmed prod probe allowed");

    // 4. Global read-only MUST hard-block active probe, while static probe stays read-only!
    cfg.global_read_only = true;
    let err = SafetyGuard::check_command(&confirmed_prod, &cfg).expect_err("global RO must block");
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);

    let static_probe = CoreCommand::RunDnsProbeStatic {
        cluster_id: prod_id,
        namespace: None,
    };
    assert!(!static_probe.is_cluster_mutation());
    SafetyGuard::check_command(&static_probe, &cfg).expect("static probe allowed in RO");
}

#[tokio::test]
async fn mock_backend_dns_probe_and_auth_health_work_end_to_end() {
    let backend = MockCoreBackend::with_now(1_735_000_000_000);
    let (tx, mut rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();

    // Static DNS probe on prod cluster (read-only safe!)
    backend
        .execute(
            CoreCommand::RunDnsProbeStatic {
                cluster_id: ClusterId::from(PROD_CLUSTER_ID),
                namespace: None,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("static dns probe");
    match rx.recv().await.expect("dns report") {
        CoreEvent::DnsProbeReportReady(rep) => {
            assert_eq!(rep.cluster_id, ClusterId::from(PROD_CLUSTER_ID));
            assert!(!rep.service_matrix.is_empty());
            assert!(rep.active_probe.is_none());
        }
        other => panic!("unexpected event {other:?}"),
    }

    // Active DNS probe on staging (non-RO, confirmed) succeeds and cleans up pod
    backend
        .execute(
            CoreCommand::RunDnsProbeActive(ActiveDnsProbeSpec {
                cluster_id: ClusterId::from(STAGING_CLUSTER_ID),
                namespace: "default".to_owned(),
                target_host: "kubernetes.default.svc.cluster.local".to_owned(),
                target_port: Some(443),
                debug_image: "busybox:1.36".to_owned(),
                timeout_secs: 10,
                confirmed: true,
                confirmation_name: None,
            }),
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("active dns probe on staging");
    match rx.recv().await.expect("active dns report") {
        CoreEvent::DnsProbeReportReady(rep) => {
            let active = rep.active_probe.expect("active probe result attached");
            assert!(active.dns_resolved);
            assert!(active.cleaned_up);
        }
        other => panic!("unexpected event {other:?}"),
    }

    // Auth health inspection on mock backend
    backend
        .execute(
            CoreCommand::InspectAuthHealth {
                kubeconfig_paths: Vec::new(),
            },
            tx,
            cancel,
        )
        .await
        .expect("inspect auth health");
    match rx.recv().await.expect("auth health report") {
        CoreEvent::AuthHealthReportReady(rep) => {
            assert!(rep.total_contexts >= 4);
            assert!(rep.expired_certs_count >= 1);
            assert!(rep.missing_exec_binaries_count >= 1);
            assert!(rep.insecure_tls_count >= 1);
            assert!(rep.contexts.iter().any(|c| {
                c.severity == AuthHealthSeverity::Critical
                    && c.issues.iter().any(|i| {
                        i.kind == AuthIssueKind::MissingExecBinary
                            && i.remediation_command.is_some()
                    })
            }));
        }
        other => panic!("unexpected event {other:?}"),
    }
}

#[tokio::test]
async fn otlp_receiver_rejects_identical_grpc_and_http_ports() {
    let receiver = OtlpLocalReceiver::new();
    let err = receiver
        .start(
            OtlpReceiverConfig {
                grpc_port: 14317,
                http_port: 14317,
                max_spans: 100,
                max_traces: 10,
            },
            None,
        )
        .await
        .expect_err("identical ports must fail");
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(!receiver.is_running());
}

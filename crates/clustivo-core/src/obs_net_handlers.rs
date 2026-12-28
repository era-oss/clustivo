//! Layer 2 command handlers & deterministic mock seeders for v0.3.0 Observability & Networking
//! differentiator features (`:traces`, `:dns-probe`, `:auth-health`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clustivo_analysis::dns_probe::{
    analyze_dns_and_connectivity, attach_active_probe_result, parse_active_dns_probe_output,
};
use clustivo_analysis::traces::{build_trace_analytics_report, export_traces_to_json};
use clustivo_k8s::{
    inspect_kubeconfig_auth_health, run_ephemeral_dns_probe, validate_dns_probe_host,
    validate_dns_probe_image,
};
use clustivo_platform::write_export_file_atomic;
use clustivo_types::{
    ActiveDnsProbeResult, ActiveDnsProbeSpec, AppError, AuthContextHealthRow, AuthHealthSeverity,
    AuthHygieneIssue, AuthIssueKind, ClusterId, CoreCommand, CoreEvent, KubeconfigAuthHealthReport,
    OtlpReceiverStatus, TraceAnalyticsReport, TraceSpan, TraceSpanEvent, TraceSpanKind,
    TraceSpanStatus,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::mock::{MockCoreBackend, current_epoch_ms as mock_now_ms};
use crate::real::RealCoreBackend;
use crate::real_helpers::current_epoch_ms;
use crate::safety::SafetyGuard;

// ============================================================================
// RealCoreBackend Handlers
// ============================================================================

impl RealCoreBackend {
    /// Dispatches v0.3.0 `:traces`, `:dns-probe`, and `:auth-health` commands on [`RealCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_obs_net_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::StartOtlpReceiver { config } => {
                    self.stop_otlp_forwarder();
                    let (ntx, mut nrx) = mpsc::channel::<()>(16);
                    let receiver = Arc::clone(self.otlp_receiver());
                    let _status = receiver.start(config, Some(ntx)).await?;
                    let initial = receiver.snapshot_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(initial)))
                            .await,
                    );

                    // Background push forwarder coalescing live OTLP span batches into UI updates.
                    // In daemon mode, never retain the per-request `events` sender so
                    // `DaemonServer` does not stall 2s awaiting drain before `CommandDone`.
                    let bg_receiver = Arc::clone(&receiver);
                    let bg_observer = self.event_observer_arc();
                    let bg_events = (!self.is_daemon_mode()).then(|| events.clone());
                    let fwd_cancel = CancellationToken::new();
                    let fwd_cancel_task = fwd_cancel.clone();
                    let handle = tokio::spawn(async move {
                        let mut last_gen = bg_receiver.ring().generation();
                        loop {
                            let got = tokio::select! {
                                biased;
                                () = fwd_cancel_task.cancelled() => None,
                                item = nrx.recv() => item,
                            };
                            if got.is_none() {
                                break;
                            }
                            // Coalesce bursts cleanly (100ms window).
                            tokio::select! {
                                biased;
                                () = fwd_cancel_task.cancelled() => break,
                                () = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                            while nrx.try_recv().is_ok() {}
                            let cur_gen = bg_receiver.ring().generation();
                            if cur_gen == last_gen {
                                continue;
                            }
                            last_gen = cur_gen;
                            let report = bg_receiver.snapshot_report();
                            let evt = CoreEvent::OtlpTracesUpdated(Box::new(report));
                            if let Ok(guard) = bg_observer.read()
                                && let Some(obs) = guard.as_ref()
                            {
                                obs(&evt);
                            }
                            if let Some(ref tx) = bg_events
                                && matches!(
                                    tx.try_send(evt),
                                    Err(mpsc::error::TrySendError::Closed(_))
                                )
                            {
                                break;
                            }
                        }
                    });
                    self.set_otlp_forwarder(fwd_cancel, handle);
                    Ok(())
                }
                CoreCommand::StopOtlpReceiver => {
                    self.stop_otlp_forwarder();
                    let receiver = self.otlp_receiver();
                    drop(receiver.stop().await);
                    let report = receiver.snapshot_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::ClearOtlpTraces => {
                    let report = self.otlp_receiver().clear_traces();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::GetOtlpTracesReport => {
                    let report = self.otlp_receiver().snapshot_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::ExportOtlpTracesJson { output_path } => {
                    let path = PathBuf::from(&output_path);
                    let (trace_count, span_count) = self.otlp_receiver().export_json(&path)?;
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesExported {
                                output_path,
                                trace_count,
                                span_count,
                            })
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::RunDnsProbeStatic {
                    cluster_id,
                    namespace,
                } => {
                    let snapshot = self.snapshot_or_empty(&cluster_id);
                    let now_ms = current_epoch_ms();
                    let mut report = tokio::task::spawn_blocking(move || {
                        analyze_dns_and_connectivity(&snapshot, namespace.as_deref(), now_ms)
                    })
                    .await
                    .map_err(|e| AppError::internal(format!("DNS probe analysis failed: {e}")))?;
                    report.cluster_id = cluster_id;
                    drop(
                        events
                            .send(CoreEvent::DnsProbeReportReady(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                ref cmd_ref @ CoreCommand::RunDnsProbeActive(ref spec) => {
                    self.handle_run_dns_probe_active(cmd_ref, spec, &events, cancel)
                        .await
                }
                CoreCommand::InspectAuthHealth { kubeconfig_paths } => {
                    let cfg = self.config();
                    let paths: Vec<PathBuf> = if !kubeconfig_paths.is_empty() {
                        kubeconfig_paths.into_iter().map(PathBuf::from).collect()
                    } else {
                        cfg.kubeconfig_paths.iter().map(PathBuf::from).collect()
                    };
                    let now_ms = current_epoch_ms();
                    let report = tokio::task::spawn_blocking(move || {
                        inspect_kubeconfig_auth_health(&paths, now_ms)
                    })
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("kubeconfig auth health scan failed: {e}"))
                    })?;
                    drop(events.send(CoreEvent::AuthHealthReportReady(report)).await);
                    Ok(())
                }
                other => Err(AppError::internal(format!(
                    "unexpected obs_net command on RealCoreBackend: {other:?}"
                ))),
            }
        })
    }

    async fn handle_run_dns_probe_active(
        &self,
        cmd: &CoreCommand,
        spec: &ActiveDnsProbeSpec,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&spec.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }

        let session = self.pool.session(&spec.cluster_id)?;
        let (pod_name, raw_output, cleaned_up, probe_err) =
            run_ephemeral_dns_probe(session.effective_client(), spec, cancel).await?;
        let scrubbed_output = SafetyGuard::redact_text_secrets(&raw_output);
        let (dns_resolved, resolved_ips, dns_latency_ms, tcp_reachable, tcp_latency_ms) =
            parse_active_dns_probe_output(&scrubbed_output);

        let now_ms = current_epoch_ms();
        let active_result = ActiveDnsProbeResult {
            target_host: spec.target_host.clone(),
            target_port: spec.target_port,
            namespace: spec.namespace.clone(),
            ephemeral_pod_name: pod_name.clone(),
            dns_resolved,
            resolved_ips,
            dns_latency_ms,
            tcp_reachable,
            tcp_latency_ms,
            raw_output: scrubbed_output,
            cleaned_up,
            executed_at_epoch_ms: now_ms,
            error: probe_err,
        };

        let summary = format!(
            "Active ephemeral DNS probe `{}/{pod_name}` -> `{}` (resolved={dns_resolved}, cleaned_up={cleaned_up})",
            spec.namespace, spec.target_host
        );
        drop(self.audit_mutation_async(cmd, &summary).await);

        let snapshot = self.snapshot_or_empty(&spec.cluster_id);
        let ns_opt = Some(spec.namespace.clone());
        let mut report = tokio::task::spawn_blocking(move || {
            analyze_dns_and_connectivity(&snapshot, ns_opt.as_deref(), now_ms)
        })
        .await
        .map_err(|e| AppError::internal(format!("DNS probe report task failed: {e}")))?;
        report.cluster_id = spec.cluster_id.clone();
        attach_active_probe_result(&mut report, active_result);

        drop(
            events
                .send(CoreEvent::DnsProbeReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }
}

// ============================================================================
// MockCoreBackend Handlers & Rich Realistic Seed Data
// ============================================================================

impl MockCoreBackend {
    /// Dispatches v0.3.0 `:traces`, `:dns-probe`, and `:auth-health` commands on [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_obs_net_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::StartOtlpReceiver { config } => {
                    if config.grpc_port != 0 && config.grpc_port == config.http_port {
                        return Err(AppError::validation(
                            "OTLP gRPC port and HTTP port must be distinct",
                        ));
                    }
                    let clamped = config.clamped();
                    if let Ok(mut st) = self.mock_otlp_status.write() {
                        st.running = true;
                        st.bind_address = "127.0.0.1".to_owned();
                        st.grpc_port = if clamped.grpc_port == 0 {
                            4317
                        } else {
                            clamped.grpc_port
                        };
                        st.http_port = if clamped.http_port == 0 {
                            4318
                        } else {
                            clamped.http_port
                        };
                        st.max_spans = clamped.max_spans;
                        st.max_traces = clamped.max_traces;
                        st.last_error = None;
                    }
                    let report = self.build_mock_traces_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::StopOtlpReceiver => {
                    if let Ok(mut st) = self.mock_otlp_status.write() {
                        st.running = false;
                    }
                    let report = self.build_mock_traces_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::ClearOtlpTraces => {
                    if let Ok(mut spans) = self.mock_otlp_spans.write() {
                        spans.clear();
                    }
                    let report = self.build_mock_traces_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::GetOtlpTracesReport => {
                    let report = self.build_mock_traces_report();
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesUpdated(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::ExportOtlpTracesJson { output_path } => {
                    let report = self.build_mock_traces_report();
                    let json = export_traces_to_json(&report)
                        .map_err(|e| AppError::internal(format!("mock OTLP export failed: {e}")))?;
                    write_export_file_atomic(std::path::Path::new(&output_path), json.as_bytes())?;
                    drop(
                        events
                            .send(CoreEvent::OtlpTracesExported {
                                output_path,
                                trace_count: report.total_traces,
                                span_count: report.total_spans,
                            })
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::RunDnsProbeStatic {
                    cluster_id,
                    namespace,
                } => {
                    let report = self.build_mock_dns_report(&cluster_id, namespace.as_deref());
                    drop(
                        events
                            .send(CoreEvent::DnsProbeReportReady(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                ref cmd_ref @ CoreCommand::RunDnsProbeActive(ref spec) => {
                    let cfg = self.config();
                    SafetyGuard::check_command_full(
                        cmd_ref,
                        &cfg,
                        &self.break_glass,
                        &self.impersonation,
                        mock_now_ms(),
                        &[],
                    )?;
                    let host = validate_dns_probe_host(&spec.target_host)?;
                    let _image = validate_dns_probe_image(&spec.debug_image)?;
                    let now_ms = mock_now_ms();
                    let is_broken = host.contains("broken") || host.contains("nxdomain");
                    let active_result = ActiveDnsProbeResult {
                        target_host: host.clone(),
                        target_port: spec.target_port,
                        namespace: spec.namespace.clone(),
                        ephemeral_pod_name: "clustivo-dns-probe-mock1234".to_owned(),
                        dns_resolved: !is_broken,
                        resolved_ips: if is_broken {
                            Vec::new()
                        } else {
                            vec!["10.96.42.18".to_owned()]
                        },
                        dns_latency_ms: Some(if is_broken { 25 } else { 4 }),
                        tcp_reachable: spec.target_port.map(|_| !is_broken),
                        tcp_latency_ms: spec.target_port.map(|_| 2),
                        raw_output: if is_broken {
                            format!(
                                "DNS_STATUS=FAIL\nDNS_MS=25\nnslookup: can't resolve '{host}': Name does not resolve\n"
                            )
                        } else {
                            format!(
                                "DNS_STATUS=OK\nDNS_MS=4\nName:      {host}\nAddress:   10.96.42.18\nTCP_STATUS=OK\nTCP_MS=2\n"
                            )
                        },
                        cleaned_up: true,
                        executed_at_epoch_ms: now_ms,
                        error: is_broken.then(|| "NXDOMAIN: Name does not resolve".to_owned()),
                    };
                    let mut report =
                        self.build_mock_dns_report(&spec.cluster_id, Some(&spec.namespace));
                    attach_active_probe_result(&mut report, active_result);
                    drop(
                        events
                            .send(CoreEvent::DnsProbeReportReady(Box::new(report)))
                            .await,
                    );
                    Ok(())
                }
                CoreCommand::InspectAuthHealth { kubeconfig_paths } => {
                    let now_ms = mock_now_ms();
                    let report = if !kubeconfig_paths.is_empty() {
                        let paths: Vec<PathBuf> =
                            kubeconfig_paths.into_iter().map(PathBuf::from).collect();
                        inspect_kubeconfig_auth_health(&paths, now_ms)
                    } else {
                        seed_mock_auth_health_report(now_ms)
                    };
                    drop(events.send(CoreEvent::AuthHealthReportReady(report)).await);
                    Ok(())
                }
                other => Err(AppError::internal(format!(
                    "unexpected obs_net command on MockCoreBackend: {other:?}"
                ))),
            }
        })
    }

    fn build_mock_traces_report(&self) -> TraceAnalyticsReport {
        let spans = self
            .mock_otlp_spans
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut status = self
            .mock_otlp_status
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        status.buffered_spans = spans.len();
        let mut report = build_trace_analytics_report(&spans, status);
        report.receiver.buffered_traces = report.total_traces;
        report.receiver.buffered_spans = report.total_spans;
        report
    }

    fn build_mock_dns_report(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> clustivo_types::DnsProbeReport {
        let snap = self.mock_cluster_snapshot(cluster_id).ok();
        let now_ms = mock_now_ms();
        match snap {
            Some(s) => {
                let mut report = analyze_dns_and_connectivity(&s, namespace, now_ms);
                report.cluster_id = cluster_id.clone();
                report
            }
            None => clustivo_types::DnsProbeReport {
                cluster_id: cluster_id.clone(),
                analyzed_at_epoch_ms: now_ms,
                ..clustivo_types::DnsProbeReport::default()
            },
        }
    }
}

/// Deterministic realistic OTLP mock traces for GUI preview & demo mode.
#[must_use]
pub fn seed_mock_otlp_spans(now_epoch_ms: i64) -> Vec<TraceSpan> {
    let base_ns = (now_epoch_ms.max(1_700_000_000_000) as u64) * 1_000_000;
    let t1_start = base_ns.saturating_sub(15_000_000_000);
    let t2_start = base_ns.saturating_sub(42_000_000_000);
    let t3_start = base_ns.saturating_sub(88_000_000_000);

    let mk_attrs = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };

    vec![
        // Trace 1: Checkout flow with payment timeout error (318ms)
        TraceSpan {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            span_id: "00f067aa0ba902b7".to_owned(),
            parent_span_id: None,
            service_name: "api-gateway".to_owned(),
            operation_name: "POST /api/v1/checkout".to_owned(),
            kind: TraceSpanKind::Server,
            start_time_ns: t1_start,
            end_time_ns: t1_start + 318_000_000,
            duration_ms: 318.0,
            status: TraceSpanStatus::Error,
            status_message: Some("HTTP 502 Bad Gateway: payment-svc deadline exceeded".to_owned()),
            attributes: mk_attrs(&[
                ("http.method", "POST"),
                ("http.route", "/api/v1/checkout"),
                ("http.status_code", "502"),
                ("net.peer.name", "checkout-api.payments.svc.cluster.local"),
            ]),
            resource_attributes: mk_attrs(&[
                ("service.name", "api-gateway"),
                ("k8s.namespace.name", "payments"),
                ("k8s.pod.name", "api-gateway-7d9f8c-4xk2p"),
            ]),
            events: vec![TraceSpanEvent {
                name: "upstream.retry".to_owned(),
                timestamp_ns: t1_start + 180_000_000,
                attributes: mk_attrs(&[("retry.attempt", "2"), ("reason", "DeadlineExceeded")]),
            }],
            k8s_namespace: Some("payments".to_owned()),
            k8s_pod_name: Some("api-gateway-7d9f8c-4xk2p".to_owned()),
            k8s_service_name: Some("api-gateway".to_owned()),
        },
        TraceSpan {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            span_id: "b7ad6b7169203331".to_owned(),
            parent_span_id: Some("00f067aa0ba902b7".to_owned()),
            service_name: "checkout-api".to_owned(),
            operation_name: "CheckoutService/PlaceOrder".to_owned(),
            kind: TraceSpanKind::Server,
            start_time_ns: t1_start + 12_000_000,
            end_time_ns: t1_start + 305_000_000,
            duration_ms: 293.0,
            status: TraceSpanStatus::Error,
            status_message: Some("rpc error: code = DeadlineExceeded".to_owned()),
            attributes: mk_attrs(&[
                ("rpc.system", "grpc"),
                ("rpc.service", "checkout.v1.CheckoutService"),
                ("peer.service", "payment-worker"),
            ]),
            resource_attributes: mk_attrs(&[
                ("service.name", "checkout-api"),
                ("k8s.namespace.name", "payments"),
                ("k8s.pod.name", "checkout-api-6c4d5b-8nm2q"),
            ]),
            events: Vec::new(),
            k8s_namespace: Some("payments".to_owned()),
            k8s_pod_name: Some("checkout-api-6c4d5b-8nm2q".to_owned()),
            k8s_service_name: Some("checkout-api".to_owned()),
        },
        TraceSpan {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            span_id: "c9e14f20813a4402".to_owned(),
            parent_span_id: Some("b7ad6b7169203331".to_owned()),
            service_name: "inventory-svc".to_owned(),
            operation_name: "SELECT stock FROM items".to_owned(),
            kind: TraceSpanKind::Client,
            start_time_ns: t1_start + 22_000_000,
            end_time_ns: t1_start + 64_000_000,
            duration_ms: 42.0,
            status: TraceSpanStatus::Ok,
            status_message: None,
            attributes: mk_attrs(&[
                ("db.system", "postgresql"),
                ("db.name", "inventory"),
                ("db.operation", "SELECT"),
            ]),
            resource_attributes: mk_attrs(&[
                ("service.name", "inventory-svc"),
                ("k8s.namespace.name", "payments"),
                ("k8s.pod.name", "inventory-svc-5b9c-9k1z"),
            ]),
            events: Vec::new(),
            k8s_namespace: Some("payments".to_owned()),
            k8s_pod_name: Some("inventory-svc-5b9c-9k1z".to_owned()),
            k8s_service_name: Some("inventory-svc".to_owned()),
        },
        TraceSpan {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
            span_id: "d4f28a9910bc5519".to_owned(),
            parent_span_id: Some("b7ad6b7169203331".to_owned()),
            service_name: "payment-worker".to_owned(),
            operation_name: "StripeGateway/ChargeCard".to_owned(),
            kind: TraceSpanKind::Client,
            start_time_ns: t1_start + 68_000_000,
            end_time_ns: t1_start + 298_000_000,
            duration_ms: 230.0,
            status: TraceSpanStatus::Error,
            status_message: Some("context deadline exceeded after 230ms".to_owned()),
            attributes: mk_attrs(&[
                ("http.method", "POST"),
                ("peer.service", "stripe-egress"),
                ("error.type", "TimeoutError"),
            ]),
            resource_attributes: mk_attrs(&[
                ("service.name", "payment-worker"),
                ("k8s.namespace.name", "payments"),
                ("k8s.pod.name", "payment-worker-5f8d-crash0"),
            ]),
            events: vec![TraceSpanEvent {
                name: "exception".to_owned(),
                timestamp_ns: t1_start + 297_000_000,
                attributes: mk_attrs(&[
                    ("exception.type", "tonic::Status"),
                    ("exception.message", "upstream TLS handshake timed out"),
                ]),
            }],
            k8s_namespace: Some("payments".to_owned()),
            k8s_pod_name: Some("payment-worker-5f8d-crash0".to_owned()),
            k8s_service_name: Some("payment-worker".to_owned()),
        },
        // Trace 2: Healthy product catalog browse (48ms)
        TraceSpan {
            trace_id: "91a82e4410cd77b2f83412ab990c11e0".to_owned(),
            span_id: "11aa22bb33cc44dd".to_owned(),
            parent_span_id: None,
            service_name: "frontend-web".to_owned(),
            operation_name: "GET /catalog/featured".to_owned(),
            kind: TraceSpanKind::Server,
            start_time_ns: t2_start,
            end_time_ns: t2_start + 48_000_000,
            duration_ms: 48.0,
            status: TraceSpanStatus::Ok,
            status_message: None,
            attributes: mk_attrs(&[("http.method", "GET"), ("http.status_code", "200")]),
            resource_attributes: mk_attrs(&[
                ("service.name", "frontend-web"),
                ("k8s.namespace.name", "default"),
                ("k8s.pod.name", "frontend-web-6b4d9-x72a"),
            ]),
            events: Vec::new(),
            k8s_namespace: Some("default".to_owned()),
            k8s_pod_name: Some("frontend-web-6b4d9-x72a".to_owned()),
            k8s_service_name: Some("frontend-web".to_owned()),
        },
        TraceSpan {
            trace_id: "91a82e4410cd77b2f83412ab990c11e0".to_owned(),
            span_id: "22bb33cc44dd55ee".to_owned(),
            parent_span_id: Some("11aa22bb33cc44dd".to_owned()),
            service_name: "catalog-svc".to_owned(),
            operation_name: "GET redis://featured:v3".to_owned(),
            kind: TraceSpanKind::Client,
            start_time_ns: t2_start + 8_000_000,
            end_time_ns: t2_start + 21_000_000,
            duration_ms: 13.0,
            status: TraceSpanStatus::Ok,
            status_message: None,
            attributes: mk_attrs(&[("db.system", "redis"), ("cache.hit", "true")]),
            resource_attributes: mk_attrs(&[
                ("service.name", "catalog-svc"),
                ("k8s.namespace.name", "default"),
                ("k8s.pod.name", "catalog-svc-88c1-pl02"),
            ]),
            events: Vec::new(),
            k8s_namespace: Some("default".to_owned()),
            k8s_pod_name: Some("catalog-svc-88c1-pl02".to_owned()),
            k8s_service_name: Some("catalog-svc".to_owned()),
        },
        // Trace 3: Auth token verification (19ms)
        TraceSpan {
            trace_id: "77cd19f022aa8811ee4409ccbb335512".to_owned(),
            span_id: "33cc44dd55ee66ff".to_owned(),
            parent_span_id: None,
            service_name: "auth-svc".to_owned(),
            operation_name: "POST /oauth2/introspect".to_owned(),
            kind: TraceSpanKind::Server,
            start_time_ns: t3_start,
            end_time_ns: t3_start + 19_000_000,
            duration_ms: 19.0,
            status: TraceSpanStatus::Ok,
            status_message: None,
            attributes: mk_attrs(&[("http.method", "POST"), ("http.status_code", "200")]),
            resource_attributes: mk_attrs(&[
                ("service.name", "auth-svc"),
                ("k8s.namespace.name", "kube-system"),
                ("k8s.pod.name", "auth-svc-54f2-09ab"),
            ]),
            events: Vec::new(),
            k8s_namespace: Some("kube-system".to_owned()),
            k8s_pod_name: Some("auth-svc-54f2-09ab".to_owned()),
            k8s_service_name: Some("auth-svc".to_owned()),
        },
    ]
}

/// Deterministic realistic multi-cluster kubeconfig auth health dataset for preview/mock mode.
#[must_use]
pub fn seed_mock_auth_health_report(now_epoch_ms: i64) -> KubeconfigAuthHealthReport {
    const DAY_MS: i64 = 86_400_000;
    let contexts = vec![
        AuthContextHealthRow {
            context_name: "legacy-onprem-admin".to_owned(),
            cluster_name: "onprem-dc1".to_owned(),
            user_name: Some("kubernetes-admin".to_owned()),
            server_url: Some("https://10.40.0.10:6443".to_owned()),
            kubeconfig_path: "~/.kube/onprem.yaml".to_owned(),
            is_current_context: false,
            auth_mechanism: "Client Cert".to_owned(),
            exec_binary: None,
            exec_binary_found: None,
            exec_binary_resolved_path: None,
            insecure_skip_tls_verify: false,
            cert_subject: Some("kubernetes-admin".to_owned()),
            cert_not_after_epoch_ms: Some(now_epoch_ms - 6 * DAY_MS),
            cert_days_remaining: Some(-6),
            ca_not_after_epoch_ms: Some(now_epoch_ms + 900 * DAY_MS),
            ca_days_remaining: Some(900),
            severity: AuthHealthSeverity::Critical,
            issues: vec![AuthHygieneIssue {
                kind: AuthIssueKind::CertExpired,
                severity: AuthHealthSeverity::Critical,
                title: "Client certificate expired (6d ago)".to_owned(),
                detail: "X.509 client certificate for `kubernetes-admin` expired; API requests will return 401 Unauthorized.".to_owned(),
                remediation_command: Some("kubeadm certs renew admin.conf && scp /etc/kubernetes/admin.conf ~/.kube/onprem.yaml".to_owned()),
            }],
        },
        AuthContextHealthRow {
            context_name: "staging-eu-west-gke".to_owned(),
            cluster_name: "gke_acme_europe-west1_staging".to_owned(),
            user_name: Some("gke-staging-user".to_owned()),
            server_url: Some("https://34.77.110.24".to_owned()),
            kubeconfig_path: "~/.kube/config".to_owned(),
            is_current_context: false,
            auth_mechanism: "Exec plugin: gke-gcloud-auth-plugin (GKE)".to_owned(),
            exec_binary: Some("gke-gcloud-auth-plugin".to_owned()),
            exec_binary_found: Some(false),
            exec_binary_resolved_path: None,
            insecure_skip_tls_verify: false,
            cert_subject: None,
            cert_not_after_epoch_ms: None,
            cert_days_remaining: None,
            ca_not_after_epoch_ms: Some(now_epoch_ms + 420 * DAY_MS),
            ca_days_remaining: Some(420),
            severity: AuthHealthSeverity::Critical,
            issues: vec![AuthHygieneIssue {
                kind: AuthIssueKind::MissingExecBinary,
                severity: AuthHealthSeverity::Critical,
                title: "Missing exec credential binary `gke-gcloud-auth-plugin` on PATH".to_owned(),
                detail: "User `gke-staging-user` relies on `gke-gcloud-auth-plugin`, which was not found on PATH.".to_owned(),
                remediation_command: Some("gcloud components install gke-gcloud-auth-plugin".to_owned()),
            }],
        },
        AuthContextHealthRow {
            context_name: "qa-eu-central-cert".to_owned(),
            cluster_name: "qa-eu-central".to_owned(),
            user_name: Some("qa-ops".to_owned()),
            server_url: Some("https://qa-k8s.corp.internal:6443".to_owned()),
            kubeconfig_path: "~/.kube/config".to_owned(),
            is_current_context: false,
            auth_mechanism: "Client Cert".to_owned(),
            exec_binary: None,
            exec_binary_found: None,
            exec_binary_resolved_path: None,
            insecure_skip_tls_verify: false,
            cert_subject: Some("qa-ops".to_owned()),
            cert_not_after_epoch_ms: Some(now_epoch_ms + 5 * DAY_MS),
            cert_days_remaining: Some(5),
            ca_not_after_epoch_ms: Some(now_epoch_ms + 300 * DAY_MS),
            ca_days_remaining: Some(300),
            severity: AuthHealthSeverity::Critical,
            issues: vec![AuthHygieneIssue {
                kind: AuthIssueKind::CertExpiringUnder7d,
                severity: AuthHealthSeverity::Critical,
                title: "Client certificate expires in 5d (<7 days)".to_owned(),
                detail: "X.509 client certificate for `qa-ops` expires within 7 days.".to_owned(),
                remediation_command: Some("# Rotate client certificate for `qa-ops` immediately".to_owned()),
            }],
        },
        AuthContextHealthRow {
            context_name: "local-k3d-dev".to_owned(),
            cluster_name: "k3d-clustivo-dev".to_owned(),
            user_name: Some("admin@k3d-clustivo-dev".to_owned()),
            server_url: Some("https://127.0.0.1:6445".to_owned()),
            kubeconfig_path: "~/.kube/config".to_owned(),
            is_current_context: false,
            auth_mechanism: "Client Cert".to_owned(),
            exec_binary: None,
            exec_binary_found: None,
            exec_binary_resolved_path: None,
            insecure_skip_tls_verify: true,
            cert_subject: Some("system:admin".to_owned()),
            cert_not_after_epoch_ms: Some(now_epoch_ms + 21 * DAY_MS),
            cert_days_remaining: Some(21),
            ca_not_after_epoch_ms: Some(now_epoch_ms + 180 * DAY_MS),
            ca_days_remaining: Some(180),
            severity: AuthHealthSeverity::Warning,
            issues: vec![
                AuthHygieneIssue {
                    kind: AuthIssueKind::InsecureSkipTlsVerify,
                    severity: AuthHealthSeverity::Warning,
                    title: "TLS certificate verification disabled (`insecure-skip-tls-verify: true`)"
                        .to_owned(),
                    detail: "Cluster `k3d-clustivo-dev` skips TLS verification.".to_owned(),
                    remediation_command: Some("kubectl config set-cluster 'k3d-clustivo-dev' --insecure-skip-tls-verify=false --certificate-authority=/path/to/ca.crt".to_owned()),
                },
                AuthHygieneIssue {
                    kind: AuthIssueKind::CertExpiringUnder30d,
                    severity: AuthHealthSeverity::Warning,
                    title: "Client certificate expires in 21d (<30 days)".to_owned(),
                    detail: "X.509 client certificate expires in 21 days.".to_owned(),
                    remediation_command: Some("k3d kubeconfig merge clustivo-dev --kubeconfig-switch-context=false".to_owned()),
                },
            ],
        },
        AuthContextHealthRow {
            context_name: "prod-us-east-eks".to_owned(),
            cluster_name: "arn:aws:eks:us-east-1:123456789012:cluster/prod-us-east".to_owned(),
            user_name: Some("eks-prod-admin".to_owned()),
            server_url: Some("https://A1B2C3D4.gr7.us-east-1.eks.amazonaws.com".to_owned()),
            kubeconfig_path: "~/.kube/config".to_owned(),
            is_current_context: true,
            auth_mechanism: "Exec plugin: aws (EKS)".to_owned(),
            exec_binary: Some("aws".to_owned()),
            exec_binary_found: Some(true),
            exec_binary_resolved_path: Some("/usr/local/bin/aws".to_owned()),
            insecure_skip_tls_verify: false,
            cert_subject: None,
            cert_not_after_epoch_ms: None,
            cert_days_remaining: None,
            ca_not_after_epoch_ms: Some(now_epoch_ms + 1_240 * DAY_MS),
            ca_days_remaining: Some(1_240),
            severity: AuthHealthSeverity::Healthy,
            issues: Vec::new(),
        },
    ];

    KubeconfigAuthHealthReport {
        scanned_files: vec![
            "~/.kube/config".to_owned(),
            "~/.kube/onprem.yaml".to_owned(),
        ],
        total_contexts: contexts.len(),
        healthy_count: 1,
        warning_count: 1,
        critical_count: 3,
        expired_certs_count: 1,
        expiring_soon_certs_count: 2,
        missing_exec_binaries_count: 1,
        insecure_tls_count: 1,
        duplicate_contexts_count: 0,
        contexts,
        permission_findings: Vec::new(),
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Default initial mock OTLP receiver status (STRICTLY OFF by default!).
#[must_use]
pub fn default_mock_otlp_status() -> OtlpReceiverStatus {
    OtlpReceiverStatus::default()
}

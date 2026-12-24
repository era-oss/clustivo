//! Integration tests for Wave 1 Application Error Logs & Diagnostics across
//! `RealCoreBackend` and `MockCoreBackend`.

use std::fs;
use std::sync::Arc;

use clustivo_core::{
    CoreBackend, GITHUB_ISSUE_URL_BUDGET_UNIX, GITHUB_ISSUE_URL_BUDGET_WINDOWS, MockCoreBackend,
    PROD_CLUSTER_ID, RealCoreBackend, build_prefilled_github_issue_url_with_budget,
};
use clustivo_platform::{
    MAX_SAVED_DIAGNOSTIC_REPORTS, MockKeychainBackend, StandardPaths, load_logs_cleared_after,
};
use clustivo_types::{
    AppConfig, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSessionFilter,
    AppErrorSeverity, AppErrorSource, ClusterId, CoreCommand, CoreEvent, DiagnosticBreadcrumb,
    DiagnosticBreadcrumbKind, DiagnosticExportFormat, ErrorKind, ResourceKindRef,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn drain_events(rx: &mut mpsc::Receiver<CoreEvent>) -> Vec<CoreEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

#[tokio::test]
async fn real_backend_auto_records_errors_skips_cancelled_merges_exports_and_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    paths.ensure_private_dirs().unwrap();

    // Seed a clustivo.log entry to verify 3-way merge (SQLite + live + clustivo.log tail).
    let log_file = paths.clustivo_log_file();
    fs::write(
        &log_file,
        "2026-04-12T10:00:00.000Z ERROR clustivo_k8s::pool: crates/clustivo-k8s/src/pool.rs:51: pre-sqlite crash token=ghp_1234567890abcdef123456\n",
    )
    .unwrap();

    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();

    // Enable global read-only mode to prove all 5 diagnostic commands still succeed under RO lock.
    let ro_cfg = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(ro_cfg)),
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let _ = drain_events(&mut rx);

    // 1. Cancelled command must NOT be recorded in app_error_logs.
    let cancelled_tok = CancellationToken::new();
    cancelled_tok.cancel();
    let cancel_err = backend
        .execute(CoreCommand::ReloadKubeconfigs, tx.clone(), cancelled_tok)
        .await
        .unwrap_err();
    assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
    let cancel_events = drain_events(&mut rx);
    assert!(
        !cancel_events
            .iter()
            .any(|e| matches!(e, CoreEvent::AppErrorLogRecorded(_))),
        "Cancelled errors must never be recorded"
    );

    // 2. Real backend failure (read-only blocked mutation) MUST auto-record into SQLite & emit AppErrorLogRecorded.
    let fail_err = backend
        .execute(
            CoreCommand::CordonNode {
                cluster_id: ClusterId::from("prod-us-east"),
                node_name: "node-1".to_owned(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(fail_err.kind, ErrorKind::ReadOnlyBlocked);
    let fail_events = drain_events(&mut rx);
    let auto_recorded = fail_events.iter().find_map(|e| match e {
        CoreEvent::AppErrorLogRecorded(entry) => Some(entry.clone()),
        _ => None,
    });
    let auto_entry = auto_recorded.expect("backend error must emit AppErrorLogRecorded");
    assert_eq!(auto_entry.severity, AppErrorSeverity::Error);
    assert_eq!(auto_entry.error_kind, Some(ErrorKind::ReadOnlyBlocked));

    // 3. Explicit RecordAppErrorLog redacts K8s secrets before storing.
    let now_ms = 1_750_000_000_000_i64;
    let secret_entry = AppErrorLogEntry {
        id: 0,
        timestamp_epoch_ms: now_ms,
        severity: AppErrorSeverity::Error,
        source: AppErrorSource::K8s,
        target: "clustivo_k8s::auth".to_owned(),
        error_kind: Some(ErrorKind::Auth),
        error_code: Some("K8S_AUTH_401".to_owned()),
        os_errno: None,
        cluster_id: Some(ClusterId::from("prod-us-east")),
        message: "Exec auth failed for /Users/alice/.kube/config Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlOTk5OTk".to_owned(),
        detail: Some("client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=\neks: k8s-aws-v1.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8".to_owned()),
        callsite: Some("crates/clustivo-k8s/src/auth.rs:42".to_owned()),
        thread_name: Some("worker".to_owned()),
        span_trace: vec!["connect_cluster".to_owned()],
        session_id: Some("test-sess".to_owned()),
        app_version: Some("0.1.0".to_owned()),
        schema_version: Some(3),
        origin: AppErrorLogOrigin::Live,
        occurrence_count: 1,
        first_seen_epoch_ms: Some(now_ms),
        last_seen_epoch_ms: Some(now_ms),
    };
    backend
        .execute(
            CoreCommand::RecordAppErrorLog {
                entry: Box::new(secret_entry),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let rec_events = drain_events(&mut rx);
    let recorded = rec_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogRecorded(entry) => Some(entry.clone()),
            _ => None,
        })
        .expect("RecordAppErrorLog must emit AppErrorLogRecorded");
    assert!(!recorded.message.contains("eyJhbGciOiJSUzI1NiJ9"));
    assert!(
        !recorded
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=")
    );
    assert!(
        !recorded
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("k8s-aws-v1.")
    );

    // 4. ListAppErrorLogs merges SQLite + clustivo.log tail and returns log_file_path.
    backend
        .execute(
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let list_events = drain_events(&mut rx);
    let (loaded, total_stored, returned_log_path) = list_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded {
                entries,
                total_stored,
                log_file_path,
            } => Some((entries.clone(), *total_stored, log_file_path.clone())),
            _ => None,
        })
        .expect("ListAppErrorLogs must emit AppErrorLogsLoaded");
    assert!(total_stored >= 2);
    assert!(returned_log_path.ends_with("clustivo.log"));
    assert!(
        loaded.iter().any(|e| e.origin == AppErrorLogOrigin::LogFile
            && e.message.contains("pre-sqlite crash")
            && !e.message.contains("ghp_1234567890abcdef123456")),
        "expected redacted clustivo.log tail entry in merged results"
    );

    // 5. ExportDiagnosticReport (Markdown + JSON) redacts secrets & home paths, writes 0600 file.
    for fmt in [
        DiagnosticExportFormat::Markdown,
        DiagnosticExportFormat::Json,
    ] {
        backend
            .execute(
                CoreCommand::ExportDiagnosticReport {
                    filter: AppErrorLogFilter::default(),
                    format: fmt,
                    output_path: None,
                    active_view: Some("error_logs".to_owned()),
                    breadcrumbs: vec![DiagnosticBreadcrumb {
                        timestamp_epoch_ms: now_ms,
                        kind: DiagnosticBreadcrumbKind::Nav,
                        summary: "Opened Error Logs from /Users/alice/workspace".to_owned(),
                    }],
                },
                tx.clone(),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let exp_events = drain_events(&mut rx);
        let summary = exp_events
            .iter()
            .find_map(|e| match e {
                CoreEvent::DiagnosticReportExported(s) => Some(s.clone()),
                _ => None,
            })
            .expect("ExportDiagnosticReport must emit DiagnosticReportExported");
        assert_eq!(summary.format, fmt);
        assert!(summary.entry_count >= 2);
        assert!(summary.bytes_written > 0);
        let written = fs::read_to_string(&summary.saved_path).unwrap();
        assert!(!written.contains("/Users/alice"));
        assert!(!written.contains("ghp_1234567890abcdef123456"));
        assert!(!written.contains("eyJhbGciOiJSUzI1NiJ9"));
        assert!(!written.contains("k8s-aws-v1."));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&summary.saved_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // 6. Export retention cap: 33 additional exports still leave <= 30 files in reports dir.
    for _ in 0..33 {
        backend
            .execute(
                CoreCommand::ExportDiagnosticReport {
                    filter: AppErrorLogFilter::default(),
                    format: DiagnosticExportFormat::Markdown,
                    output_path: None,
                    active_view: None,
                    breadcrumbs: Vec::new(),
                },
                tx.clone(),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let _ = drain_events(&mut rx);
    }
    let report_count = fs::read_dir(paths.diagnostic_reports_dir())
        .unwrap()
        .filter_map(Result::ok)
        .count();
    assert!(report_count <= MAX_SAVED_DIAGNOSTIC_REPORTS);

    // 7. ClearAppErrorLogs deletes SQLite rows, truncates clustivo.log, and writes watermark.
    backend
        .execute(
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms: None,
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let clear_events = drain_events(&mut rx);
    let (deleted_rows, cleared_at) = clear_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsCleared {
                deleted_rows,
                cleared_at_epoch_ms,
            } => Some((*deleted_rows, *cleared_at_epoch_ms)),
            _ => None,
        })
        .expect("ClearAppErrorLogs must emit AppErrorLogsCleared");
    assert!(deleted_rows >= 2);
    assert_eq!(load_logs_cleared_after(&paths), Some(cleared_at));

    // Listing right after clear returns 0 entries.
    backend
        .execute(
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let after_clear = drain_events(&mut rx);
    let loaded_after = after_clear
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(entries.clone()),
            _ => None,
        })
        .unwrap();
    assert!(loaded_after.is_empty());

    // 8. OpenAppLogFile on missing file returns clean NotFound error.
    fs::remove_file(&log_file).unwrap();
    let open_err = backend
        .execute(
            CoreCommand::OpenAppLogFile,
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(open_err.kind, ErrorKind::NotFound);
}

#[tokio::test]
async fn mock_backend_seeds_four_entries_and_supports_filter_export_clear_and_noop_open() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend = MockCoreBackend::with_now(1_750_000_000_000).with_paths(paths);
    let (tx, mut rx) = mpsc::channel(32);

    // 1. Verify 4 deterministic seeded entries (including x4 burst K8s 403 error).
    backend
        .execute(
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let events = drain_events(&mut rx);
    let (entries, total) = events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded {
                entries,
                total_stored,
                ..
            } => Some((entries.clone(), *total_stored)),
            _ => None,
        })
        .expect("MockCoreBackend must emit AppErrorLogsLoaded");
    assert_eq!(total, 4);
    assert_eq!(entries.len(), 4);

    let k8s_burst = entries
        .iter()
        .find(|e| e.error_code.as_deref() == Some("K8S_WATCH_403"))
        .expect("seeded K8S_WATCH_403 entry");
    assert_eq!(k8s_burst.occurrence_count, 4);
    assert_eq!(
        k8s_burst.cluster_id.as_ref().map(ClusterId::as_str),
        Some(PROD_CLUSTER_ID)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.error_code.as_deref() == Some("EXEC_AUTH_TIMEOUT")
                && e.severity == AppErrorSeverity::Warn)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.error_code.as_deref() == Some("HELM_DECODE_CRC")
                && e.source == AppErrorSource::Helm
                && e.origin == AppErrorLogOrigin::Database)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.source == AppErrorSource::Updater && e.severity == AppErrorSeverity::Info)
    );

    // 2. Session filter separates live vs history cleanly.
    backend
        .execute(
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter {
                    session: AppErrorSessionFilter::History,
                    ..AppErrorLogFilter::default()
                },
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let hist_events = drain_events(&mut rx);
    let hist_entries = hist_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(entries.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(hist_entries.len(), 1);
    assert_eq!(hist_entries[0].source, AppErrorSource::Helm);

    // 3. ExportDiagnosticReport redacts the seeded Bearer JWT & /Users/operator path.
    backend
        .execute(
            CoreCommand::ExportDiagnosticReport {
                filter: AppErrorLogFilter::default(),
                format: DiagnosticExportFormat::Markdown,
                output_path: None,
                active_view: Some("error_logs".to_owned()),
                breadcrumbs: Vec::new(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let exp_events = drain_events(&mut rx);
    let summary = exp_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::DiagnosticReportExported(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap();
    let content = fs::read_to_string(&summary.saved_path).unwrap();
    assert!(!content.contains("eyJhbGciOiJSUzI1NiJ9"));
    assert!(!content.contains("/Users/operator"));
    assert!(summary.redacted_lines > 0);

    // Prefilled GitHub issue URL respects both Windows & Unix budgets and scrubs secrets.
    let gh_win = build_prefilled_github_issue_url_with_budget(
        k8s_burst,
        &content,
        GITHUB_ISSUE_URL_BUDGET_WINDOWS,
    )
    .unwrap();
    let gh_unix = build_prefilled_github_issue_url_with_budget(
        k8s_burst,
        &content,
        GITHUB_ISSUE_URL_BUDGET_UNIX,
    )
    .unwrap();
    assert!(gh_win.len() <= GITHUB_ISSUE_URL_BUDGET_WINDOWS);
    assert!(gh_unix.len() <= GITHUB_ISSUE_URL_BUDGET_UNIX);

    // 4. OpenAppLogFile is a safe no-op in MockCoreBackend.
    backend
        .execute(
            CoreCommand::OpenAppLogFile,
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // 5. ClearAppErrorLogs empties the mock store.
    backend
        .execute(
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms: None,
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let clear_events = drain_events(&mut rx);
    let deleted = clear_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsCleared { deleted_rows, .. } => Some(*deleted_rows),
            _ => None,
        })
        .unwrap();
    assert_eq!(deleted, 4);
}

#[tokio::test]
async fn real_backend_unwatch_disconnected_cluster_is_clean_and_ai_config_persists_live() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    paths.ensure_private_dirs().unwrap();
    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let (tx, mut rx) = mpsc::channel(32);

    // 1. UnwatchResourceKind on never-connected clusters must succeed with ZERO error logs.
    for id in ["fspa-uat-v2", "getx-dev", "arn-aws-eks", "cvx-dev-fke"] {
        backend
            .execute(
                CoreCommand::UnwatchResourceKind {
                    cluster_id: ClusterId::from(id),
                    kind: ResourceKindRef::pod(),
                },
                tx.clone(),
                CancellationToken::new(),
            )
            .await
            .expect("UnwatchResourceKind on unconnected cluster must be a clean no-op");
    }
    let events = drain_events(&mut rx);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, CoreEvent::AppErrorLogRecorded(_))),
        "unwatching unconnected clusters must not record any AppErrorLogRecorded entry"
    );

    // 2. Enabling ai_config.enabled via SaveConfig immediately updates live backend config
    //    AND persists to config.toml across reloads.
    assert!(!backend.config().ai_config.enabled);
    let mut next_cfg = backend.config();
    next_cfg.ai_config.enabled = true;
    backend
        .execute(
            CoreCommand::SaveConfig(Box::new(next_cfg)),
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .expect("SaveConfig with ai_config.enabled=true");
    assert!(
        backend.config().ai_config.enabled,
        "live backend config must reflect ai_config.enabled=true immediately"
    );
    let reloaded = clustivo_platform::load_config_or_default(&paths).unwrap();
    assert!(
        reloaded.ai_config.enabled,
        "config.toml must persist ai_config.enabled=true"
    );
}

#[tokio::test]
async fn real_backend_suppresses_unconnected_navigation_races_but_records_real_connect_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    paths.ensure_private_dirs().unwrap();
    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let cid = ClusterId::from("never-connected-prod");

    // 1. Cluster-scoped queries against an unconnected cluster MUST still return Err(Network)
    //    to the caller, while emitting ZERO AppErrorLogRecorded events and persisting 0 rows.
    for (label, cmd) in [
        (
            "InspectWebhooks",
            CoreCommand::InspectWebhooks {
                cluster_id: cid.clone(),
            },
        ),
        (
            "ProbeControlPlane",
            CoreCommand::ProbeControlPlane {
                cluster_id: cid.clone(),
            },
        ),
        (
            "FetchResourceFull",
            CoreCommand::FetchResourceFull {
                key: clustivo_types::ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "ephemeral-pod".to_owned(),
                    uid: clustivo_types::ResourceUid::default(),
                },
                strip_managed_fields: true,
            },
        ),
        (
            "EvaluateRbac",
            CoreCommand::EvaluateRbac {
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
            },
        ),
    ] {
        let err = backend
            .execute(cmd, tx.clone(), CancellationToken::new())
            .await
            .expect_err("unconnected cluster query must return Err");
        assert_eq!(err.kind, ErrorKind::Network, "{label} wrong error kind");
        assert!(
            err.message.contains("is not connected"),
            "{label} unexpected error message: {}",
            err.message
        );
    }

    let race_events = drain_events(&mut rx);
    assert!(
        !race_events
            .iter()
            .any(|e| matches!(e, CoreEvent::AppErrorLogRecorded(_))),
        "unconnected cluster navigation races must NOT spam AppErrorLogRecorded"
    );

    // Confirm SQLite app_error_logs stayed completely empty.
    backend
        .execute(
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let list_events = drain_events(&mut rx);
    let sqlite_rows = list_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(
                entries
                    .iter()
                    .filter(|en| en.origin == AppErrorLogOrigin::Live)
                    .count(),
            ),
            _ => None,
        })
        .expect("expected AppErrorLogsLoaded");
    assert_eq!(
        sqlite_rows, 0,
        "unconnected cluster navigation races must NOT persist to SQLite"
    );

    // 2. Real explicit ConnectCluster failure MUST emit ClusterStateChanged AND record in SQLite.
    let connect_err = backend
        .execute(
            CoreCommand::ConnectCluster {
                cluster_id: cid.clone(),
            },
            tx.clone(),
            CancellationToken::new(),
        )
        .await
        .expect_err("ConnectCluster on unknown cluster must fail");
    assert_ne!(connect_err.kind, ErrorKind::Cancelled);
    let connect_events = drain_events(&mut rx);
    assert!(
        connect_events.iter().any(|e| matches!(
            e,
            CoreEvent::ClusterStateChanged { cluster_id, state, .. }
                if cluster_id == &cid
                    && matches!(
                        state,
                        clustivo_types::ClusterConnectionState::Error(_)
                            | clustivo_types::ClusterConnectionState::SignInNeeded(_)
                    )
        )),
        "ConnectCluster failure must emit ClusterStateChanged::Error or SignInNeeded"
    );
    assert!(
        connect_events
            .iter()
            .any(|e| matches!(e, CoreEvent::AppErrorLogRecorded(_))),
        "real ConnectCluster failure must ALWAYS emit AppErrorLogRecorded"
    );
}

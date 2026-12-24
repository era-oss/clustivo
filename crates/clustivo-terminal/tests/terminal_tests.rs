//! Comprehensive tests for `clustivo-terminal` (VT emulator, key encoding, remote stream
//! bridge, deterministic PTY echo, and Stern-style multi-pod `LogEngine`).

use std::sync::Arc;
use std::time::Duration;

use clustivo_terminal::{
    AnsiSpan, EphemeralKubeconfigAuth, EphemeralKubeconfigExec, EphemeralKubeconfigGuard,
    EphemeralKubeconfigSpec, KeyModifiers, LocalPtyConfig, LocalPtyTransport, LogEngine,
    LogExportFormat, LogFilter, LogFilterMode, LogViewOptions, RemoteStreamTransport,
    RemoteTerminalOptions, TerminalKey, TerminalManager, TerminalOutputSignal, TerminalSession,
    TerminalTransport, build_raw_lines_clipboard, color_index_for_pod, color_rgb, detect_severity,
    encode_bracketed_paste, encode_key, hydrate_login_path, looks_like_json, merge_env_for_pty,
    parse_ansi_spans, parse_relative_since_seconds, pretty_format_json_line,
    render_single_context_kubeconfig, render_single_context_kubeconfig_with_auth,
    strip_and_parse_ansi,
};
use clustivo_types::{LogSeverity, LogStreamId, TerminalSessionId, TerminalSize, VtColor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn emulator_renders_ansi_styles_colors_title_and_resize() {
    let session = TerminalSession::new(TerminalSize { cols: 40, rows: 10 });
    session.process_bytes(
        b"\x1b]0;pod-shell\x07\x1b[1;3;4;7;38;2;255;120;40;48;5;236mHello\x1b[0m World",
    );

    let snap = session.snapshot();
    assert_eq!(snap.title, "pod-shell");
    assert_eq!(snap.row_text(0), "Hello World");
    assert_eq!(snap.cursor_col, 11);
    assert_eq!(snap.cursor_row, 0);

    let first = &snap.rows[0][0];
    assert_eq!(first.ch, 'H');
    assert_eq!(first.fg, VtColor::Rgb([255, 120, 40]));
    assert_eq!(first.bg, VtColor::Indexed(236));
    assert!(first.flags.bold());
    assert!(first.flags.italic());
    assert!(first.flags.underline());
    assert!(first.flags.inverse());

    let space_after = &snap.rows[0][6];
    assert_eq!(space_after.ch, 'W');
    assert!(!space_after.flags.bold());

    // Selection round-trip
    session.set_selection(0, 0, 4, 0);
    assert_eq!(session.selection_text().as_deref(), Some("Hello"));
    assert!(session.snapshot().selection.is_some());
    session.clear_selection();
    assert!(session.selection_text().is_none());

    // Alternate screen & bracketed paste detection
    session.process_bytes(b"\x1b[?1049h\x1b[H\x1b[?2004h\x1b[?1hALT");
    let alt = session.snapshot();
    assert!(alt.alt_screen);
    assert!(alt.bracketed_paste);
    assert!(alt.app_cursor);
    assert_eq!(alt.row_text(0), "ALT");
    assert_eq!(
        session.encode_paste("echo hi"),
        b"\x1b[200~echo hi\x1b[201~".to_vec()
    );
    assert_eq!(
        session.encode_key(TerminalKey::Up, KeyModifiers::default()),
        b"\x1bOA".to_vec()
    );

    // Exit alt screen & resize cleanly
    session.process_bytes(b"\x1b[?1049l\x1b[?2004l\x1b[?1l");
    session.resize(TerminalSize { cols: 20, rows: 5 });
    let resized = session.snapshot();
    assert_eq!(resized.size, TerminalSize { cols: 20, rows: 5 });
    assert_eq!(resized.rows.len(), 5);
    assert_eq!(resized.rows[0].len(), 20);
    assert!(!resized.alt_screen);
    assert_eq!(resized.row_text(0), "Hello World");
}

#[test]
fn emulator_tracks_scrollback_history() {
    let session = TerminalSession::with_scrollback(TerminalSize { cols: 20, rows: 3 }, 100);
    for i in 0..10 {
        session.process_bytes(format!("line-{i}\r\n").as_bytes());
    }
    let bottom = session.snapshot();
    assert!(bottom.scrollback_len >= 7);
    assert_eq!(bottom.display_offset, 0);

    session.scroll_display(5);
    let scrolled = session.snapshot();
    assert_eq!(scrolled.display_offset, 5);
    assert!(scrolled.row_text(0).starts_with("line-"));

    session.scroll_to_bottom();
    assert_eq!(session.snapshot().display_offset, 0);
}

#[test]
fn key_encoder_covers_control_navigation_fn_and_paste() {
    let none = KeyModifiers::default();
    let ctrl = KeyModifiers { ctrl: true, ..none };
    let shift = KeyModifiers {
        shift: true,
        ..none
    };

    assert_eq!(encode_key(TerminalKey::Char('c'), ctrl, false), b"\x03");
    assert_eq!(encode_key(TerminalKey::Char('d'), ctrl, false), b"\x04");
    assert_eq!(encode_key(TerminalKey::Char('l'), ctrl, false), b"\x0c");
    assert_eq!(encode_key(TerminalKey::Up, none, false), b"\x1b[A");
    assert_eq!(encode_key(TerminalKey::Down, none, false), b"\x1b[B");
    assert_eq!(encode_key(TerminalKey::Right, none, false), b"\x1b[C");
    assert_eq!(encode_key(TerminalKey::Left, none, false), b"\x1b[D");
    assert_eq!(encode_key(TerminalKey::Up, none, true), b"\x1bOA");
    assert_eq!(encode_key(TerminalKey::Home, none, false), b"\x1b[H");
    assert_eq!(encode_key(TerminalKey::End, none, false), b"\x1b[F");
    assert_eq!(encode_key(TerminalKey::PageUp, none, false), b"\x1b[5~");
    assert_eq!(encode_key(TerminalKey::PageDown, none, false), b"\x1b[6~");
    assert_eq!(encode_key(TerminalKey::Delete, none, false), b"\x1b[3~");
    assert_eq!(encode_key(TerminalKey::Tab, shift, false), b"\x1b[Z");
    assert_eq!(encode_key(TerminalKey::F(1), none, false), b"\x1bOP");
    assert_eq!(encode_key(TerminalKey::F(4), none, false), b"\x1bOS");
    assert_eq!(encode_key(TerminalKey::F(5), none, false), b"\x1b[15~");
    assert_eq!(encode_key(TerminalKey::F(12), none, false), b"\x1b[24~");
    assert_eq!(encode_bracketed_paste("abc", false), b"abc");
    assert_eq!(
        encode_bracketed_paste("abc", true),
        b"\x1b[200~abc\x1b[201~"
    );
}

#[test]
fn remote_stream_bridge_transfers_bytes_and_resize() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let mgr = TerminalManager::new();
        let sid = TerminalSessionId::new("exec-1");
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(client_io);
        let (resize_tx, mut resize_rx) = mpsc::channel(8);
        let (output_tx, mut output_rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();

        mgr.open_remote(
            sid.clone(),
            TerminalSize { cols: 80, rows: 24 },
            reader,
            writer,
            resize_tx,
            Some(output_tx),
            cancel,
        );

        // Send input from TerminalManager -> server side
        mgr.write_input(&sid, b"uname -a\r").await.unwrap();
        let mut recv_buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), server_io.read(&mut recv_buf))
            .await
            .expect("read timeout")
            .expect("read ok");
        assert_eq!(&recv_buf[..n], b"uname -a\r");

        // Send output from server side -> emulator grid
        server_io
            .write_all(b"Linux clustivo-pod\r\n")
            .await
            .unwrap();
        let chunk = tokio::time::timeout(Duration::from_secs(2), output_rx.recv())
            .await
            .expect("output timeout")
            .expect("output chunk");
        assert!(String::from_utf8_lossy(&chunk).contains("Linux clustivo-pod"));
        let snap = mgr.rich_snapshot(&sid).expect("snapshot");
        assert_eq!(snap.row_text(0), "Linux clustivo-pod");

        // Resize propagates cleanly
        let new_size = TerminalSize {
            cols: 100,
            rows: 40,
        };
        mgr.resize(&sid, new_size).await.unwrap();
        let received_resize = tokio::time::timeout(Duration::from_secs(2), resize_rx.recv())
            .await
            .expect("resize timeout")
            .expect("resize event");
        assert_eq!(received_resize, new_size);

        mgr.close(&sid).await.unwrap();
        assert!(mgr.snapshot(&sid).is_none());
    });
}

#[test]
fn local_pty_echo_and_env_injection() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
        let (output_tx, mut output_rx) = mpsc::channel(64);

        #[cfg(windows)]
        let config = LocalPtyConfig {
            shell: Some("cmd.exe".to_owned()),
            args: vec![
                "/C".to_owned(),
                "echo CLUSTIVO_ECHO:%CLUSTIVO_CONTEXT%:%CLUSTIVO_NAMESPACE%".to_owned(),
            ],
            context_name: Some("dev-ctx".to_owned()),
            namespace: Some("apps".to_owned()),
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };

        #[cfg(not(windows))]
        let config = LocalPtyConfig {
            shell: Some("/bin/sh".to_owned()),
            args: vec![
                "-c".to_owned(),
                "printf 'CLUSTIVO_ECHO:%s:%s\\r\\n' \"$CLUSTIVO_CONTEXT\" \"$CLUSTIVO_NAMESPACE\""
                    .to_owned(),
            ],
            context_name: Some("dev-ctx".to_owned()),
            namespace: Some("apps".to_owned()),
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };

        let transport = LocalPtyTransport::spawn(&config, session.clone(), Some(output_tx))
            .expect("spawn local PTY");

        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let expected = "CLUSTIVO_ECHO:dev-ctx:apps";
        while tokio::time::Instant::now() < deadline
            && !collected.contains(expected)
            && !snapshot_contains_text(&session, expected)
        {
            match tokio::time::timeout(Duration::from_millis(200), output_rx.recv()).await {
                Ok(Some(chunk)) => collected.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(None) => break,
                Err(_) => continue,
            }
        }

        assert!(
            collected.contains(expected) || snapshot_contains_text(&session, expected),
            "expected injected env echo in PTY output, got raw={collected:?}, screen={:?}",
            snapshot_non_empty_rows(&session)
        );
        transport.close().expect("close PTY cleanly");
        assert!(transport.is_closed());
    });
}

#[test]
fn log_engine_ring_buffer_merges_filters_ansi_and_exports() {
    let engine = LogEngine::with_limits(5, 64 * 1024);
    let sid = LogStreamId::new("pods-payments");

    // Deterministic pod colors
    let c1 = color_index_for_pod("api-1", "app");
    let c2 = color_index_for_pod("api-1", "app");
    assert_eq!(c1, c2);
    assert_ne!(color_rgb(c1), [0, 0, 0]);

    // ANSI SGR parsing
    let (plain, spans) = parse_ansi_spans("\x1b[1;31mERROR\x1b[0m \x1b[38;2;10;20;30mconn\x1b[0m");
    assert_eq!(plain, "ERROR conn");
    assert_eq!(spans.len(), 2);
    assert!(spans[0].bold());
    assert_eq!(spans[0].fg_rgb(), Some([224, 108, 117]));
    assert_eq!(spans[1].fg_rgb(), Some([10, 20, 30]));

    // JSON & severity detection
    assert!(looks_like_json(r#"{"level":"warn","msg":"slow query"}"#));
    assert_eq!(
        detect_severity(r#"{"level":"warn","msg":"slow query"}"#, true),
        LogSeverity::Warn
    );
    assert_eq!(
        detect_severity("FATAL: panic occurred", false),
        LogSeverity::Fatal
    );
    assert_eq!(
        detect_severity("DEBUG cache hit", false),
        LogSeverity::Debug
    );

    // Ingest out-of-order timestamps across two pods; verify cap at 5 lines.
    engine.ingest_raw(
        &sid,
        "api-1",
        "app",
        "evicted line 0",
        Some("2026-02-01T00:00:00Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-2",
        "app",
        "INFO healthz ok",
        Some("2026-02-01T00:00:03Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-1",
        "app",
        "\x1b[31mERROR db timeout\x1b[0m",
        Some("2026-02-01T00:00:02Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-2",
        "sidecar",
        r#"{"level":"warn","msg":"retry backoff"}"#,
        Some("2026-02-01T00:00:01Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-1",
        "app",
        "INFO startup complete",
        Some("2026-02-01T00:00:04Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-3",
        "app",
        "DEBUG trace payload",
        Some("2026-02-01T00:00:05Z".to_owned()),
        true,
    );

    assert_eq!(engine.line_count(&sid), 5);
    let merged = engine.merged_lines(&sid);
    assert_eq!(
        merged[0].timestamp_rfc3339.as_deref(),
        Some("2026-02-01T00:00:01Z")
    );
    assert_eq!(
        merged[4].timestamp_rfc3339.as_deref(),
        Some("2026-02-01T00:00:05Z")
    );
    assert!(merged[4].pod_terminated);

    // Substring filter (memchr)
    let sub = engine.search(&sid, "db timeout");
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].severity, LogSeverity::Error);

    // Regex filter + exclude regex
    let rx = engine.filter(
        &sid,
        &LogFilter {
            query: r"INFO|ERROR".to_owned(),
            mode: LogFilterMode::Regex,
            exclude_regex: Some("healthz".to_owned()),
            ..LogFilter::default()
        },
    );
    assert_eq!(rx.len(), 2);

    // Fuzzy filter (nucleo-matcher)
    let fuzzy = engine.filter(
        &sid,
        &LogFilter {
            query: "rtrybkff".to_owned(),
            mode: LogFilterMode::Fuzzy,
            ..LogFilter::default()
        },
    );
    assert_eq!(fuzzy.len(), 1);
    assert!(fuzzy[0].is_json);

    // Severity floor filter
    let warns = engine.filter(
        &sid,
        &LogFilter {
            min_severity: Some(LogSeverity::Warn),
            ..LogFilter::default()
        },
    );
    assert_eq!(warns.len(), 2);

    // View options toggles
    engine.set_view_options(
        &sid,
        LogViewOptions {
            follow: false,
            paused: true,
            wrap: true,
            show_timestamps: false,
        },
    );
    assert!(engine.view_options(&sid).paused);

    // Plain-text export respects show_timestamps = false
    let plain_export = engine.export(&sid, LogExportFormat::PlainText);
    assert!(plain_export.contains("[api-1/app] ERROR db timeout"));
    assert!(!plain_export.contains("2026-02-01T00:00:02Z"));

    // NDJSON export emits one JSON object per line with expected fields
    let ndjson = engine.export(&sid, LogExportFormat::Ndjson);
    let ndjson_lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(ndjson_lines.len(), 5);
    assert!(
        ndjson_lines
            .iter()
            .all(|l| l.starts_with('{') && l.ends_with('}'))
    );
    assert!(
        ndjson_lines
            .iter()
            .any(|l| l.contains("\"severity\":\"error\"") && l.contains("db timeout"))
    );
    assert!(
        ndjson_lines
            .iter()
            .any(|l| l.contains("\\\"level\\\":\\\"warn\\\""))
    );

    // Byte-limit eviction
    let byte_engine = LogEngine::with_limits(100, 200);
    let bsid = LogStreamId::new("byte-capped");
    for i in 0..10 {
        byte_engine.ingest_raw(
            &bsid,
            "p",
            "c",
            &format!("msg-{i}-{}", "x".repeat(40)),
            None,
            false,
        );
    }
    assert!(byte_engine.line_count(&bsid) < 10);
}

#[test]
fn ephemeral_kubeconfig_guard_sets_permissions_redacts_secrets_and_cleans_up_on_drop() {
    let spec = EphemeralKubeconfigSpec {
        context_name: "prod-eu".to_owned(),
        cluster_name: Some("eks-prod-eu".to_owned()),
        server: "https://eks.example.com".to_owned(),
        namespace: Some("payments".to_owned()),
        ca_data_b64: Some("RkFLRQ==".to_owned()),
        token: Some("super-secret-token-value".to_owned()),
        ..EphemeralKubeconfigSpec::default()
    };

    let spec_debug = format!("{spec:?}");
    assert!(!spec_debug.contains("super-secret-token-value"));

    let yaml = render_single_context_kubeconfig(&spec).expect("render kubeconfig");
    assert!(yaml.contains("current-context: \"prod-eu\""));
    assert!(yaml.contains("namespace: \"payments\""));

    let path = {
        let guard = EphemeralKubeconfigGuard::for_context(&spec).expect("create guard");
        let p = guard.path().to_path_buf();
        assert!(p.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "ephemeral kubeconfig must be 0600 on Unix");
        }

        let guard_debug = format!("{guard:?}");
        assert!(!guard_debug.contains("super-secret-token-value"));
        let on_disk = std::fs::read_to_string(&p).unwrap();
        assert!(on_disk.contains("super-secret-token-value"));
        p
    };

    assert!(
        !path.exists(),
        "ephemeral kubeconfig must be removed automatically on Drop"
    );
}

#[test]
fn pty_env_injection_hydrates_path_prefers_guard_and_redacts_secrets() {
    let spec = EphemeralKubeconfigSpec {
        context_name: "staging".to_owned(),
        server: "https://staging.example.com".to_owned(),
        ..EphemeralKubeconfigSpec::default()
    };
    let guard = Arc::new(EphemeralKubeconfigGuard::for_context(&spec).expect("guard"));

    let mut cfg = LocalPtyConfig {
        kubeconfig_path: Some("/should/not/be/used".into()),
        ephemeral_kubeconfig: Some(Arc::clone(&guard)),
        login_path: Some("/custom/bin:/usr/bin".to_owned()),
        context_name: Some("staging".to_owned()),
        namespace: Some("default".to_owned()),
        ..LocalPtyConfig::default()
    };
    cfg.env.insert("APP_MODE".to_owned(), "debug".to_owned());
    cfg.env
        .insert("MY_API_KEY".to_owned(), "never-log-me".to_owned());
    cfg.secret_env
        .insert("KEYCHAIN_TOKEN".to_owned(), "ultra-secret".to_owned());

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("ultra-secret"));
    assert!(!dbg.contains("never-log-me"));
    assert!(dbg.contains("<redacted>"));
    assert!(dbg.contains("KEYCHAIN_TOKEN"));

    let merged = merge_env_for_pty(&cfg, Some("/fallback/bin"));
    assert_eq!(
        merged.get("KUBECONFIG").map(String::as_str),
        Some(guard.path().to_str().unwrap())
    );
    assert_eq!(merged.get("APP_MODE").map(String::as_str), Some("debug"));
    assert_eq!(
        merged.get("KEYCHAIN_TOKEN").map(String::as_str),
        Some("ultra-secret")
    );
    #[cfg(not(windows))]
    {
        let path_val = merged.get("PATH").expect("PATH present");
        assert!(path_val.starts_with("/custom/bin:/usr/bin"));
        assert!(path_val.contains("/opt/homebrew/bin"));
        let hydrated = hydrate_login_path(Some("/a:/b:/a")).expect("hydrated path");
        assert_eq!(hydrated.matches("/a").count(), 1);
    }
    #[cfg(windows)]
    {
        assert_eq!(
            hydrate_login_path(Some(r"C:\Tools;C:\Windows")).as_deref(),
            Some(r"C:\Tools;C:\Windows")
        );
        assert_eq!(hydrate_login_path(None), None);
    }

    // Also verify end-to-end PTY spawn passes isolated KUBECONFIG & secret_env cleanly.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        // Use a wide viewport so long Windows temp paths (`KC=C:\Users\...\clustivo-kube-...yaml|SEC=tok-42`)
        // never wrap at column 80 inside ConPTY.
        let pty_size = TerminalSize {
            cols: 240,
            rows: 24,
        };
        let session = TerminalSession::new(pty_size);
        let (output_tx, mut output_rx) = mpsc::channel(64);
        #[cfg(not(windows))]
        let mut pty_cfg = LocalPtyConfig {
            shell: Some("/bin/sh".to_owned()),
            args: vec![
                "-c".to_owned(),
                "printf 'KC=%s|SEC=%s\\r\\n' \"$KUBECONFIG\" \"$KEYCHAIN_TOKEN\"".to_owned(),
            ],
            ephemeral_kubeconfig: Some(Arc::clone(&guard)),
            size: pty_size,
            ..LocalPtyConfig::default()
        };
        #[cfg(windows)]
        let mut pty_cfg = LocalPtyConfig {
            shell: Some("cmd.exe".to_owned()),
            args: vec![
                "/C".to_owned(),
                "echo KC=%KUBECONFIG%^|SEC=%KEYCHAIN_TOKEN%".to_owned(),
            ],
            ephemeral_kubeconfig: Some(Arc::clone(&guard)),
            size: pty_size,
            ..LocalPtyConfig::default()
        };
        pty_cfg
            .secret_env
            .insert("KEYCHAIN_TOKEN".to_owned(), "tok-42".to_owned());

        let expected = format!("KC={}|SEC=tok-42", guard.path().display());
        let transport =
            LocalPtyTransport::spawn(&pty_cfg, session.clone(), Some(output_tx)).expect("pty");
        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline
            && !collected.contains(&expected)
            && !snapshot_contains_text(&session, &expected)
        {
            match tokio::time::timeout(Duration::from_millis(200), output_rx.recv()).await {
                Ok(Some(chunk)) => collected.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        assert!(
            collected.contains(&expected) || snapshot_contains_text(&session, &expected),
            "expected `{expected}` in PTY output, got raw={collected:?}, screen={:?}",
            snapshot_non_empty_rows(&session)
        );
        transport.close().expect("close");
    });

    let guard_path = guard.path().to_path_buf();
    drop(guard);
    // File remains alive while `cfg` still holds its Arc clone.
    assert!(guard_path.exists());
    drop(cfg);
    // Removed immediately once the last Arc owner drops.
    assert!(!guard_path.exists());
}

#[test]
fn log_engine_include_exclude_since_json_inspector_and_raw_lines_export() {
    let engine = LogEngine::new();
    let sid = LogStreamId::new("api-logs");

    engine.ingest_raw(
        &sid,
        "api-1",
        "app",
        "GET /healthz 200",
        Some("2026-03-01T12:00:00Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-1",
        "app",
        "\x1b[32mINFO\x1b[0m request ok id=1",
        Some("2026-03-01T12:09:00Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "api-2",
        "app",
        r#"{"level":"error","code":500,"ok":false,"meta":{"route":"/pay"},"msg":"boom\nnow"}"#,
        Some("2026-03-01T12:09:45Z".to_owned()),
        false,
    );

    // Invalid regex must be rejected without clobbering existing pattern.
    engine
        .set_include_pattern(&sid, Some("INFO|error".to_owned()))
        .expect("valid include");
    assert!(
        engine
            .set_include_pattern(&sid, Some("[unclosed".to_owned()))
            .is_err()
    );
    assert_eq!(engine.include_pattern(&sid).as_deref(), Some("INFO|error"));

    engine
        .set_exclude_pattern(&sid, Some("healthz".to_owned()))
        .expect("valid exclude");
    assert!(
        engine
            .set_exclude_pattern(&sid, Some("(".to_owned()))
            .is_err()
    );
    assert_eq!(engine.exclude_pattern(&sid).as_deref(), Some("healthz"));

    // Relative since window parsing & deterministic evaluation at 12:10:00Z.
    assert_eq!(parse_relative_since_seconds("30s"), Some(30));
    assert_eq!(parse_relative_since_seconds("5m"), Some(300));
    assert_eq!(parse_relative_since_seconds("1h"), Some(3_600));
    assert_eq!(parse_relative_since_seconds("2d"), Some(172_800));
    assert_eq!(parse_relative_since_seconds("bogus"), None);

    let since = parse_relative_since_seconds("2m");
    engine.set_since_seconds(&sid, since);
    assert_eq!(engine.since_seconds(&sid), Some(120));

    // 2026-03-01T12:10:00Z in epoch ms (calculated by referencing 12:09:00Z = -60s)
    // Verify via filter with explicit now_epoch_ms for 2026-03-01T12:10:00Z.
    // Days from 1970-01-01 to 2026-03-01 = 20_513 -> 20_513 * 86400 + 12*3600 + 10*60 = 1_772_367_000 s.
    let now_ms = 1_772_367_000_000i64;
    let filtered = engine.filtered_lines_at(&sid, Some(now_ms));
    assert_eq!(filtered.len(), 2);

    // Narrow to last 30s -> only 12:09:45Z JSON error line remains.
    engine.set_since_seconds(&sid, Some(30));
    let recent = engine.filtered_lines_at(&sid, Some(now_ms));
    assert_eq!(recent.len(), 1);
    assert!(recent[0].is_json);

    // Pretty JSON inspector helper.
    let pretty = pretty_format_json_line(&recent[0].plain_text).expect("pretty json");
    assert!(pretty.pretty_json.contains("\n  \"level\": \"error\""));
    assert!(
        pretty
            .pretty_json
            .contains("\n  \"meta\": {\n    \"route\": \"/pay\"\n  }")
    );
    assert_eq!(pretty.fields.len(), 5);
    assert_eq!(pretty.fields[0].key, "level");
    assert_eq!(pretty.fields[0].value, "error");
    assert_eq!(pretty.fields[0].value_type, "string");
    assert_eq!(pretty.fields[1].value, "500");
    assert_eq!(pretty.fields[1].value_type, "number");
    assert_eq!(pretty.fields[2].value, "false");
    assert_eq!(pretty.fields[2].value_type, "boolean");
    assert_eq!(pretty.fields[3].value_type, "object");
    assert_eq!(pretty.fields[4].value, "boom\nnow");
    assert!(pretty_format_json_line("not json").is_none());
    assert!(pretty_format_json_line("[1, 2, 3]").is_none());

    // RawLinesOnly clipboard export strips prefixes, timestamps, and ANSI codes.
    let raw_export = engine.export(&sid, LogExportFormat::RawLinesOnly);
    assert!(!raw_export.contains("[api-1/app]"));
    assert!(!raw_export.contains("2026-03-01"));
    assert!(!raw_export.contains("\x1b["));
    assert_eq!(raw_export.lines().count(), 3);
    assert_eq!(raw_export, engine.export_raw_lines(&sid));
    assert_eq!(
        build_raw_lines_clipboard(&recent),
        r#"{"level":"error","code":500,"ok":false,"meta":{"route":"/pay"},"msg":"boom\nnow"}"#
    );

    let filtered_raw = engine.export_filtered(
        &sid,
        &LogFilter {
            exclude_regex: Some("healthz|boom".to_owned()),
            ..LogFilter::default()
        },
        LogExportFormat::RawLinesOnly,
    );
    assert_eq!(filtered_raw, "INFO request ok id=1");
}

#[test]
fn pty_close_does_not_deadlock_when_pty_stdin_buffer_is_full() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let mgr = Arc::new(TerminalManager::new());
        let sid = TerminalSessionId::new("pty-full-stdin");

        #[cfg(not(windows))]
        let config = LocalPtyConfig {
            shell: Some("/bin/sh".to_owned()),
            args: vec!["-c".to_owned(), "sleep 30".to_owned()],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };
        #[cfg(windows)]
        let config = LocalPtyConfig {
            shell: Some("cmd.exe".to_owned()),
            args: vec!["/C".to_owned(), "ping -n 30 127.0.0.1 >NUL".to_owned()],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };

        mgr.open_local_async(sid.clone(), config, None)
            .await
            .expect("open local PTY");

        // Flood well past kernel PTY input buffer (~4 KiB) and the bounded writer channel
        // while concurrently invoking `TerminalManager::close`.
        let payload = vec![b'A'; 4096];
        let mgr_w = Arc::clone(&mgr);
        let sid_w = sid.clone();
        let write_handle = tokio::spawn(async move {
            for _ in 0..320 {
                drop(mgr_w.write_input(&sid_w, &payload).await);
            }
        });

        let mgr_c = Arc::clone(&mgr);
        let sid_c = sid.clone();
        let close_handle = tokio::spawn(async move { mgr_c.close(&sid_c).await });

        let (write_join, close_join) = tokio::time::timeout(Duration::from_secs(5), async {
            let w = write_handle.await;
            let c = close_handle.await;
            (w, c)
        })
        .await
        .expect("concurrent write_input flood + close must not deadlock");

        write_join.expect("write task join");
        close_join
            .expect("close task join")
            .expect("close must succeed cleanly");
        assert!(mgr.snapshot(&sid).is_none());

        // Also verify `close_all` succeeds cleanly.
        mgr.close_all().await.expect("close_all");
    });
}

#[test]
fn remote_transport_cancel_unblocks_stalled_writer_and_aborts_resize_task() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};

    struct StallingWriter {
        started: Option<tokio::sync::oneshot::Sender<()>>,
        dropped: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl tokio::io::AsyncWrite for StallingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if let Some(tx) = self.started.take() {
                let _sent = tx.send(());
            }
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl Drop for StallingWriter {
        fn drop(&mut self) {
            if let Some(tx) = self.dropped.take() {
                let _sent = tx.send(());
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let (_server_io, client_reader) = tokio::io::duplex(64);
        let (write_started_tx, write_started_rx) = tokio::sync::oneshot::channel();
        let (writer_dropped_tx, writer_dropped_rx) = tokio::sync::oneshot::channel();
        let stalling_writer = StallingWriter {
            started: Some(write_started_tx),
            dropped: Some(writer_dropped_tx),
        };

        let (resize_tx, mut resize_rx) = mpsc::channel::<TerminalSize>(4);
        let resize_task = tokio::spawn(async move { while resize_rx.recv().await.is_some() {} });

        let cleanup_ran = Arc::new(AtomicBool::new(false));
        let cleanup_flag = Arc::clone(&cleanup_ran);
        let cancel = CancellationToken::new();
        let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });

        let transport = RemoteStreamTransport::spawn_with_cleanup(
            client_reader,
            stalling_writer,
            resize_tx,
            session,
            None,
            cancel,
            Some(Box::new(move || {
                cleanup_flag.store(true, Ordering::Release);
            })),
        );

        // Push input so the writer task enters `writer.write_all(&data)` and stalls.
        transport.write_bytes(b"hello-stalled").expect("enqueue");
        tokio::time::timeout(Duration::from_secs(2), write_started_rx)
            .await
            .expect("writer task must reach poll_write")
            .expect("started oneshot");

        // Closing the transport must unblock the stalled writer, drop resize_tx so
        // `resize_task` exits, and invoke the `on_close` cleanup callback.
        transport.close().expect("close transport");

        tokio::time::timeout(Duration::from_secs(2), writer_dropped_rx)
            .await
            .expect("stalled writer task must terminate promptly on close")
            .expect("writer dropped oneshot");

        tokio::time::timeout(Duration::from_secs(2), resize_task)
            .await
            .expect("resize_task must exit once close() drops resize_tx")
            .expect("resize_task join");

        assert!(
            cleanup_ran.load(Ordering::Acquire),
            "on_close cleanup callback must execute on close()"
        );
    });
}

#[test]
fn log_engine_merged_lines_does_not_panic_on_mixed_timestamps_and_none() {
    use clustivo_types::LogSpan;

    let engine = LogEngine::new();
    let sid = LogStreamId::new("mixed-ts-stream");

    // Exact 3-element cycle that panicked under the old non-transitive comparator:
    // (Some(t2), 1), (None, 2), (Some(t1), 3).
    engine.ingest_raw(
        &sid,
        "pod-a",
        "app",
        "line-1-later-ts",
        Some("2026-01-01T00:00:02Z".to_owned()),
        false,
    );
    engine.ingest_raw(&sid, "pod-b", "app", "line-2-no-ts", None, false);
    engine.ingest_raw(
        &sid,
        "pod-a",
        "app",
        "line-3-earlier-ts",
        Some("2026-01-01T00:00:01Z".to_owned()),
        false,
    );

    // Interleave 100 mixed timestamped/untimestamped lines in descending/scrambled order.
    for i in 0..100u32 {
        let ts = if i % 3 == 0 {
            None
        } else {
            let sec = (99 - i) % 60;
            let min = (99 - i) / 60;
            Some(format!("2026-01-01T00:{min:02}:{sec:02}Z"))
        };
        engine.ingest_raw(&sid, "pod-mix", "app", &format!("msg-{i}"), ts, false);
    }

    let merged = engine.merged_lines(&sid);
    assert_eq!(merged.len(), 103);
    for pair in merged.windows(2) {
        let lhs = (pair[0].timestamp_rfc3339.as_deref(), pair[0].seq);
        let rhs = (pair[1].timestamp_rfc3339.as_deref(), pair[1].seq);
        assert!(
            lhs <= rhs,
            "expected strict total order: {lhs:?} <= {rhs:?}"
        );
    }

    // Verify `line_byte_size` accounts for ANSI `LogSpan` memory.
    let styled_sid = LogStreamId::new("ansi-bytes");
    let plain_sid = LogStreamId::new("plain-bytes");
    let styled_raw = "\x1b[31mA\x1b[32mB\x1b[33mC\x1b[34mD\x1b[0m";
    let styled_line = engine.ingest_raw(&styled_sid, "p", "c", styled_raw, None, false);
    assert!(styled_line.spans.len() >= 4);
    let plain_same_len = "x".repeat(styled_raw.len());
    let plain_line = engine.ingest_raw(&plain_sid, "p", "c", &plain_same_len, None, false);
    // Plain line deduplicates `raw_text` (`None`), while styled line stores both `raw_text` and `plain_text`.
    assert!(styled_line.raw_text.is_some());
    assert!(plain_line.raw_text.is_none());
    let styled_payload = styled_line.raw_text.as_ref().map_or(0, |r| r.len())
        + styled_line.plain_text.len()
        + styled_line.spans.len() * std::mem::size_of::<LogSpan>();
    let plain_payload = plain_line.plain_text.len();
    assert_eq!(
        engine.byte_count(&styled_sid) + plain_payload,
        engine.byte_count(&plain_sid) + styled_payload,
        "byte_count must account for spans.len() * size_of::<LogSpan>() and optional raw_text"
    );
}

#[test]
fn pty_and_remote_burst_output_always_notifies_final_frame_after_backpressure() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let mgr = TerminalManager::new();

        // 1. Remote stream heavy burst with consumer paused until the entire burst + EOF finish.
        let remote_sid = TerminalSessionId::new("remote-burst");
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let (reader, writer) = tokio::io::split(client_io);
        let (resize_tx, _resize_rx) = mpsc::channel(4);
        let remote_signal = TerminalOutputSignal::new();
        let cancel = CancellationToken::new();

        mgr.open_remote_with_options(
            remote_sid.clone(),
            TerminalSize { cols: 80, rows: 24 },
            reader,
            writer,
            RemoteTerminalOptions {
                resize_tx,
                output_tx: None,
                output_signal: Some(Arc::clone(&remote_signal)),
                cancel,
                on_close: None,
            },
        );

        let writer_task = tokio::spawn(async move {
            for i in 0..300u32 {
                server_io
                    .write_all(format!("burst-line-{i:04}\r\n").as_bytes())
                    .await
                    .expect("write burst");
            }
            server_io
                .write_all(b"FINAL_REMOTE_SENTINEL\r\n")
                .await
                .expect("write sentinel");
            server_io.shutdown().await.expect("shutdown");
        });
        writer_task.await.expect("writer join");

        let mut saw_remote_sentinel = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let dirty = tokio::time::timeout(Duration::from_secs(1), remote_signal.wait_dirty())
                .await
                .expect("wait_dirty timeout");
            if let Some(snap) = mgr.rich_snapshot(&remote_sid) {
                for r in 0..snap.rows.len() {
                    if snap.row_text(r).contains("FINAL_REMOTE_SENTINEL") {
                        saw_remote_sentinel = true;
                        break;
                    }
                }
            }
            if saw_remote_sentinel || !dirty {
                break;
            }
        }
        assert!(
            saw_remote_sentinel,
            "coalescing signal must deliver final remote burst frame"
        );
        mgr.close(&remote_sid).await.expect("close remote");

        // 2. Local PTY heavy burst with coalescing signal.
        let pty_sid = TerminalSessionId::new("pty-burst");
        let pty_signal = TerminalOutputSignal::new();
        #[cfg(not(windows))]
        let pty_cfg = LocalPtyConfig {
            shell: Some("/bin/sh".to_owned()),
            args: vec![
                "-c".to_owned(),
                "i=0; while [ $i -lt 300 ]; do printf 'pty-line-%04d\\r\\n' $i; i=$((i+1)); done; printf 'FINAL_PTY_SENTINEL\\r\\n'".to_owned(),
            ],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };
        #[cfg(windows)]
        let pty_cfg = LocalPtyConfig {
            shell: Some("cmd.exe".to_owned()),
            args: vec![
                "/C".to_owned(),
                "(for /L %i in (1,1,300) do @echo pty-line-%i) & echo FINAL_PTY_SENTINEL"
                    .to_owned(),
            ],
            size: TerminalSize { cols: 80, rows: 24 },
            ..LocalPtyConfig::default()
        };

        mgr.open_local_with_notify(pty_sid.clone(), pty_cfg, Arc::clone(&pty_signal))
            .await
            .expect("open local PTY with notify");

        let mut saw_pty_sentinel = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            let dirty = tokio::time::timeout(Duration::from_secs(5), pty_signal.wait_dirty())
                .await
                .expect("pty wait_dirty timeout");
            if let Some(snap) = mgr.rich_snapshot(&pty_sid) {
                for r in 0..snap.rows.len() {
                    if snap.row_text(r).contains("FINAL_PTY_SENTINEL") {
                        saw_pty_sentinel = true;
                        break;
                    }
                }
            }
            if saw_pty_sentinel || !dirty {
                break;
            }
        }
        assert!(
            saw_pty_sentinel,
            "coalescing signal must deliver final local PTY burst frame"
        );
        mgr.close(&pty_sid).await.expect("close pty");
    });
}

#[test]
fn emulator_clamps_out_of_bounds_selection_and_sanitizes_bracketed_paste() {
    let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
    session.process_bytes(b"hello terminal\r\n");

    // Out-of-bounds selection coordinates must clamp safely without panicking.
    session.set_selection(500, 500, 999, 999);
    drop(session.selection_text());
    let snap = session.snapshot();
    if let Some(sel) = snap.selection {
        assert!(sel.start_col < 80);
        assert!(sel.start_row < 24);
        assert!(sel.end_col < 80);
        assert!(sel.end_row < 24);
    }

    // Shrinking resize after selection must also remain panic-free.
    session.resize(TerminalSize { cols: 10, rows: 4 });
    drop(session.selection_text());
    let resized = session.snapshot();
    assert_eq!(resized.size, TerminalSize { cols: 10, rows: 4 });

    // Embedded bracketed-paste end/start markers (including nested attempts) must be stripped.
    let encoded = encode_bracketed_paste("safe\x1b[201~evil\r", true);
    assert_eq!(encoded, b"\x1b[200~safeevil\r\x1b[201~");

    let nested = encode_bracketed_paste("a\x1b[20\x1b[201~1~b\x1b[200~c", true);
    assert_eq!(nested, b"\x1b[200~abc\x1b[201~");
}

#[test]
fn log_engine_orders_rfc3339_nano_and_mixed_timezones_and_bounds_regex_size() {
    let engine = LogEngine::new();
    let sid = LogStreamId::new("nano-order");

    engine.ingest_raw(
        &sid,
        "pod-a",
        "app",
        "subsecond",
        Some("2026-01-01T00:00:01.100Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "pod-b",
        "app",
        "whole-second",
        Some("2026-01-01T00:00:01Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "pod-c",
        "app",
        "earlier-offset",
        Some("2026-01-01T01:00:00.500+01:00".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "pod-d",
        "app",
        "microsecond",
        Some("2026-01-01T00:00:01.000000005Z".to_owned()),
        false,
    );

    let merged = engine.merged_lines(&sid);
    let messages: Vec<&str> = merged.iter().map(|l| l.plain_text.as_str()).collect();
    assert_eq!(
        messages,
        vec!["earlier-offset", "whole-second", "microsecond", "subsecond"]
    );

    // Oversized regex compilation must be rejected cleanly by size_limit(1 << 20).
    let huge_pattern = "a{1000}{1000}";
    assert!(
        engine
            .set_include_pattern(&sid, Some(huge_pattern.to_owned()))
            .is_err()
    );
    let filtered = engine.filter(
        &sid,
        &LogFilter {
            query: huge_pattern.to_owned(),
            mode: LogFilterMode::Regex,
            ..LogFilter::default()
        },
    );
    assert!(filtered.is_empty());
}

fn snapshot_contains_text(session: &TerminalSession, needle: &str) -> bool {
    let snap = session.snapshot();
    (0..snap.rows.len()).any(|r| snap.row_text(r).contains(needle))
}

fn snapshot_non_empty_rows(session: &TerminalSession) -> Vec<String> {
    let snap = session.snapshot();
    (0..snap.rows.len())
        .map(|r| snap.row_text(r))
        .filter(|line| !line.is_empty())
        .collect()
}

#[test]
fn emulator_dsr_query_emits_cursor_position_reply() {
    let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
    session.process_bytes(b"\x1b[6n");
    assert_eq!(session.drain_pty_writes(), vec![b"\x1b[1;1R".to_vec()]);
    assert!(session.drain_pty_writes().is_empty());

    // Advance cursor to row 2, column 4 (1-based) and re-query DSR.
    session.process_bytes(b"\r\nabc\x1b[6n");
    assert_eq!(session.drain_pty_writes(), vec![b"\x1b[2;4R".to_vec()]);
}

#[test]
fn remote_transport_dsr_handshake_unblocks_output() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let (reader, writer) = tokio::io::split(client_io);
        let (resize_tx, _resize_rx) = mpsc::channel(4);
        let signal = TerminalOutputSignal::new();
        let cancel = CancellationToken::new();

        let transport = RemoteStreamTransport::spawn_with_notify(
            reader,
            writer,
            resize_tx,
            session.clone(),
            Arc::clone(&signal),
            cancel,
            None,
        );

        // Simulate Windows ConPTY / shell DSR handshake: emit ESC[6n and wait for ESC[1;1R
        // before emitting the payload.
        let peer = tokio::spawn(async move {
            server_io.write_all(b"\x1b[6n").await.expect("send DSR");
            let mut reply = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(2), server_io.read_exact(&mut reply))
                .await
                .expect("DSR reply timeout")
                .expect("read DSR reply");
            assert_eq!(&reply, b"\x1b[1;1R");
            server_io
                .write_all(b"UNBLOCKED_AFTER_DSR\r\n")
                .await
                .expect("send payload");
            server_io.shutdown().await.expect("shutdown peer");
        });

        peer.await.expect("peer join");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline
            && !snapshot_contains_text(&session, "UNBLOCKED_AFTER_DSR")
        {
            let dirty = tokio::time::timeout(Duration::from_secs(1), signal.wait_dirty())
                .await
                .expect("wait_dirty timeout");
            if !dirty {
                break;
            }
        }
        assert!(
            snapshot_contains_text(&session, "UNBLOCKED_AFTER_DSR"),
            "expected post-DSR payload, got {:?}",
            snapshot_non_empty_rows(&session)
        );
        transport.close().expect("close transport");
    });
}

#[test]
fn ephemeral_kubeconfig_renders_exec_plugin_token_certs_and_tls_flags() {
    // 1. Exec plugin + token + client cert/key data + insecure_skip_tls_verify
    let spec = EphemeralKubeconfigSpec {
        context_name: "eks-prod".to_owned(),
        cluster_name: Some("arn:aws:eks:us-east-1:123456789012:cluster/prod".to_owned()),
        server: "https://eks-prod.example.com".to_owned(),
        namespace: Some("checkout".to_owned()),
        ca_data_b64: Some("IGNORED_WHEN_INSECURE".to_owned()),
        insecure_skip_tls_verify: true,
        ..EphemeralKubeconfigSpec::default()
    };
    let exec = EphemeralKubeconfigExec::new("client.authentication.k8s.io/v1beta1", "aws")
        .with_args(["eks", "get-token", "--cluster-name", "prod"])
        .with_env("AWS_PROFILE", "prod-ro")
        .with_env("AWS_SECRET_TOKEN", "top-secret-env-value")
        .with_interactive_mode("IfAvailable")
        .with_provide_cluster_info(false);

    let auth = EphemeralKubeconfigAuth::default()
        .with_token("bearer-tok-xyz")
        .with_client_cert_data("Q0VSVF9EQVRB", "S0VZX0RBVEE=")
        .with_exec(exec);

    // Ensure Debug redacts secret token, cert/key data, and exec env values.
    let auth_dbg = format!("{auth:?}");
    assert!(!auth_dbg.contains("bearer-tok-xyz"));
    assert!(!auth_dbg.contains("Q0VSVF9EQVRB"));
    assert!(!auth_dbg.contains("S0VZX0RBVEE="));
    assert!(!auth_dbg.contains("top-secret-env-value"));
    assert!(auth_dbg.contains("AWS_PROFILE"));

    let yaml = render_single_context_kubeconfig_with_auth(&spec, &auth).expect("render with auth");
    assert!(yaml.contains("insecure-skip-tls-verify: true"));
    assert!(
        !yaml.contains("certificate-authority-data"),
        "insecure-skip-tls-verify must not emit certificate-authority-data"
    );
    assert!(yaml.contains("token: \"bearer-tok-xyz\""));
    assert!(yaml.contains("client-certificate-data: \"Q0VSVF9EQVRB\""));
    assert!(yaml.contains("client-key-data: \"S0VZX0RBVEE=\""));
    assert!(yaml.contains("exec:\n"));
    assert!(yaml.contains("apiVersion: \"client.authentication.k8s.io/v1beta1\""));
    assert!(yaml.contains("command: \"aws\""));
    assert!(yaml.contains("- \"--cluster-name\""));
    assert!(yaml.contains("name: \"AWS_PROFILE\""));
    assert!(yaml.contains("value: \"prod-ro\""));
    assert!(yaml.contains("interactiveMode: \"IfAvailable\""));
    assert!(yaml.contains("provideClusterInfo: false"));

    // 2. File-based client cert/key + file-based CA + guard lifecycle
    let spec_files = EphemeralKubeconfigSpec {
        context_name: "onprem".to_owned(),
        server: "https://10.0.0.10:6443".to_owned(),
        ..EphemeralKubeconfigSpec::default()
    };
    let auth_files = EphemeralKubeconfigAuth::default()
        .with_certificate_authority("/etc/k8s/ca.crt")
        .with_client_cert_files("/etc/k8s/client.crt", "/etc/k8s/client.key");
    let yaml_files = render_single_context_kubeconfig_with_auth(&spec_files, &auth_files)
        .expect("render file-based auth");
    assert!(yaml_files.contains("certificate-authority: \"/etc/k8s/ca.crt\""));
    assert!(yaml_files.contains("client-certificate: \"/etc/k8s/client.crt\""));
    assert!(yaml_files.contains("client-key: \"/etc/k8s/client.key\""));

    let guard_path = {
        let guard =
            EphemeralKubeconfigGuard::for_context_with_auth(&spec, &auth).expect("guard with auth");
        let p = guard.path().to_path_buf();
        let disk = std::fs::read_to_string(&p).expect("read guard file");
        assert!(disk.contains("apiVersion: \"client.authentication.k8s.io/v1beta1\""));
        p
    };
    assert!(!guard_path.exists());

    // 3. Reject invalid exec plugin stanza missing command or api_version
    let bad_exec_auth = EphemeralKubeconfigAuth::default().with_exec(EphemeralKubeconfigExec::new(
        "client.authentication.k8s.io/v1",
        "",
    ));
    assert!(render_single_context_kubeconfig_with_auth(&spec_files, &bad_exec_auth).is_err());

    let bad_api_auth =
        EphemeralKubeconfigAuth::default().with_exec(EphemeralKubeconfigExec::new("", "aws"));
    assert!(render_single_context_kubeconfig_with_auth(&spec_files, &bad_api_auth).is_err());
}

#[test]
fn strip_and_parse_ansi_handles_reset_256_color_and_truecolor_and_pod_color_hashing() {
    // SGR reset (both `\x1b[0m` and bare `\x1b[m`), 256-color fg/bg (`38;5;N`, `48;5;N`),
    // grayscale 256-color (`38;5;240`), and truecolor fg/bg (`38;2;R;G;B`, `48;2;R;G;B`).
    let raw = "\x1b[1;38;5;196mRED256\x1b[0m plain \x1b[38;5;240;48;5;21mGRAY\x1b[m \x1b[38;2;12;34;56;48;2;200;150;100mTRUE\x1b[0m";
    let (plain, spans): (String, Vec<AnsiSpan>) = strip_and_parse_ansi(raw);
    assert_eq!(plain, "RED256 plain GRAY TRUE");
    assert_eq!(strip_and_parse_ansi(raw), parse_ansi_spans(raw));
    assert_eq!(spans.len(), 3);

    // Span 0: bold + 256-color index 196 -> rgb(255, 0, 0)
    assert_eq!(
        &plain[spans[0].start_usize()..spans[0].end_usize()],
        "RED256"
    );
    assert!(spans[0].bold());
    assert_eq!(spans[0].fg_rgb(), Some([255, 0, 0]));
    assert_eq!(spans[0].bg_rgb(), None);

    // Span 1: 256-color grayscale index 240 -> rgb(88, 88, 88), bg index 21 -> rgb(0, 0, 255)
    assert_eq!(&plain[spans[1].start_usize()..spans[1].end_usize()], "GRAY");
    assert!(!spans[1].bold());
    assert_eq!(spans[1].fg_rgb(), Some([88, 88, 88]));
    assert_eq!(spans[1].bg_rgb(), Some([0, 0, 255]));

    // Span 2: truecolor fg + bg
    assert_eq!(&plain[spans[2].start_usize()..spans[2].end_usize()], "TRUE");
    assert_eq!(spans[2].fg_rgb(), Some([12, 34, 56]));
    assert_eq!(spans[2].bg_rgb(), Some([200, 150, 100]));

    // Colon-separated subparameter SGR forms (`38:5:196`, `38:2::10:20:30`)
    let (colon_plain, colon_spans) =
        strip_and_parse_ansi("\x1b[38:5:196mA\x1b[0m\x1b[38:2::10:20:30mB\x1b[0m");
    assert_eq!(colon_plain, "AB");
    assert_eq!(colon_spans.len(), 2);
    assert_eq!(colon_spans[0].fg_rgb(), Some([255, 0, 0]));
    assert_eq!(colon_spans[1].fg_rgb(), Some([10, 20, 30]));

    // Deterministic pod+container color hashing stays within palette and differentiates containers.
    let c_app = color_index_for_pod("checkout-abc", "app");
    assert_eq!(c_app, color_index_for_pod("checkout-abc", "app"));
    assert!(usize::from(c_app) < clustivo_terminal::POD_COLOR_PALETTE.len());
    let distinct_containers: std::collections::BTreeSet<u8> =
        ["app", "envoy", "init-db", "metrics", "fluentbit"]
            .into_iter()
            .map(|c| color_index_for_pod("checkout-abc", c))
            .collect();
    assert!(
        distinct_containers.len() > 1,
        "color_index_for_pod must incorporate container name into hash"
    );
}

#[test]
fn vt_grid_snapshot_tracks_bracketed_paste_and_app_cursor_modes() {
    let session = TerminalSession::new(TerminalSize { cols: 80, rows: 24 });

    let initial = session.vt_snapshot();
    assert!(!initial.bracketed_paste);
    assert!(!initial.app_cursor);

    // Enable bracketed paste (`CSI ?2004h`) only
    session.process_bytes(b"\x1b[?2004h");
    let snap = session.vt_snapshot();
    assert!(snap.bracketed_paste);
    assert!(!snap.app_cursor);

    // Enable DECCKM application cursor keys (`CSI ?1h`)
    session.process_bytes(b"\x1b[?1h");
    let snap = session.vt_snapshot();
    assert!(snap.bracketed_paste);
    assert!(snap.app_cursor);

    // Disable bracketed paste (`CSI ?2004l`), keep app_cursor enabled
    session.process_bytes(b"\x1b[?2004l");
    let snap = session.vt_snapshot();
    assert!(!snap.bracketed_paste);
    assert!(snap.app_cursor);

    // Disable DECCKM (`CSI ?1l`)
    session.process_bytes(b"\x1b[?1l");
    let snap = session.vt_snapshot();
    assert!(!snap.bracketed_paste);
    assert!(!snap.app_cursor);
}

#[test]
fn log_engine_recent_lines_selects_newest_by_timestamp_across_out_of_order_pods() {
    let engine = LogEngine::new();
    let sid = LogStreamId::new("recent-ts-order");
    // Ingest a newer line FIRST, followed by older backfilled lines from another pod.
    engine.ingest_raw(
        &sid,
        "pod-a",
        "app",
        "newest-line",
        Some("2026-01-01T00:00:05.000Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "pod-b",
        "app",
        "oldest-line",
        Some("2026-01-01T00:00:01.000Z".to_owned()),
        false,
    );
    engine.ingest_raw(
        &sid,
        "pod-b",
        "app",
        "middle-line",
        Some("2026-01-01T00:00:03.000Z".to_owned()),
        false,
    );

    let recent = engine.recent_lines(&sid, 2);
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].plain_text, "middle-line");
    assert_eq!(recent[1].plain_text, "newest-line");
}

//! Comprehensive tests for `clustivo-terminal` (VT emulator, key encoding, remote stream
//! bridge, deterministic PTY echo, and Stern-style multi-pod `LogEngine`).

use std::time::Duration;

use clustivo_terminal::{
    KeyModifiers, LocalPtyConfig, LocalPtyTransport, LogEngine, LogExportFormat, LogFilter,
    LogFilterMode, LogViewOptions, TerminalKey, TerminalManager, TerminalSession,
    TerminalTransport, color_index_for_pod, color_rgb, detect_severity, encode_bracketed_paste,
    encode_key, looks_like_json, parse_ansi_spans,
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
    assert!(first.flags.bold);
    assert!(first.flags.italic);
    assert!(first.flags.underline);
    assert!(first.flags.inverse);

    let space_after = &snap.rows[0][6];
    assert_eq!(space_after.ch, 'W');
    assert!(!space_after.flags.bold);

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
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline
            && !collected.contains("CLUSTIVO_ECHO:dev-ctx:apps")
        {
            match tokio::time::timeout(Duration::from_millis(200), output_rx.recv()).await {
                Ok(Some(chunk)) => collected.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(None) => break,
                Err(_) => continue,
            }
        }

        assert!(
            collected.contains("CLUSTIVO_ECHO:dev-ctx:apps"),
            "expected injected env echo in PTY output, got: {collected:?}"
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
    assert!(spans[0].bold);
    assert_eq!(spans[0].fg_rgb, Some([224, 108, 117]));
    assert_eq!(spans[1].fg_rgb, Some([10, 20, 30]));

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

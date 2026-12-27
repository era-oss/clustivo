//! Phase 0 regression tests for `clustivo-k8s`:
//! - `BUG-02` (pool side): `forward_readonly_http` / `validate_readonly_http_path` blocks
//!   `podcertificaterequests` and sensitive resources/subresources.
//! - `BUG-04` + `BUG-06`: `build_container_tar_args`, `download_container_tar_archive`,
//!   `download_container_tar_archive_multi`, and `upload_container_file` enforce remote exec
//!   exit status instead of ignoring `session.join()`.
//! - `BUG-08`: `list_namespaces_fallback` paginates with `limit=500` across `continue` tokens
//!   and `WatchManager` sends `any_semantic()` initial list params (`resourceVersion=0`,
//!   `resourceVersionMatch=NotOlderThan`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use clustivo_k8s::mutations::{
    build_container_tar_args, download_container_tar_archive, download_container_tar_archive_multi,
    upload_container_file,
};
use clustivo_k8s::pool::{ClusterSession, validate_readonly_http_path};
use clustivo_k8s::watch::{NAMESPACE_FALLBACK_PAGE_LIMIT, default_watcher_config};
use clustivo_k8s::{DiscoveryCache, WatchManager};
use clustivo_types::{ClusterId, ErrorKind, ObjectKey, ResourceKindRef, ResourceUid};
use http::Uri;
use kube::Client;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

fn test_client(base_url: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let uri: Uri = base_url.parse()?;
    let cfg = kube::Config::new(uri);
    Ok(Client::try_from(cfg)?)
}

fn pod_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::new(cluster),
        kind: ResourceKindRef::pod(),
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{ns}-{name}")),
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, String, Vec<(String, String)>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    Some((method, target, headers))
}

async fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(stream.write_all(resp.as_bytes()).await);
    drop(stream.flush().await);
}

/// Minimal SHA-1 + Base64 for RFC 6455 WebSocket upgrade responses in local mock server.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode_bytes(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if i + 1 < input.len() {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

fn ws_accept_key(client_key: &str) -> String {
    let mut combined = client_key.trim().as_bytes().to_vec();
    combined.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode_bytes(&sha1_digest(&combined))
}

async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | opcode);
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    drop(stream.write_all(&frame).await);
    drop(stream.flush().await);
}

async fn read_ws_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.ok()?;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = u64::from(hdr[1] & 0x7F);
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from(u16::from_be_bytes(ext));
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext);
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).await.ok()?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

#[derive(Clone)]
struct MockExecResponse {
    stdout_chunks: Vec<Vec<u8>>,
    stderr_chunks: Vec<Vec<u8>>,
    status_json: String,
    wait_for_stdin_close: bool,
}

async fn spawn_mock_exec_server(
    response: MockExecResponse,
) -> Result<(String, Arc<Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let recorded_targets = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_targets);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let resp = response.clone();
            let rec = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let Some((_method, target, headers)) = read_http_request(&mut stream).await else {
                    return;
                };
                rec.lock().await.push(target);
                let ws_key = headers
                    .iter()
                    .find(|(k, _)| k == "sec-websocket-key")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let ws_proto = headers
                    .iter()
                    .find(|(k, _)| k == "sec-websocket-protocol")
                    .map(|(_, v)| v.split(',').next().unwrap_or("v5.channel.k8s.io").trim())
                    .unwrap_or("v5.channel.k8s.io");
                let accept = ws_accept_key(ws_key);
                let upgrade = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {ws_proto}\r\n\r\n"
                );
                if stream.write_all(upgrade.as_bytes()).await.is_err() {
                    return;
                }
                drop(stream.flush().await);

                if resp.wait_for_stdin_close {
                    while let Some((opcode, payload)) = read_ws_frame(&mut stream).await {
                        if opcode == 0x8 {
                            break;
                        }
                        if opcode == 0x2 && payload.first() == Some(&255) {
                            break;
                        }
                    }
                }

                for chunk in &resp.stdout_chunks {
                    let mut frame = Vec::with_capacity(1 + chunk.len());
                    frame.push(1);
                    frame.extend_from_slice(chunk);
                    write_ws_frame(&mut stream, 0x2, &frame).await;
                }
                for chunk in &resp.stderr_chunks {
                    let mut frame = Vec::with_capacity(1 + chunk.len());
                    frame.push(2);
                    frame.extend_from_slice(chunk);
                    write_ws_frame(&mut stream, 0x2, &frame).await;
                }
                let mut status_frame = Vec::with_capacity(1 + resp.status_json.len());
                status_frame.push(3);
                status_frame.extend_from_slice(resp.status_json.as_bytes());
                write_ws_frame(&mut stream, 0x2, &status_frame).await;
                write_ws_frame(&mut stream, 0x8, &[]).await;
            });
        }
    });

    Ok((format!("http://{addr}"), recorded_targets))
}

fn query_pairs(target: &str) -> Vec<(String, String)> {
    let Some((_, qs)) = target.split_once('?') else {
        return Vec::new();
    };
    url::form_urlencoded::parse(qs.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[test]
fn bug02_pool_validate_readonly_http_path_blocks_podcertificaterequests_and_sensitive_paths() {
    let denied = [
        "/apis/certificates.k8s.io/v1alpha1/podcertificaterequests",
        "/apis/certificates.k8s.io/v1alpha1/namespaces/default/podcertificaterequests/req-1",
        "/apis/certificates.k8s.io/v1alpha1/namespaces/default/%70odCertificateRequests",
        "/api/v1/secrets",
        "/api/v1/namespaces/prod/secrets/db-pass",
        "/api/v1/namespaces/prod/%2573ecrets/db-pass",
        "/api/v1/namespaces/default/pods/p1/%2565xec",
        "/api/v1/namespaces/default/%252e%252e/secrets",
        "/api/v1/namespaces/default/%25252573ecrets/db-pass",
        "/api/v1/namespaces/default/pods/p1/exec",
        "/api/v1/namespaces/default/pods/p1/attach",
        "/api/v1/namespaces/default/pods/p1/portforward",
        "/api/v1/namespaces/default/services/s1/proxy",
        "/api/v1/namespaces/default/pods/p1/eviction",
        "/apis/authentication.k8s.io/v1/tokenreviews",
        "/apis/certificates.k8s.io/v1/certificatesigningrequests",
        "/api/v1/namespaces/default/serviceaccounts/ci/token",
        "/api/v1/namespaces/default/../secrets",
        "/api/v1/namespaces/./pods",
        "/api/v1/pods\\exec",
        "/api/v1/pods%00",
        "/api/v1/pods%ZZ",
        "api/v1/pods",
    ];
    for path in denied {
        assert!(
            validate_readonly_http_path(path).is_err(),
            "expected path to be rejected: {path}"
        );
    }

    let allowed = [
        "/version",
        "/api/v1/namespaces/default/pods",
        "/api/v1/namespaces/default/configmaps",
        "/apis/apps/v1/deployments?limit=100",
        // Passed through pool.rs so clustivo-core's k8s_ro_proxy (sole caller) can redact fields
        // while preserving status.conditions.
        "/apis/external-secrets.io/v1beta1/namespaces/default/externalsecrets",
        "/apis/external-secrets.io/v1beta1/clustersecretstores",
        "/apis/external-secrets.io/v1beta1/namespaces/default/secretstores",
        "/apis/bitnami.com/v1alpha1/namespaces/default/sealedsecrets",
    ];
    for path in allowed {
        assert!(
            validate_readonly_http_path(path).is_ok(),
            "expected path to be allowed: {path}"
        );
    }
}

#[tokio::test]
async fn bug02_pool_forward_readonly_http_blocks_podcertificaterequests_before_network()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                if read_http_request(&mut stream).await.is_some() {
                    h.fetch_add(1, Ordering::SeqCst);
                    write_http_json(&mut stream, "200 OK", r#"{"kind":"PodList","items":[]}"#)
                        .await;
                }
            });
        }
    });

    let client = test_client(&format!("http://{addr}"))?;
    let session = ClusterSession::new(
        ClusterId::new("bug02-pool"),
        format!("http://{addr}"),
        client,
    );

    let err = session
        .forward_readonly_http(
            "GET",
            "/apis/certificates.k8s.io/v1alpha1/namespaces/default/podcertificaterequests",
            None,
            64 * 1024,
        )
        .await
        .err()
        .ok_or("podcertificaterequests must be blocked")?;
    assert_eq!(err.kind, ErrorKind::Forbidden);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let (status, _ct, body) = session
        .forward_readonly_http("GET", "/api/v1/namespaces/default/pods", None, 64 * 1024)
        .await?;
    assert_eq!(status, 200);
    assert!(std::str::from_utf8(&body)?.contains("PodList"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn bug04_bug06_build_container_tar_args_multi_path_dedup_and_leading_dash()
-> Result<(), Box<dyn std::error::Error>> {
    let (single_argv, single_paths) = build_container_tar_args(&["/var/log/app.log".to_owned()])?;
    assert_eq!(single_paths, vec!["/var/log/app.log"]);
    assert_eq!(
        single_argv,
        vec!["tar", "cf", "-", "-C", "/var/log", "--", "app.log"]
    );

    let (multi_argv, multi_paths) = build_container_tar_args(&[
        "/var/log/app.log".to_owned(),
        "/etc//hosts".to_owned(),
        "/etc/hosts".to_owned(),
        "/tmp/-weird.txt".to_owned(),
        "   ".to_owned(),
    ])?;
    assert_eq!(
        multi_paths,
        vec!["/var/log/app.log", "/etc/hosts", "/tmp/-weird.txt"]
    );
    assert_eq!(
        multi_argv,
        vec![
            "tar",
            "cf",
            "-",
            "-C",
            "/var/log",
            "app.log",
            "-C",
            "/etc",
            "hosts",
            "-C",
            "/tmp",
            "./-weird.txt",
        ]
    );
    assert!(!multi_argv.iter().any(|a| a == "--"));

    assert!(build_container_tar_args(&[]).is_err());
    assert!(build_container_tar_args(&["  ".to_owned()]).is_err());
    assert!(build_container_tar_args(&["/etc/../shadow".to_owned()]).is_err());
    Ok(())
}

#[tokio::test]
async fn bug06_download_tar_rejects_nonzero_exit_even_with_partial_stdout()
-> Result<(), Box<dyn std::error::Error>> {
    let (url, _targets) = spawn_mock_exec_server(MockExecResponse {
        stdout_chunks: vec![b"partial-tar-header-bytes".to_vec()],
        stderr_chunks: vec![b"tar: /var/log/missing: Cannot stat".to_vec()],
        status_json: json!({
            "metadata": {},
            "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": "command terminated with exit code 2",
            "details": {
                "causes": [{ "reason": "ExitCode", "message": "2" }]
            }
        })
        .to_string(),
        wait_for_stdin_close: false,
    })
    .await?;

    let client = test_client(&url)?;
    let key = pod_key("bug06-dl", "default", "web-0");
    let err = download_container_tar_archive(&client, &key, "app", "/var/log/app.log")
        .await
        .err()
        .ok_or("non-zero tar exit code must return Err and discard partial stdout")?;
    assert!(
        err.message.contains("exit code 2") && err.message.contains("Cannot stat"),
        "unexpected error message: {}",
        err.message
    );
    Ok(())
}

#[tokio::test]
async fn bug04_bug06_download_tar_multi_sends_all_paths_and_succeeds_on_exit_zero()
-> Result<(), Box<dyn std::error::Error>> {
    let expected = b"valid-tar-archive-payload".to_vec();
    let (url, targets) = spawn_mock_exec_server(MockExecResponse {
        stdout_chunks: vec![expected.clone()],
        stderr_chunks: Vec::new(),
        status_json: json!({ "metadata": {}, "status": "Success" }).to_string(),
        wait_for_stdin_close: false,
    })
    .await?;

    let client = test_client(&url)?;
    let key = pod_key("bug04-multi", "default", "web-0");
    let paths = vec!["/var/log/a.log".to_owned(), "/etc/app.conf".to_owned()];
    let bytes = download_container_tar_archive_multi(&client, &key, "app", &paths).await?;
    assert_eq!(bytes, expected);

    let recorded = targets.lock().await;
    let first = recorded.first().ok_or("expected recorded exec request")?;
    let cmds: Vec<String> = query_pairs(first)
        .into_iter()
        .filter(|(k, _)| k == "command")
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        cmds,
        vec![
            "tar", "cf", "-", "-C", "/var/log", "a.log", "-C", "/etc", "app.conf"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn bug06_upload_file_rejects_nonzero_exit_without_stderr_and_succeeds_on_zero()
-> Result<(), Box<dyn std::error::Error>> {
    let (fail_url, _) = spawn_mock_exec_server(MockExecResponse {
        stdout_chunks: Vec::new(),
        stderr_chunks: Vec::new(),
        status_json: json!({
            "metadata": {},
            "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": "command terminated with exit code 1",
            "details": { "causes": [{ "reason": "ExitCode", "message": "1" }] }
        })
        .to_string(),
        wait_for_stdin_close: true,
    })
    .await?;
    let fail_client = test_client(&fail_url)?;
    let key = pod_key("bug06-up", "default", "web-0");
    let err = upload_container_file(&fail_client, &key, "app", "/tmp/cfg.txt", "aGVsbG8=")
        .await
        .err()
        .ok_or("upload with exit code 1 must return Err even with empty stderr")?;
    assert!(
        err.message.contains("exit code 1"),
        "unexpected error message: {}",
        err.message
    );

    let (ok_url, _) = spawn_mock_exec_server(MockExecResponse {
        stdout_chunks: Vec::new(),
        stderr_chunks: Vec::new(),
        status_json: json!({ "metadata": {}, "status": "Success" }).to_string(),
        wait_for_stdin_close: true,
    })
    .await?;
    let ok_client = test_client(&ok_url)?;
    let written =
        upload_container_file(&ok_client, &key, "app", "/tmp/cfg.txt", "aGVsbG8=").await?;
    assert_eq!(written, 5);
    Ok(())
}

#[tokio::test]
async fn bug06_upload_file_surfaces_remote_stderr_when_remote_exits_early()
-> Result<(), Box<dyn std::error::Error>> {
    // Server emits stderr + non-zero Status immediately without waiting for stdin EOF, simulating
    // `cat > /ro/cfg.txt` failing on a read-only filesystem while a large upload is in flight.
    let (url, _) = spawn_mock_exec_server(MockExecResponse {
        stdout_chunks: Vec::new(),
        stderr_chunks: vec![b"sh: can't create /ro/cfg.txt: Read-only file system".to_vec()],
        status_json: json!({
            "metadata": {},
            "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": "command terminated with exit code 1",
            "details": { "causes": [{ "reason": "ExitCode", "message": "1" }] }
        })
        .to_string(),
        wait_for_stdin_close: false,
    })
    .await?;

    let client = test_client(&url)?;
    let key = pod_key("bug06-early", "default", "web-0");
    let big_b64 = base64_encode_bytes(&vec![b'x'; 2 * 1024 * 1024]);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        upload_container_file(&client, &key, "app", "/ro/cfg.txt", &big_b64),
    )
    .await
    .map_err(|_| "upload timed out after 5s instead of surfacing remote stderr")?
    .err()
    .ok_or("early-exiting upload must return Err")?;
    assert!(
        err.message.contains("Read-only file system") && err.message.contains("exit code 1"),
        "expected remote stderr + exit code instead of BrokenPipe, got: {}",
        err.message
    );
    Ok(())
}

#[tokio::test]
async fn bug08_list_namespaces_fallback_paginates_limit_500_across_continue_tokens()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen_queries = Arc::new(Mutex::new(Vec::<(String, Vec<(String, String)>)>::new()));
    let seen_clone = Arc::clone(&seen_queries);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let Some((_method, target, _headers)) = read_http_request(&mut stream).await else {
                    return;
                };
                let pairs = query_pairs(&target);
                let path = target.split('?').next().unwrap_or(&target).to_owned();
                seen.lock().await.push((path.clone(), pairs.clone()));

                if path == "/api/v1/namespaces/ns-denied/pods" {
                    let body = json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "message": "forbidden",
                        "reason": "Forbidden",
                        "code": 403
                    })
                    .to_string();
                    write_http_json(&mut stream, "403 Forbidden", &body).await;
                    return;
                }

                let cont = pairs
                    .iter()
                    .find(|(k, _)| k == "continue")
                    .map(|(_, v)| v.as_str());
                let (item_name, next_token) = match cont {
                    None => ("pod-p1", Some("tok-2")),
                    Some("tok-2") => ("pod-p2", Some("tok-3")),
                    Some("tok-3") => ("pod-p3", None),
                    Some(_) => ("unexpected", None),
                };
                let mut metadata = json!({ "resourceVersion": "10" });
                if let Some(tok) = next_token {
                    metadata["continue"] = json!(tok);
                }
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "PodList",
                    "metadata": metadata,
                    "items": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": item_name,
                            "namespace": "ns-a",
                            "uid": format!("uid-{item_name}"),
                            "resourceVersion": "10"
                        },
                        "status": { "phase": "Running" }
                    }]
                })
                .to_string();
                write_http_json(&mut stream, "200 OK", &body).await;
            });
        }
    });

    let client = test_client(&format!("http://{addr}"))?;
    let manager = WatchManager::new(ClusterId::new("bug08-page"));
    let discovery = DiscoveryCache::new();
    let namespaces = vec!["ns-a".to_owned(), "ns-denied".to_owned()];

    let records = manager
        .list_namespaces_fallback(&client, &discovery, &ResourceKindRef::pod(), &namespaces)
        .await?;
    let mut names: Vec<String> = records.into_iter().map(|r| r.key.name).collect();
    names.sort();
    assert_eq!(names, vec!["pod-p1", "pod-p2", "pod-p3"]);

    let queries = seen_queries.lock().await;
    let ns_a_queries: Vec<&Vec<(String, String)>> = queries
        .iter()
        .filter(|(p, _)| p == "/api/v1/namespaces/ns-a/pods")
        .map(|(_, q)| q)
        .collect();
    assert_eq!(ns_a_queries.len(), 3);
    for q in ns_a_queries {
        let limit = q
            .iter()
            .find(|(k, _)| k == "limit")
            .map(|(_, v)| v.as_str());
        assert_eq!(
            limit,
            Some(NAMESPACE_FALLBACK_PAGE_LIMIT.to_string()).as_deref()
        );
    }
    Ok(())
}

#[tokio::test]
async fn bug08_list_namespaces_fallback_errors_on_repeated_continue_token()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if read_http_request(&mut stream).await.is_some() {
                    let body = json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "10", "continue": "stuck-token" },
                        "items": []
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &body).await;
                }
            });
        }
    });

    let client = test_client(&format!("http://{addr}"))?;
    let manager = WatchManager::new(ClusterId::new("bug08-loop"));
    let err = manager
        .list_namespaces_fallback(
            &client,
            &DiscoveryCache::new(),
            &ResourceKindRef::pod(),
            &["ns-loop".to_owned()],
        )
        .await
        .err()
        .ok_or("repeated continue token must return Err")?;
    assert!(err.message.contains("repeated pagination continue token"));
    Ok(())
}

#[tokio::test]
async fn bug08_list_namespaces_fallback_errors_on_pagination_cycle()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Some((_method, target, _headers)) = read_http_request(&mut stream).await {
                    let pairs = query_pairs(&target);
                    let next_tok = match pairs
                        .iter()
                        .find(|(k, _)| k == "continue")
                        .map(|(_, v)| v.as_str())
                    {
                        None | Some("tok-b") => "tok-a",
                        Some(_) => "tok-b",
                    };
                    let body = json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "10", "continue": next_tok },
                        "items": []
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &body).await;
                }
            });
        }
    });

    let client = test_client(&format!("http://{addr}"))?;
    let manager = WatchManager::new(ClusterId::new("bug08-cycle"));
    let err = manager
        .list_namespaces_fallback(
            &client,
            &DiscoveryCache::new(),
            &ResourceKindRef::pod(),
            &["ns-cycle".to_owned()],
        )
        .await
        .err()
        .ok_or("A->B->A continue token cycle must return Err")?;
    assert!(err.message.contains("repeated pagination continue token"));
    Ok(())
}

#[tokio::test]
async fn bug08_watch_manager_uses_any_semantic_initial_list()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = default_watcher_config();
    assert_eq!(cfg.list_semantic, kube::runtime::watcher::ListSemantic::Any);
    assert_eq!(cfg.page_size, None);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (list_tx, mut list_rx) = mpsc::channel::<Vec<(String, String)>>(4);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = list_tx.clone();
            tokio::spawn(async move {
                let Some((_method, target, _headers)) = read_http_request(&mut stream).await else {
                    return;
                };
                let pairs = query_pairs(&target);
                let is_watch = pairs.iter().any(|(k, v)| k == "watch" && v == "true");
                if is_watch {
                    // Hold watch open briefly until client cancels.
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
                    drop(stream.write_all(resp.as_bytes()).await);
                    drop(stream.flush().await);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else {
                    drop(tx.send(pairs).await);
                    let body = json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": { "resourceVersion": "42" },
                        "items": []
                    })
                    .to_string();
                    write_http_json(&mut stream, "200 OK", &body).await;
                }
            });
        }
    });

    let client = test_client(&format!("http://{addr}"))?;
    let manager = WatchManager::new(ClusterId::new("bug08-watch"));
    let cancel = CancellationToken::new();
    let (tx, _rx) = mpsc::channel(16);
    manager.start_watch(
        client,
        &DiscoveryCache::new(),
        ResourceKindRef::pod(),
        Some("default".to_owned()),
        tx,
        cancel.clone(),
    );

    let pairs = tokio::time::timeout(Duration::from_secs(5), list_rx.recv())
        .await?
        .ok_or("expected initial list request")?;
    let rv = pairs
        .iter()
        .find(|(k, _)| k == "resourceVersion")
        .map(|(_, v)| v.as_str());
    let rv_match = pairs
        .iter()
        .find(|(k, _)| k == "resourceVersionMatch")
        .map(|(_, v)| v.as_str());
    assert_eq!(rv, Some("0"));
    assert_eq!(rv_match, Some("NotOlderThan"));

    cancel.cancel();
    manager.stop_all();
    Ok(())
}

//! Internal zero-extra-dependency async HTTP/1.1 helper for Layer 2 opt-in integrations
//! (Ollama, OpenCost, BYOK OpenAI/Anthropic endpoints).
//!
//! Uses direct `tokio::net::TcpStream` for `http://` endpoints (including localhost and
//! loopback test servers) and safely delegates `https://` endpoints to `curl` via
//! `command_no_window` passing sensitive headers on stdin (`-K -`) so API keys never
//! appear on process `argv`.

use std::process::Stdio;
use std::time::Duration;

use clustivo_platform::process::command_no_window;
use clustivo_types::{AppError, ErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum HTTP response payload accepted by Layer 2 integrations (16 MiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Parsed HTTP response returned by [`http_request`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: String,
}

/// Executes an HTTP or HTTPS request with optional headers and body within `timeout`.
pub async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, AppError> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("http://") {
        http_plain_request(method, rest, headers, body, timeout).await
    } else if trimmed.starts_with("https://") {
        https_curl_request(method, trimmed, headers, body, timeout).await
    } else {
        Err(AppError::validation(format!(
            "unsupported URL scheme (expected http:// or https://): `{trimmed}`"
        )))
    }
}

async fn http_plain_request(
    method: &str,
    without_scheme: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, AppError> {
    let (authority, path_and_query) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    if authority.is_empty() {
        return Err(AppError::validation("HTTP URL missing host"));
    }
    let addr = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| AppError::new(ErrorKind::Network, format!("HTTP connect timeout: {addr}")))?
        .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP connect failed: {e}")))?;

    let body_bytes = body.map_or(&[][..], str::as_bytes);
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: clustivo\r\n"
    );
    let mut has_content_length = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        let safe_k = k.replace(['\r', '\n'], "");
        let safe_v = v.replace(['\r', '\n'], "");
        req.push_str(&format!("{safe_k}: {safe_v}\r\n"));
    }
    if !body_bytes.is_empty() && !has_content_length {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| AppError::new(ErrorKind::Network, "HTTP write timeout"))?
    .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP write failed: {e}")))?;

    let mut raw = Vec::new();
    let mut limited = stream.take(MAX_HTTP_RESPONSE_BYTES as u64);
    tokio::time::timeout(timeout, limited.read_to_end(&mut raw))
        .await
        .map_err(|_| AppError::new(ErrorKind::Network, "HTTP read timeout"))?
        .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP read failed: {e}")))?;

    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, AppError> {
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AppError::new(ErrorKind::Network, "malformed HTTP response headers"))?;
    let header_bytes = &raw[..split_pos];
    let body_raw = &raw[split_pos + 4..];

    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| AppError::new(ErrorKind::Network, "missing HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| AppError::new(ErrorKind::Network, "invalid HTTP status code"))?;

    let is_chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let decoded_body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };

    Ok(HttpResponse {
        status_code,
        body: String::from_utf8_lossy(&decoded_body).into_owned(),
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| AppError::new(ErrorKind::Network, "invalid HTTP chunked length"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end.saturating_add(2);
    }
    Ok(out)
}

async fn https_curl_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, AppError> {
    // Pass URL, headers (including Authorization), and optional body via curl stdin config
    // (`-K -`) so API keys never appear on OS process command lines.
    let mut config_payload = String::new();
    config_payload.push_str(&format!("url = \"{}\"\n", escape_curl_str(url)));
    config_payload.push_str(&format!("request = \"{}\"\n", escape_curl_str(method)));
    for (k, v) in headers {
        let header_line = format!(
            "{}: {}",
            k.replace(['\r', '\n'], ""),
            v.replace(['\r', '\n'], "")
        );
        config_payload.push_str(&format!("header = \"{}\"\n", escape_curl_str(&header_line)));
    }
    if let Some(b) = body {
        config_payload.push_str(&format!("data-raw = \"{}\"\n", escape_curl_str(b)));
    }

    let timeout_secs = timeout.as_secs().max(1).to_string();
    let mut cmd = command_no_window("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--max-time",
        &timeout_secs,
        "--write-out",
        "\n%{http_code}",
        "-K",
        "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("failed spawning `curl` for HTTPS request: {e}"),
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        drop(stdin.write_all(config_payload.as_bytes()).await);
        drop(stdin);
    }

    let output = tokio::time::timeout(timeout + Duration::from_secs(2), child.wait_with_output())
        .await
        .map_err(|_| AppError::new(ErrorKind::Network, "HTTPS request timed out"))?
        .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTPS process error: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::new(
            ErrorKind::Network,
            format!("HTTPS request failed: {stderr}"),
        ));
    }

    let full = String::from_utf8_lossy(&output.stdout);
    let (body_part, code_part) = full.rsplit_once('\n').unwrap_or(("", full.as_ref()));
    let status_code = code_part.trim().parse::<u16>().unwrap_or(200);
    Ok(HttpResponse {
        status_code,
        body: body_part.to_owned(),
    })
}

fn escape_curl_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

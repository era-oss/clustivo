//! Internal zero-extra-dependency async HTTP/1.1 helper for Layer 2 opt-in integrations
//! (Ollama, OpenCost, BYOK OpenAI/Anthropic endpoints).
//!
//! Uses direct `tokio::net::TcpStream` for `http://` endpoints (including localhost and
//! loopback test servers) and safely delegates `https://` endpoints to `curl` via
//! `command_no_window` passing sensitive headers on stdin (`-K -`) so API keys never
//! appear on process `argv`.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use clustivo_platform::process::command_no_window;
use clustivo_types::{AppError, ErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum HTTP response payload accepted by Layer 2 integrations (16 MiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Returns `true` when `url` is an `http://` URL targeting a loopback address (`localhost`,
/// `127.0.0.0/8`, or `[::1]` / `::1`) (`SEC-12`).
#[must_use]
pub fn is_loopback_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.is_empty() {
        return false;
    }
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6, _)) = after_open.split_once(']') else {
            return false;
        };
        ipv6
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn contains_crlf_or_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_http_method(method: &str) -> Result<(), AppError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
        return Err(AppError::validation(format!(
            "invalid HTTP method `{method}`"
        )));
    }
    Ok(())
}

fn validate_http_token_no_ws(label: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() || contains_crlf_or_control(value) || value.chars().any(char::is_whitespace)
    {
        return Err(AppError::validation(format!(
            "invalid HTTP {label}: contains control characters or whitespace"
        )));
    }
    Ok(())
}

fn validate_http_headers(headers: &[(&str, &str)]) -> Result<(), AppError> {
    for (k, v) in headers {
        if k.is_empty()
            || contains_crlf_or_control(k)
            || k.contains(':')
            || k.chars().any(char::is_whitespace)
        {
            return Err(AppError::validation(format!(
                "invalid HTTP header name `{k}`"
            )));
        }
        if contains_crlf_or_control(v) {
            return Err(AppError::validation(format!(
                "invalid HTTP header value for `{k}`: contains control characters"
            )));
        }
    }
    Ok(())
}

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
    validate_http_method(method)?;
    validate_http_headers(headers)?;
    let trimmed = url.trim();
    if contains_crlf_or_control(trimmed) || trimmed.chars().any(char::is_whitespace) {
        return Err(AppError::validation(
            "HTTP URL contains disallowed control characters or whitespace",
        ));
    }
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
    validate_http_token_no_ws("authority", authority)?;
    validate_http_token_no_ws("path", path_and_query)?;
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
        req.push_str(&format!("{k}: {v}\r\n"));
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

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let Some(r) = reader else {
        return Ok((Vec::new(), false));
    };
    let mut buf = Vec::new();
    let mut limited = r.take((limit + 1) as u64);
    limited.read_to_end(&mut buf).await?;
    let exceeded = buf.len() > limit;
    if exceeded {
        buf.truncate(limit);
    }
    Ok((buf, exceeded))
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
        let header_line = format!("{k}: {v}");
        config_payload.push_str(&format!("header = \"{}\"\n", escape_curl_str(&header_line)));
    }
    if let Some(b) = body {
        config_payload.push_str(&format!("data-raw = \"{}\"\n", escape_curl_str(b)));
    }

    let timeout_secs = timeout.as_secs().max(1).to_string();
    let max_filesize = MAX_HTTP_RESPONSE_BYTES.to_string();
    let mut cmd = command_no_window("curl");
    // `-q` MUST be the very first argument so `~/.curlrc` cannot inject `--insecure` or `-L`.
    cmd.args([
        "-q",
        "--globoff",
        "--proto",
        "=https",
        "--max-filesize",
        &max_filesize,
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
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let child = cmd.spawn().map_err(|e| {
        AppError::new(
            ErrorKind::Network,
            format!("failed spawning `curl` for HTTPS request: {e}"),
        )
    })?;

    let ((stdout_bytes, stdout_exceeded), (stderr_bytes, _), status) =
        run_curl_child_with_stdin_timeout(
            child,
            config_payload.as_bytes(),
            timeout + Duration::from_secs(2),
        )
        .await?;

    if stdout_exceeded {
        return Err(AppError::new(
            ErrorKind::Network,
            format!("HTTPS response exceeded max size ({MAX_HTTP_RESPONSE_BYTES} bytes)"),
        ));
    }

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        return Err(AppError::new(
            ErrorKind::Network,
            format!("HTTPS request failed: {stderr}"),
        ));
    }

    let full = String::from_utf8_lossy(&stdout_bytes);
    let (body_part, code_part) = full.rsplit_once('\n').unwrap_or(("", full.as_ref()));
    let status_code = code_part.trim().parse::<u16>().unwrap_or(200);
    Ok(HttpResponse {
        status_code,
        body: body_part.to_owned(),
    })
}

/// Writes `stdin_payload` and drains stdout/stderr concurrently inside `timeout` so a hung
/// subprocess with a large payload cannot deadlock `stdin.write_all` (`CONC-16`).
pub async fn run_curl_child_with_stdin_timeout(
    mut child: tokio::process::Child,
    stdin_payload: &[u8],
    timeout: Duration,
) -> Result<((Vec<u8>, bool), (Vec<u8>, bool), std::process::ExitStatus), AppError> {
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let wait_res = tokio::time::timeout(timeout, async {
        let write_fut = async {
            if let Some(mut stdin) = child_stdin {
                drop(stdin.write_all(stdin_payload).await);
                drop(stdin.shutdown().await);
            }
        };
        let ((), out_res, err_res, status_res) = tokio::join!(
            write_fut,
            read_capped(child_stdout, MAX_HTTP_RESPONSE_BYTES),
            read_capped(child_stderr, 64 * 1024),
            child.wait()
        );
        Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
    })
    .await;

    match wait_res {
        Ok(Ok(tuple)) => Ok(tuple),
        Ok(Err(e)) => Err(AppError::new(
            ErrorKind::Network,
            format!("HTTPS process error: {e}"),
        )),
        Err(_) => {
            drop(child.kill().await);
            drop(child.wait().await);
            Err(AppError::new(ErrorKind::Network, "HTTPS request timed out"))
        }
    }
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

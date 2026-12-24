//! Internal zero-extra-dependency async HTTP/1.1 helper for Layer 2 opt-in integrations
//! (Ollama, OpenCost, BYOK OpenAI/Anthropic endpoints).
//!
//! Uses direct `tokio::net::TcpStream` keep-alive pooling for `http://` endpoints (including
//! localhost and loopback test servers) and routes `https://` endpoints through
//! `clustivo_platform::sync_transport::pooled_http_request` (shared `ureq::Agent` + `rustls`
//! platform verifier) inside `tokio::task::spawn_blocking` so HTTPS never spawns `curl`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use clustivo_platform::sync_transport::pooled_http_request;
use clustivo_types::{AppError, ErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum HTTP response payload accepted by Layer 2 integrations (16 MiB).
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDLE_CONNS_PER_HOST: usize = 4;
const MAX_IDLE_CONNS_TOTAL: usize = 16;
const IDLE_CONN_TTL: Duration = Duration::from_secs(60);

type ConnPool = StdMutex<HashMap<String, Vec<(TcpStream, Instant)>>>;

fn http_conn_pool() -> &'static ConnPool {
    static POOL: LazyLock<ConnPool> = LazyLock::new(|| StdMutex::new(HashMap::new()));
    &POOL
}

fn take_pooled_conn(addr: &str) -> Option<TcpStream> {
    let mut pool = http_conn_pool().lock().ok()?;
    let now = Instant::now();
    let bucket = pool.get_mut(addr)?;
    let mut chosen = None;
    while let Some((stream, returned_at)) = bucket.pop() {
        if now.duration_since(returned_at) < IDLE_CONN_TTL {
            chosen = Some(stream);
            break;
        }
    }
    if bucket.is_empty() {
        pool.remove(addr);
    }
    chosen
}

fn return_pooled_conn(addr: String, stream: TcpStream) {
    if let Ok(mut pool) = http_conn_pool().lock() {
        let now = Instant::now();
        pool.retain(|_, bucket| {
            bucket.retain(|(_, returned_at)| now.duration_since(*returned_at) < IDLE_CONN_TTL);
            !bucket.is_empty()
        });
        let total: usize = pool.values().map(Vec::len).sum();
        if total >= MAX_IDLE_CONNS_TOTAL {
            return;
        }
        let bucket = pool.entry(addr).or_default();
        if bucket.len() < MAX_IDLE_CONNS_PER_HOST {
            bucket.push((stream, now));
        }
    }
}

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
        https_pooled_request(method, trimmed, headers, body, timeout).await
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

    let body_bytes = body.map_or(&[][..], str::as_bytes);
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\nUser-Agent: clustivo\r\n"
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

    let mut reused = false;
    let mut stream = if let Some(pooled) = take_pooled_conn(&addr) {
        reused = true;
        pooled
    } else {
        tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                AppError::new(ErrorKind::Network, format!("HTTP connect timeout: {addr}"))
            })?
            .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP connect failed: {e}")))?
    };

    let write_res = tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    if reused && !matches!(write_res, Ok(Ok(()))) {
        reused = false;
        stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                AppError::new(ErrorKind::Network, format!("HTTP connect timeout: {addr}"))
            })?
            .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP connect failed: {e}")))?;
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
    } else {
        write_res
            .map_err(|_| AppError::new(ErrorKind::Network, "HTTP write timeout"))?
            .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTP write failed: {e}")))?;
    }

    let mut raw = Vec::new();
    let (parsed_res, can_keep_alive) =
        read_http_response_keep_alive(&mut stream, method, timeout, &mut raw).await;
    let resp = match (parsed_res, reused) {
        (Ok(resp), _) => resp,
        // Only retry a reused pooled socket when 0 response bytes arrived (peer closed idle
        // keep-alive socket before replying). Never retry non-idempotent requests on timeout or
        // after partial response bytes were received.
        (Err(_), true) if raw.is_empty() => {
            stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| {
                    AppError::new(ErrorKind::Network, format!("HTTP connect timeout: {addr}"))
                })?
                .map_err(|e| {
                    AppError::new(ErrorKind::Network, format!("HTTP connect failed: {e}"))
                })?;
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
            raw.clear();
            let (retry_res, retry_keep) =
                read_http_response_keep_alive(&mut stream, method, timeout, &mut raw).await;
            if retry_keep {
                return_pooled_conn(addr, stream);
            }
            return retry_res;
        }
        (Err(e), _) => return Err(e),
    };
    if can_keep_alive {
        return_pooled_conn(addr, stream);
    }
    Ok(resp)
}

/// Incremental RFC 9112 §7.1 chunked transfer-coding framing scanner.
/// Tracks exact byte offsets so chunk payload bytes containing `0\r\n\r\n` never trigger a false
/// end-of-body match, trailing headers are handled cleanly, and scanning is `O(N)` total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkScanState {
    SizeLine,
    ChunkData(usize),
    DataCr,
    DataLf,
    TrailerStart,
    TrailerLine,
    Done,
    Invalid,
}

#[derive(Debug)]
struct ChunkedScanner {
    cursor: usize,
    state: ChunkScanState,
}

impl ChunkedScanner {
    fn new(body_start: usize) -> Self {
        Self {
            cursor: body_start,
            state: ChunkScanState::SizeLine,
        }
    }

    fn advance(&mut self, raw: &[u8]) -> ChunkScanState {
        loop {
            match self.state {
                ChunkScanState::Done | ChunkScanState::Invalid => return self.state,
                ChunkScanState::SizeLine => {
                    let Some(rel) = raw[self.cursor..].windows(2).position(|w| w == b"\r\n") else {
                        return self.state;
                    };
                    let line_bytes = &raw[self.cursor..self.cursor + rel];
                    let Ok(line) = std::str::from_utf8(line_bytes) else {
                        self.state = ChunkScanState::Invalid;
                        return self.state;
                    };
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let Ok(len) = usize::from_str_radix(hex, 16) else {
                        self.state = ChunkScanState::Invalid;
                        return self.state;
                    };
                    self.cursor += rel + 2;
                    if len == 0 {
                        self.state = ChunkScanState::TrailerStart;
                    } else {
                        self.state = ChunkScanState::ChunkData(len);
                    }
                }
                ChunkScanState::ChunkData(rem) => {
                    let avail = raw.len().saturating_sub(self.cursor);
                    if avail < rem {
                        self.cursor += avail;
                        self.state = ChunkScanState::ChunkData(rem - avail);
                        return self.state;
                    }
                    self.cursor += rem;
                    self.state = ChunkScanState::DataCr;
                }
                ChunkScanState::DataCr => {
                    if self.cursor >= raw.len() {
                        return self.state;
                    }
                    if raw[self.cursor] != b'\r' {
                        self.state = ChunkScanState::Invalid;
                        return self.state;
                    }
                    self.cursor += 1;
                    self.state = ChunkScanState::DataLf;
                }
                ChunkScanState::DataLf => {
                    if self.cursor >= raw.len() {
                        return self.state;
                    }
                    if raw[self.cursor] != b'\n' {
                        self.state = ChunkScanState::Invalid;
                        return self.state;
                    }
                    self.cursor += 1;
                    self.state = ChunkScanState::SizeLine;
                }
                ChunkScanState::TrailerStart => {
                    if raw.len().saturating_sub(self.cursor) < 2 {
                        return self.state;
                    }
                    if &raw[self.cursor..self.cursor + 2] == b"\r\n" {
                        self.cursor += 2;
                        self.state = ChunkScanState::Done;
                        return self.state;
                    }
                    self.state = ChunkScanState::TrailerLine;
                }
                ChunkScanState::TrailerLine => {
                    let Some(rel) = raw[self.cursor..].windows(2).position(|w| w == b"\r\n") else {
                        return self.state;
                    };
                    self.cursor += rel + 2;
                    self.state = ChunkScanState::TrailerStart;
                }
            }
        }
    }
}

async fn read_http_response_keep_alive(
    stream: &mut TcpStream,
    method: &str,
    timeout: Duration,
    raw: &mut Vec<u8>,
) -> (Result<HttpResponse, AppError>, bool) {
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut chunk_scanner: Option<ChunkedScanner> = None;
    let mut chunk_done = false;
    let mut server_close = false;
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let mut chunk_buf = [0_u8; 8192];

    let read_res = tokio::time::timeout(timeout, async {
        loop {
            let mut to_read = chunk_buf.len();
            if let Some(split) = header_end {
                let body_len = raw.len() - (split + 4);
                if let Some(cl) = content_length {
                    if body_len >= cl {
                        break;
                    }
                    to_read = to_read.min(cl - body_len);
                }
                if is_chunked && chunk_done {
                    break;
                }
            }
            let remaining = MAX_HTTP_RESPONSE_BYTES.saturating_sub(raw.len());
            if remaining == 0 {
                break;
            }
            to_read = to_read.min(remaining);
            let n = stream.read(&mut chunk_buf[..to_read]).await?;
            if n == 0 {
                break;
            }
            let prev_len = raw.len();
            raw.extend_from_slice(&chunk_buf[..n]);
            if header_end.is_none() {
                let scan_from = prev_len.saturating_sub(3);
                if let Some(rel) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                    let split = scan_from + rel;
                    header_end = Some(split);
                    let hdr_text = String::from_utf8_lossy(&raw[..split]);
                    let mut lines = hdr_text.lines();
                    let status_no_body = lines
                        .next()
                        .and_then(|sl| sl.split_whitespace().nth(1))
                        .and_then(|c| c.parse::<u16>().ok())
                        .is_some_and(|code| {
                            (100..200).contains(&code) || code == 204 || code == 304
                        });
                    for line in lines {
                        let lower = line.to_ascii_lowercase();
                        if let Some(v) = lower.strip_prefix("content-length:") {
                            content_length = v.trim().parse::<usize>().ok();
                        } else if lower.starts_with("transfer-encoding:")
                            && lower.contains("chunked")
                        {
                            is_chunked = true;
                        } else if lower.starts_with("connection:") && lower.contains("close") {
                            server_close = true;
                        }
                    }
                    if is_head || status_no_body {
                        content_length = Some(0);
                        is_chunked = false;
                    } else if is_chunked {
                        chunk_scanner = Some(ChunkedScanner::new(split + 4));
                    }
                }
            }
            if let Some(scanner) = chunk_scanner.as_mut() {
                let st = scanner.advance(raw);
                if matches!(st, ChunkScanState::Done | ChunkScanState::Invalid) {
                    chunk_done = st == ChunkScanState::Done;
                    break;
                }
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return (
                Err(AppError::new(
                    ErrorKind::Network,
                    format!("HTTP read failed: {e}"),
                )),
                false,
            );
        }
        Err(_) => {
            return (
                Err(AppError::new(ErrorKind::Network, "HTTP read timeout")),
                false,
            );
        }
    }

    let keep_alive = !server_close
        && header_end.is_some_and(|split| {
            let body_len = raw.len().saturating_sub(split + 4);
            content_length.is_some_and(|cl| body_len == cl)
                || (is_chunked
                    && chunk_done
                    && chunk_scanner.is_some_and(|s| s.cursor == raw.len()))
        });
    (parse_http_response(raw), keep_alive)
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

async fn https_pooled_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, AppError> {
    let method_owned = method.to_owned();
    let url_owned = url.to_owned();
    let headers_owned: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let body_owned: Option<Vec<u8>> = body.map(|b| b.as_bytes().to_vec());
    let (status_code, bytes) = tokio::task::spawn_blocking(move || {
        pooled_http_request(
            &method_owned,
            &url_owned,
            &headers_owned,
            body_owned.as_deref(),
            timeout,
            MAX_HTTP_RESPONSE_BYTES as u64,
            true,
        )
    })
    .await
    .map_err(|e| AppError::new(ErrorKind::Network, format!("HTTPS task join failed: {e}")))??;
    let body = String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Ok(HttpResponse { status_code, body })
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn chunked_scanner_ignores_terminator_bytes_inside_payload_and_handles_trailers() {
        // Chunk payload literally contains `0\r\n\r\n`!
        let payload = b"before0\r\n\r\nafter";
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x};ext=val\r\n", payload.len()).as_bytes());
        wire.extend_from_slice(payload);
        wire.extend_from_slice(b"\r\n0\r\nX-Trailer: ok\r\n\r\n");

        let mut scanner = ChunkedScanner::new(0);
        // Feed 1 byte at a time to exercise every state transition and incremental bound.
        for end in 1..wire.len() {
            let st = scanner.advance(&wire[..end]);
            assert_ne!(
                st,
                ChunkScanState::Done,
                "scanner stopped prematurely at byte {end}/{}: {st:?}",
                wire.len()
            );
            assert_ne!(st, ChunkScanState::Invalid, "unexpected invalid at {end}");
        }
        assert_eq!(scanner.advance(&wire), ChunkScanState::Done);
        assert_eq!(scanner.cursor, wire.len());
        assert_eq!(decode_chunked_body(&wire).unwrap(), payload);
    }

    #[tokio::test]
    async fn http_pool_prunes_empty_buckets_and_never_retries_post_after_partial_response() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Empty bucket pruning on take_pooled_conn.
        let dummy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dummy_addr = dummy_listener.local_addr().unwrap().to_string();
        let s = TcpStream::connect(&dummy_addr).await.unwrap();
        return_pooled_conn(dummy_addr.clone(), s);
        assert!(take_pooled_conn(&dummy_addr).is_some());
        {
            let pool = http_conn_pool().lock().unwrap();
            assert!(
                !pool.contains_key(&dummy_addr),
                "empty pool bucket must be removed after popping last conn"
            );
        }

        // 2. Reused keep-alive POST receiving partial bytes before error MUST NOT be retried.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            // Request 1: healthy keep-alive GET.
            let _ = sock.read(&mut buf).await.unwrap();
            hits_srv.fetch_add(1, Ordering::SeqCst);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            // Request 2: POST receives partial headers then drops without completing.
            let _ = sock.read(&mut buf).await.unwrap();
            hits_srv.fetch_add(1, Ordering::SeqCst);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
                .await
                .unwrap();
            drop(sock);
        });

        let url = format!("http://{addr}/chat");
        let r1 = http_request("GET", &url, &[], None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(r1.body, "ok");

        // Second request uses pooled socket and gets truncated non-empty body (200 OK, "part").
        // Wait: Content-Length mismatch gives keep_alive=false, or a malformed header fails without retry.
        let _r2 = http_request("POST", &url, &[], Some("{}"), Duration::from_secs(2)).await;
        srv.await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "POST must NOT be retried after server already sent response bytes"
        );
    }
}

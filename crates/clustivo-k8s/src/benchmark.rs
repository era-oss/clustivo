//! Built-in `hey`-style HTTP/1.1 latency/RPS burst benchmark runner targeting local port-forward
//! loopback endpoints (`F-09.3`).
//!
//! Strictly bounded in concurrency, request count, per-request timeout, and total duration, and
//! restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use clustivo_types::{AppError, HttpBenchmarkResult, HttpBenchmarkSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Hard upper bound on total requests in a single burst benchmark run.
pub const MAX_BENCHMARK_REQUESTS: u32 = 10_000;
/// Hard upper bound on concurrent workers.
pub const MAX_BENCHMARK_CONCURRENCY: u32 = 128;
/// Hard upper bound on overall benchmark wall-clock execution duration.
pub const MAX_BENCHMARK_DURATION: Duration = Duration::from_secs(60);

const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 30_000;

/// Categorized failure counters collected during an HTTP benchmark run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BenchmarkErrorBreakdown {
    pub timeouts: u32,
    pub connection_refused: u32,
    pub http_5xx: u32,
    pub other_errors: u32,
}

/// Extended benchmark result pairing the standard [`HttpBenchmarkResult`] with response-byte
/// throughput and categorized failure counts.
#[derive(Clone, Debug, PartialEq)]
pub struct DetailedHttpBenchmarkResult {
    pub summary: HttpBenchmarkResult,
    pub total_response_bytes: u64,
    pub throughput_bytes_per_sec: f64,
    pub error_breakdown: BenchmarkErrorBreakdown,
}

#[derive(Clone, Copy, Debug)]
enum RequestFailureKind {
    Timeout,
    Refused,
    Other,
}

/// Runs a bounded `hey`-style HTTP/1.1 burst benchmark against a local port-forward loopback
/// `(local_host, local_port)` endpoint using parameters from `spec`.
pub async fn run_http_benchmark_for_endpoint(
    local_host: &str,
    local_port: u16,
    spec: &HttpBenchmarkSpec,
    cancel: CancellationToken,
) -> Result<HttpBenchmarkResult, AppError> {
    Ok(
        run_http_benchmark_detailed(local_host, local_port, spec, cancel)
            .await?
            .summary,
    )
}

/// Runs a bounded HTTP/1.1 burst benchmark and returns throughput bytes/sec and error breakdown.
pub async fn run_http_benchmark_detailed(
    local_host: &str,
    local_port: u16,
    spec: &HttpBenchmarkSpec,
    cancel: CancellationToken,
) -> Result<DetailedHttpBenchmarkResult, AppError> {
    let host = local_host.trim();
    if local_port == 0 {
        return Err(AppError::validation(
            "HTTP benchmark requires a non-zero bound local port",
        ));
    }
    let verified_addr = resolve_verified_loopback_addr(host, local_port).await?;

    let method = validate_method(&spec.method)?;
    let path = normalize_path(&spec.path)?;
    let total_requests = spec.total_requests.clamp(1, MAX_BENCHMARK_REQUESTS);
    let concurrency = spec
        .concurrency
        .clamp(1, MAX_BENCHMARK_CONCURRENCY)
        .min(total_requests);
    let per_req_timeout = Duration::from_millis(if spec.timeout_ms == 0 {
        5_000
    } else {
        spec.timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
    });

    let raw_request = Arc::new(build_http1_request(
        &method,
        &path,
        host,
        local_port,
        &spec.headers,
    )?);
    let url = format!("http://{}{path}", format_socket_addr(host, local_port));

    let sem = Arc::new(Semaphore::new(concurrency as usize));
    let started = Instant::now();
    let deadline = started + MAX_BENCHMARK_DURATION;
    let run_cancel = cancel.child_token();

    let mut join_set = tokio::task::JoinSet::new();
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    for _ in 0..total_requests {
        if run_cancel.is_cancelled() || Instant::now() >= deadline {
            run_cancel.cancel();
            break;
        }
        let permit = tokio::select! {
            biased;
            () = run_cancel.cancelled() => break,
            () = &mut deadline_sleep => {
                run_cancel.cancel();
                break;
            }
            p = Arc::clone(&sem).acquire_owned() => match p {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        let req_bytes = Arc::clone(&raw_request);
        let req_cancel = run_cancel.child_token();

        join_set.spawn(async move {
            let _permit = permit;
            let req_start = Instant::now();
            let outcome = tokio::select! {
                biased;
                () = req_cancel.cancelled() => Err(RequestFailureKind::Other),
                res = tokio::time::timeout(per_req_timeout, execute_single_http1_request(verified_addr, &req_bytes)) => {
                    match res {
                        Ok(Ok(ok)) => Ok(ok),
                        Ok(Err(kind)) => Err(kind),
                        Err(_) => Err(RequestFailureKind::Timeout),
                    }
                }
            };
            let elapsed_ms = req_start.elapsed().as_secs_f64() * 1000.0;
            (outcome, elapsed_ms)
        });
    }

    let mut latencies_ms = Vec::with_capacity(join_set.len());
    let mut status_counts: BTreeMap<u16, u32> = BTreeMap::new();
    let mut succeeded: u32 = 0;
    let mut failed: u32 = 0;
    let mut total_response_bytes: u64 = 0;
    let mut error_breakdown = BenchmarkErrorBreakdown::default();

    while !join_set.is_empty() {
        let next = if run_cancel.is_cancelled() {
            join_set.join_next().await
        } else {
            tokio::select! {
                biased;
                () = &mut deadline_sleep => {
                    run_cancel.cancel();
                    continue;
                }
                res = join_set.join_next() => res,
            }
        };
        let Some(res) = next else {
            break;
        };
        match res {
            Ok((Ok((code, resp_bytes)), latency_ms)) => {
                succeeded = succeeded.saturating_add(1);
                total_response_bytes = total_response_bytes.saturating_add(resp_bytes);
                if (500..=599).contains(&code) {
                    error_breakdown.http_5xx = error_breakdown.http_5xx.saturating_add(1);
                }
                *status_counts.entry(code).or_insert(0) += 1;
                latencies_ms.push(latency_ms);
            }
            Ok((Err(kind), _)) => {
                failed = failed.saturating_add(1);
                match kind {
                    RequestFailureKind::Timeout => {
                        error_breakdown.timeouts = error_breakdown.timeouts.saturating_add(1);
                    }
                    RequestFailureKind::Refused => {
                        error_breakdown.connection_refused =
                            error_breakdown.connection_refused.saturating_add(1);
                    }
                    RequestFailureKind::Other => {
                        error_breakdown.other_errors =
                            error_breakdown.other_errors.saturating_add(1);
                    }
                }
            }
            Err(_) => {
                failed = failed.saturating_add(1);
                error_breakdown.other_errors = error_breakdown.other_errors.saturating_add(1);
            }
        }
    }

    let elapsed = started.elapsed();
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let secs = elapsed.as_secs_f64().max(0.000_001);
    let completed = succeeded.saturating_add(failed);
    let requests_per_sec = f64::from(completed) / secs;
    let throughput_bytes_per_sec = total_response_bytes as f64 / secs;

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p50_ms = compute_percentile(&latencies_ms, 50.0);
    let p95_ms = compute_percentile(&latencies_ms, 95.0);
    let p99_ms = compute_percentile(&latencies_ms, 99.0);
    let histogram_buckets = build_latency_histogram(&latencies_ms);

    let summary = HttpBenchmarkResult {
        port_forward_id: spec.port_forward_id.clone(),
        url,
        total_requests: completed,
        succeeded,
        failed,
        duration_ms,
        requests_per_sec,
        p50_ms,
        p95_ms,
        p99_ms,
        status_counts,
        histogram_buckets,
    };
    Ok(DetailedHttpBenchmarkResult {
        summary,
        total_response_bytes,
        throughput_bytes_per_sec,
        error_breakdown,
    })
}

async fn execute_single_http1_request(
    addr: SocketAddr,
    request_bytes: &[u8],
) -> Result<(u16, u64), RequestFailureKind> {
    let mut stream = TcpStream::connect(addr).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::ConnectionRefused {
            RequestFailureKind::Refused
        } else if err.kind() == std::io::ErrorKind::TimedOut {
            RequestFailureKind::Timeout
        } else {
            RequestFailureKind::Other
        }
    })?;
    stream
        .write_all(request_bytes)
        .await
        .map_err(|_| RequestFailureKind::Other)?;
    stream
        .flush()
        .await
        .map_err(|_| RequestFailureKind::Other)?;

    // Read headers (bounded) and parse HTTP status code.
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| RequestFailureKind::Other)?;
        if n == 0 {
            break None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos);
        }
        if buf.len() > 64 * 1024 {
            return Err(RequestFailureKind::Other);
        }
    };

    let header_len = header_end.unwrap_or(buf.len());
    let header_str = String::from_utf8_lossy(&buf[..header_len]);
    let status_line = header_str.lines().next().ok_or(RequestFailureKind::Other)?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(RequestFailureKind::Other)?;

    // Parse Content-Length to drain remaining body cleanly if known (bounded).
    let content_length = header_str.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
        } else {
            None
        }
    });

    let mut total_bytes = buf.len() as u64;
    if let Some(expected_body_len) = content_length {
        let body_start = header_end.map_or(buf.len(), |p| p + 4);
        let mut received = buf.len().saturating_sub(body_start);
        while received < expected_body_len {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| RequestFailureKind::Other)?;
            if n == 0 {
                break;
            }
            received = received.saturating_add(n);
            total_bytes = total_bytes.saturating_add(n as u64);
        }
    } else if header_end.is_some() {
        // Drain briefly until server closes `Connection: close` response (capped at 1 MiB).
        let mut drained = 0usize;
        while drained < 1024 * 1024 {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| RequestFailureKind::Other)?;
            if n == 0 {
                break;
            }
            drained = drained.saturating_add(n);
            total_bytes = total_bytes.saturating_add(n as u64);
        }
    }

    Ok((code, total_bytes))
}

async fn resolve_verified_loopback_addr(host: &str, port: u16) -> Result<SocketAddr, AppError> {
    if host.is_empty() {
        return Err(AppError::validation(
            "HTTP benchmark only permits loopback port-forward targets, got empty host",
        ));
    }

    if host.starts_with('[') || host.ends_with(']') {
        let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(AppError::validation(format!(
                "HTTP benchmark only permits loopback port-forward targets, got malformed bracketed host `{host}`"
            )));
        };
        let ip = inner.parse::<Ipv6Addr>().map_err(|_| {
            AppError::validation(format!(
                "HTTP benchmark only permits loopback port-forward targets, got `{host}`"
            ))
        })?;
        if !ip.is_loopback() {
            return Err(AppError::validation(format!(
                "HTTP benchmark only permits loopback port-forward targets, got `{host}`"
            )));
        }
        return Ok(SocketAddr::new(IpAddr::V6(ip), port));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip.is_loopback() {
            return Err(AppError::validation(format!(
                "HTTP benchmark only permits loopback port-forward targets, got `{host}`"
            )));
        }
        return Ok(SocketAddr::new(ip, port));
    }

    if host.eq_ignore_ascii_case("localhost") {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| {
                AppError::validation(format!(
                    "HTTP benchmark failed to resolve loopback host `{host}`: {err}"
                ))
            })?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|addr| !addr.ip().is_loopback()) {
            return Err(AppError::validation(format!(
                "HTTP benchmark only permits loopback port-forward targets, `{host}` resolved to a non-loopback address"
            )));
        }
        let chosen = addrs
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .unwrap_or(addrs[0]);
        return Ok(chosen);
    }

    Err(AppError::validation(format!(
        "HTTP benchmark only permits loopback port-forward targets, got `{host}`"
    )))
}

fn format_socket_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn validate_method(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let method = if trimmed.is_empty() {
        "GET".to_owned()
    } else {
        trimmed.to_ascii_uppercase()
    };
    if matches!(
        method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        Ok(method)
    } else {
        Err(AppError::validation(format!(
            "unsupported HTTP benchmark method `{method}`"
        )))
    }
}

fn normalize_path(raw: &str) -> Result<String, AppError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::validation(
            "HTTP benchmark path contains forbidden ASCII control characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(AppError::validation(
            "HTTP benchmark path contains invalid whitespace or control characters",
        ));
    }
    if trimmed.is_empty() {
        Ok("/".to_owned())
    } else if trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn build_http1_request(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    headers: &BTreeMap<String, String>,
) -> Result<Vec<u8>, AppError> {
    let host_hdr = format_socket_addr(host, port);
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: clustivo-bench/0.1\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        if k.is_empty() || !k.bytes().all(is_rfc9110_tchar) {
            return Err(AppError::validation(format!(
                "HTTP benchmark header name `{k}` is not a valid RFC 9110 token"
            )));
        }
        if v.bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(AppError::validation(format!(
                "HTTP benchmark header `{k}` contains forbidden control characters"
            )));
        }
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v.trim());
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    Ok(raw.into_bytes())
}

/// Computes the nearest-rank percentile (`0.0..=100.0`) from a pre-sorted slice of latencies.
#[must_use]
pub fn compute_percentile(sorted_ms: &[f64], percentile: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let clamped = percentile.clamp(0.0, 100.0);
    let rank = ((clamped / 100.0) * sorted_ms.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted_ms.len() - 1);
    sorted_ms[idx]
}

/// Groups sorted latency observations (in ms) into human-readable histogram buckets.
#[must_use]
pub fn build_latency_histogram(sorted_ms: &[f64]) -> Vec<(String, u32)> {
    let mut b_lt5 = 0u32;
    let mut b_5_20 = 0u32;
    let mut b_20_50 = 0u32;
    let mut b_50_100 = 0u32;
    let mut b_100_250 = 0u32;
    let mut b_250_500 = 0u32;
    let mut b_500_1000 = 0u32;
    let mut b_gt1000 = 0u32;

    for &ms in sorted_ms {
        if ms < 5.0 {
            b_lt5 += 1;
        } else if ms < 20.0 {
            b_5_20 += 1;
        } else if ms < 50.0 {
            b_20_50 += 1;
        } else if ms < 100.0 {
            b_50_100 += 1;
        } else if ms < 250.0 {
            b_100_250 += 1;
        } else if ms < 500.0 {
            b_250_500 += 1;
        } else if ms < 1000.0 {
            b_500_1000 += 1;
        } else {
            b_gt1000 += 1;
        }
    }

    vec![
        ("<5ms".to_owned(), b_lt5),
        ("5-20ms".to_owned(), b_5_20),
        ("20-50ms".to_owned(), b_20_50),
        ("50-100ms".to_owned(), b_50_100),
        ("100-250ms".to_owned(), b_100_250),
        ("250-500ms".to_owned(), b_250_500),
        ("500ms-1s".to_owned(), b_500_1000),
        (">1s".to_owned(), b_gt1000),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::PortForwardId;
    use tokio::net::TcpListener;

    #[test]
    fn computes_percentiles_and_histogram() {
        let samples = vec![
            1.0, 2.0, 10.0, 25.0, 60.0, 150.0, 300.0, 750.0, 1200.0, 1500.0,
        ];
        assert!((compute_percentile(&samples, 50.0) - 60.0).abs() < 1e-6);
        assert!((compute_percentile(&samples, 95.0) - 1500.0).abs() < 1e-6);
        assert!((compute_percentile(&samples, 99.0) - 1500.0).abs() < 1e-6);
        let hist = build_latency_histogram(&samples);
        assert_eq!(hist[0], ("<5ms".to_owned(), 2));
        assert_eq!(hist[7], (">1s".to_owned(), 2));
    }

    #[tokio::test]
    async fn benchmarks_local_loopback_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancel_srv = CancellationToken::new();
        let srv_tok = cancel_srv.clone();

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = srv_tok.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    drop(stream.read(&mut buf).await);
                    let resp =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    drop(stream.write_all(resp).await);
                    drop(stream.flush().await);
                });
            }
        });

        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-bench"),
            path: "/healthz".to_owned(),
            method: "GET".to_owned(),
            total_requests: 20,
            concurrency: 4,
            timeout_ms: 2_000,
            headers: BTreeMap::new(),
        };
        let result =
            run_http_benchmark_for_endpoint("127.0.0.1", port, &spec, CancellationToken::new())
                .await
                .unwrap();
        cancel_srv.cancel();

        assert_eq!(result.total_requests, 20);
        assert_eq!(result.succeeded, 20);
        assert_eq!(result.failed, 0);
        assert_eq!(result.status_counts.get(&200).copied(), Some(20));
        assert!(result.requests_per_sec > 0.0);
        assert!(result.p99_ms >= result.p50_ms);
    }

    #[tokio::test]
    async fn rejects_non_loopback_benchmark_target() {
        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-bad"),
            path: "/".to_owned(),
            method: "GET".to_owned(),
            total_requests: 5,
            concurrency: 1,
            timeout_ms: 1_000,
            headers: BTreeMap::new(),
        };
        let err =
            run_http_benchmark_for_endpoint("10.0.0.5", 8080, &spec, CancellationToken::new())
                .await
                .unwrap_err();
        assert!(err.message.contains("loopback"));
    }

    #[tokio::test]
    async fn benchmark_rejects_127_prefixed_non_ip_hostnames_and_non_loopback_ips() {
        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-ssrf"),
            path: "/".to_owned(),
            method: "GET".to_owned(),
            total_requests: 1,
            concurrency: 1,
            timeout_ms: 500,
            headers: BTreeMap::new(),
        };

        for bad_host in [
            "127.example.com",
            "127.0.0.1.nip.io",
            "127.0.0.1.evil.test",
            "169.254.169.254",
            "0.0.0.0",
            "::",
            "[::2]",
            "[127.0.0.1]",
            "example.com",
            "",
        ] {
            let err =
                run_http_benchmark_for_endpoint(bad_host, 8080, &spec, CancellationToken::new())
                    .await
                    .unwrap_err();
            assert!(
                err.message.contains("loopback"),
                "expected loopback error for `{bad_host}`, got: {}",
                err.message
            );
        }

        // Valid loopback IP literals parse without DNS.
        assert_eq!(
            resolve_verified_loopback_addr("127.0.0.2", 8080)
                .await
                .unwrap(),
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)), 8080)
        );
        assert_eq!(
            resolve_verified_loopback_addr("[::1]", 8080).await.unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)
        );
        assert_eq!(
            resolve_verified_loopback_addr("::1", 8080).await.unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)
        );
    }

    #[test]
    fn benchmark_rejects_control_chars_in_path_and_colon_in_header_name() {
        for bad_path in [
            "/ok\tbad",
            "/ok\0bad",
            "/ok\r\nX-Injected: 1",
            "/ok\x0bbad",
            "/ok\x7fbad",
            "/has space",
            "\t/leading-tab",
        ] {
            assert!(
                normalize_path(bad_path).is_err(),
                "expected normalize_path to reject `{bad_path:?}`"
            );
        }
        assert_eq!(normalize_path("/healthz?a=1").unwrap(), "/healthz?a=1");

        for bad_name in [
            "",
            "X-Bad:Colon",
            "X Bad",
            "X-Tab\tName",
            "X-Ctrl\r\nName",
            "X-Null\0Name",
            "X(Paren)",
        ] {
            let mut headers = BTreeMap::new();
            headers.insert(bad_name.to_owned(), "ok".to_owned());
            assert!(
                build_http1_request("GET", "/", "127.0.0.1", 8080, &headers).is_err(),
                "expected header name `{bad_name:?}` to be rejected"
            );
        }

        for bad_val in ["val\r\nInjected: 1", "val\nline", "val\0nul", "val\x7fdel"] {
            let mut headers = BTreeMap::new();
            headers.insert("X-Custom".to_owned(), bad_val.to_owned());
            assert!(
                build_http1_request("GET", "/", "127.0.0.1", 8080, &headers).is_err(),
                "expected header value `{bad_val:?}` to be rejected"
            );
        }

        let mut valid_headers = BTreeMap::new();
        valid_headers.insert("X-Trace-Id".to_owned(), "abc-123".to_owned());
        let req =
            build_http1_request("GET", "/healthz", "127.0.0.1", 8080, &valid_headers).unwrap();
        let req_str = String::from_utf8(req).unwrap();
        assert!(req_str.contains("X-Trace-Id: abc-123\r\n"));
    }

    #[tokio::test]
    async fn http_benchmark_drop_aborts_in_flight_requests_cleanly() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let closed_count = Arc::new(AtomicUsize::new(0));
        let all_accepted = Arc::new(Notify::new());
        let all_closed = Arc::new(Notify::new());
        let srv_cancel = CancellationToken::new();

        let target_conns = 4usize;
        let srv_task = tokio::spawn({
            let accepted = Arc::clone(&accepted_count);
            let closed = Arc::clone(&closed_count);
            let notify_acc = Arc::clone(&all_accepted);
            let notify_cls = Arc::clone(&all_closed);
            let cancel = srv_cancel.clone();
            async move {
                loop {
                    let next = tokio::select! {
                        () = cancel.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    let Ok((mut stream, _)) = next else {
                        break;
                    };
                    let acc = Arc::clone(&accepted);
                    let cls = Arc::clone(&closed);
                    let n_acc = Arc::clone(&notify_acc);
                    let n_cls = Arc::clone(&notify_cls);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        drop(stream.read(&mut buf).await);
                        if acc.fetch_add(1, Ordering::AcqRel) + 1 >= target_conns {
                            n_acc.notify_waiters();
                        }
                        // Hold connection open without replying until the client aborts/closes.
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                        if cls.fetch_add(1, Ordering::AcqRel) + 1 >= target_conns {
                            n_cls.notify_waiters();
                        }
                    });
                }
            }
        });

        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-drop-bench"),
            path: "/slow".to_owned(),
            method: "GET".to_owned(),
            total_requests: 16,
            concurrency: target_conns as u32,
            timeout_ms: 30_000,
            headers: BTreeMap::new(),
        };

        // Run benchmark in a spawned task and abort/drop it without cancelling `bench_cancel`.
        let bench_cancel = CancellationToken::new();
        let bench_handle = tokio::spawn({
            let cancel = bench_cancel.clone();
            async move { run_http_benchmark_for_endpoint("127.0.0.1", port, &spec, cancel).await }
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while accepted_count.load(Ordering::Acquire) < target_conns {
                all_accepted.notified().await;
            }
        })
        .await
        .expect("benchmark should open concurrent requests");

        // Drop the benchmark future (via task abort) WITHOUT calling `bench_cancel.cancel()`.
        bench_handle.abort();
        drop(bench_handle.await);

        // Because `JoinSet` aborts all spawned request tasks on drop, every server connection must
        // observe client disconnect immediately instead of lingering for 30s.
        tokio::time::timeout(Duration::from_secs(2), async {
            while closed_count.load(Ordering::Acquire) < target_conns {
                all_closed.notified().await;
            }
        })
        .await
        .expect("dropping benchmark future must abort all in-flight HTTP tasks");

        srv_cancel.cancel();
        drop(srv_task.await);
    }

    #[tokio::test]
    async fn run_http_benchmark_detailed_tracks_bytes_and_5xx_or_refused() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 512];
                drop(sock.read(&mut req).await);
                let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
                drop(sock.write_all(resp.as_bytes()).await);
                drop(sock.shutdown().await);
            }
        });

        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-detail"),
            path: "/fail".to_owned(),
            method: "GET".to_owned(),
            total_requests: 2,
            concurrency: 2,
            timeout_ms: 2_000,
            headers: BTreeMap::new(),
        };
        let detailed =
            run_http_benchmark_detailed("127.0.0.1", port, &spec, CancellationToken::new())
                .await
                .unwrap();
        assert_eq!(detailed.summary.succeeded, 2);
        assert_eq!(detailed.error_breakdown.http_5xx, 2);
        assert!(detailed.total_response_bytes >= 10);
        assert!(detailed.throughput_bytes_per_sec > 0.0);
        drop(srv.await);

        // Connection refused check against closed port.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        // Windows loopback TCP SYN retries take ~2.05s before returning WSAECONNREFUSED,
        // so give this check enough headroom to observe ConnectionRefused instead of timing out.
        let refused_spec = HttpBenchmarkSpec {
            total_requests: 1,
            concurrency: 1,
            timeout_ms: 10_000,
            ..spec
        };
        let refused = run_http_benchmark_detailed(
            "127.0.0.1",
            closed_port,
            &refused_spec,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(refused.summary.failed, 1, "{:?}", refused.error_breakdown);
        assert_eq!(
            refused.error_breakdown.connection_refused, 1,
            "{:?}",
            refused.error_breakdown
        );
    }
}

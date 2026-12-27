//! Built-in `hey`-style HTTP/1.1 latency/RPS burst benchmark runner targeting local port-forward
//! loopback endpoints (`F-09.3`).
//!
//! Strictly bounded in concurrency, request count, per-request timeout, and total duration, and
//! restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`).

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use clustivo_types::{
    AppError, HttpBenchmarkResult, HttpBenchmarkSpec, HttpDiagnosticBenchResult,
    TlsDiagnosticSummary,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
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
const MAX_PREVIEW_HEADERS: usize = 64;
const MAX_PREVIEW_HEADER_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_DRAIN_BYTES: usize = 1024 * 1024;
const REDACTED_VALUE: &str = "[REDACTED]";
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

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
    if !response_forbids_body(request_bytes, code) {
        if let Some(expected_body_len) = content_length {
            let body_start = header_end.map_or(buf.len(), |p| p + 4);
            let mut received = buf.len().saturating_sub(body_start);
            while received < expected_body_len && received < MAX_BODY_DRAIN_BYTES {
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
            // Drain briefly until server closes `Connection: close` response (capped at MAX_BODY_DRAIN_BYTES).
            let mut drained = 0usize;
            while drained < MAX_BODY_DRAIN_BYTES {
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
    }

    Ok((code, total_bytes))
}

fn response_forbids_body(request_bytes: &[u8], status_code: u16) -> bool {
    let is_head = request_bytes
        .split(|&b| b == b' ')
        .next()
        .is_some_and(|m| m.eq_ignore_ascii_case(b"HEAD"));
    is_head || (100..200).contains(&status_code) || status_code == 204 || status_code == 304
}

fn load_pem_certs_into_store(path: &std::path::Path, store: &mut RootCertStore) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let mut cursor = std::io::Cursor::new(bytes);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pki_types::pem::PemObject::pem_reader_iter(&mut cursor)
            .filter_map(Result::ok)
            .collect();
    if !certs.is_empty() {
        let _ = store.add_parsable_certificates(certs);
    }
}

fn load_system_root_cert_store() -> Result<RootCertStore, AppError> {
    let mut store = RootCertStore::empty();

    if let Some(cert_file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        load_pem_certs_into_store(std::path::Path::new(&cert_file), &mut store);
    }
    if let Some(cert_dir) = std::env::var_os("SSL_CERT_DIR").filter(|v| !v.is_empty())
        && let Ok(entries) = std::fs::read_dir(&cert_dir)
    {
        for entry in entries.flatten().take(1_024) {
            let path = entry.path();
            let is_cert = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("pem") || ext.eq_ignore_ascii_case("crt")
                });
            if is_cert && path.is_file() {
                load_pem_certs_into_store(&path, &mut store);
            }
        }
    }

    if store.is_empty() {
        for candidate in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/cacert.pem",
        ] {
            let path = std::path::Path::new(candidate);
            if path.is_file() {
                load_pem_certs_into_store(path, &mut store);
                if !store.is_empty() {
                    break;
                }
            }
        }
    }

    if store.is_empty() {
        return Err(AppError::validation(
            "no system root CA certificates found for TLS verification (set SSL_CERT_FILE or enable insecure_skip_tls_verify for self-signed loopback targets)",
        ));
    }
    Ok(store)
}

struct DiagnosticSingleOutcome {
    status_code: u16,
    tcp_ms: f64,
    tls_ms: Option<f64>,
    ttfb_ms: f64,
    headers: Vec<(String, String)>,
    tls: Option<TlsDiagnosticSummary>,
}

/// Loopback-only verifier used EXCLUSIVELY when `spec.insecure_skip_tls_verify == true` after
/// `resolve_verified_loopback_addr` has verified the target is strictly loopback.
#[derive(Debug)]
struct LoopbackInsecureCertVerifier;

impl ServerCertVerifier for LoopbackInsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Returns `true` if the response header name is sensitive and must be masked in previews (`P1-3`).
#[must_use]
pub fn is_sensitive_response_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "cookie"
            | "www-authenticate"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
    )
}

/// Redacts sensitive HTTP response header values to `"[REDACTED]"` and caps preview length at
/// 64 headers / 16 KiB (`P1-3`).
#[must_use]
pub fn redact_response_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len().min(MAX_PREVIEW_HEADERS));
    let mut bytes_used = 0usize;
    for (k, v) in headers.iter().take(MAX_PREVIEW_HEADERS) {
        let masked = if is_sensitive_response_header(k) {
            REDACTED_VALUE.to_owned()
        } else {
            v.clone()
        };
        let cost = k.len().saturating_add(masked.len()).saturating_add(4);
        if bytes_used.saturating_add(cost) > MAX_PREVIEW_HEADER_BYTES {
            break;
        }
        bytes_used = bytes_used.saturating_add(cost);
        out.push((k.clone(), masked));
    }
    out
}

/// Parsed HTTP/1.x response head tuple: `(status_code, headers, content_length)`.
pub type ParsedHttpResponseHead = (u16, Vec<(String, String)>, Option<usize>);

/// Parses an HTTP/1.x status line and headers without following redirects.
/// Returns `(status_code, raw_headers, content_length)`.
#[must_use]
pub fn parse_http1_response_head(raw_head: &[u8]) -> Option<ParsedHttpResponseHead> {
    let header_str = String::from_utf8_lossy(raw_head);
    let mut lines = header_str.lines();
    let status_line = lines.next()?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())?;
    let mut headers = Vec::new();
    let mut content_length = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let name = k.trim();
        let val = v.trim();
        if name.eq_ignore_ascii_case("content-length") && content_length.is_none() {
            content_length = val.parse::<usize>().ok();
        }
        if headers.len() < MAX_PREVIEW_HEADERS {
            headers.push((name.to_owned(), val.to_owned()));
        }
    }
    Some((code, headers, content_length))
}

/// Runs a bounded loopback-only HTTP/1.1 or TLS diagnostic benchmark (`P1-3`):
/// - Resolves and verifies loopback address **once** before launching workers (prevents DNS
///   rebinding TOCTOU; TLS `spawn_blocking` connects directly to `verified_addr` via
///   `std::net::TcpStream::connect_timeout`).
/// - **Never** follows HTTP redirects (`3xx` status codes are recorded as-is).
/// - Captures DNS, TCP connect, TLS handshake, TTFB (`p50`/`p95`/`p99`), and total latency
///   percentiles plus status histogram.
/// - Redacts sensitive response headers (`Set-Cookie`, `Authorization`, `Cookie`,
///   `x-auth-token`, `x-csrf-token`, `Proxy-Authorization`, `WWW-Authenticate`, `x-api-key`).
pub async fn run_http_diagnostic_bench(
    local_host: &str,
    local_port: u16,
    spec: &HttpBenchmarkSpec,
    cancel: CancellationToken,
) -> Result<HttpDiagnosticBenchResult, AppError> {
    let host = local_host.trim();
    if local_port == 0 {
        return Err(AppError::validation(
            "HTTP diagnostic benchmark requires a non-zero bound local port",
        ));
    }

    let dns_started = Instant::now();
    let verified_addr = resolve_verified_loopback_addr(host, local_port).await?;
    let dns_ms = dns_started.elapsed().as_secs_f64() * 1000.0;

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

    let tls_ctx: Option<(Arc<ClientConfig>, ServerName<'static>, bool)> = if spec.use_tls {
        let sni_raw = spec
            .tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(host);
        if sni_raw.chars().any(char::is_control) {
            return Err(AppError::validation(
                "TLS server name contains forbidden control characters",
            ));
        }
        let server_name = ServerName::try_from(sni_raw.to_owned())
            .map_err(|_| AppError::validation(format!("invalid TLS server name `{sni_raw}`")))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        crate::error::ensure_rustls_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                AppError::internal(format!(
                    "failed to initialize rustls protocol config: {err}"
                ))
            })?;
        let verified = !spec.insecure_skip_tls_verify;
        let cfg = if spec.insecure_skip_tls_verify {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(LoopbackInsecureCertVerifier))
                .with_no_client_auth()
        } else {
            let root_store = load_system_root_cert_store()?;
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };
        Some((Arc::new(cfg), server_name, verified))
    } else {
        None
    };

    let raw_request = Arc::new(build_http1_request(
        &method,
        &path,
        host,
        local_port,
        &spec.headers,
    )?);
    let scheme = if spec.use_tls { "https" } else { "http" };
    let url = format!("{scheme}://{}{path}", format_socket_addr(host, local_port));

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
        let req_tls = tls_ctx.clone();

        join_set.spawn(async move {
            let _permit = permit;
            let req_start = Instant::now();
            let outcome = tokio::select! {
                biased;
                () = req_cancel.cancelled() => Err(RequestFailureKind::Other),
                res = async {
                    if let Some((tls_cfg, sni, verified)) = req_tls {
                        tokio::time::timeout(
                            per_req_timeout,
                            tokio::task::spawn_blocking(move || {
                                execute_single_tls_diagnostic_blocking(
                                    verified_addr,
                                    per_req_timeout,
                                    &req_bytes,
                                    tls_cfg,
                                    sni,
                                    verified,
                                )
                            }),
                        )
                        .await
                        .map_err(|_| RequestFailureKind::Timeout)?
                        .map_err(|_| RequestFailureKind::Other)?
                    } else {
                        tokio::time::timeout(
                            per_req_timeout,
                            execute_single_http1_diagnostic(verified_addr, &req_bytes),
                        )
                        .await
                        .map_err(|_| RequestFailureKind::Timeout)?
                    }
                } => res,
            };
            let elapsed_ms = req_start.elapsed().as_secs_f64() * 1000.0;
            (outcome, elapsed_ms)
        });
    }

    let mut latencies_ms = Vec::with_capacity(join_set.len());
    let mut tcp_samples_ms = Vec::with_capacity(join_set.len());
    let mut tls_samples_ms = Vec::new();
    let mut ttfb_samples_ms = Vec::with_capacity(join_set.len());
    let mut status_counts: BTreeMap<u16, u32> = BTreeMap::new();
    let mut succeeded: u32 = 0;
    let mut failed: u32 = 0;
    let mut first_headers: Option<Vec<(String, String)>> = None;
    let mut first_tls: Option<TlsDiagnosticSummary> = None;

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
            Ok((Ok(item), total_ms)) => {
                succeeded = succeeded.saturating_add(1);
                *status_counts.entry(item.status_code).or_insert(0) += 1;
                latencies_ms.push(total_ms);
                tcp_samples_ms.push(item.tcp_ms);
                if let Some(tls_ms) = item.tls_ms {
                    tls_samples_ms.push(tls_ms);
                }
                ttfb_samples_ms.push(item.ttfb_ms);
                if first_headers.is_none() && !item.headers.is_empty() {
                    first_headers = Some(redact_response_headers(&item.headers));
                }
                if first_tls.is_none() && item.tls.is_some() {
                    first_tls = item.tls;
                }
            }
            Ok((Err(_), _)) | Err(_) => {
                failed = failed.saturating_add(1);
            }
        }
    }

    let elapsed = started.elapsed();
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let secs = elapsed.as_secs_f64().max(0.000_001);
    let completed = succeeded.saturating_add(failed);
    let requests_per_sec = f64::from(completed) / secs;

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    tcp_samples_ms.sort_by(|a, b| a.total_cmp(b));
    tls_samples_ms.sort_by(|a, b| a.total_cmp(b));
    ttfb_samples_ms.sort_by(|a, b| a.total_cmp(b));

    let base = HttpBenchmarkResult {
        port_forward_id: spec.port_forward_id.clone(),
        url,
        total_requests: completed,
        succeeded,
        failed,
        duration_ms,
        requests_per_sec,
        p50_ms: compute_percentile(&latencies_ms, 50.0),
        p95_ms: compute_percentile(&latencies_ms, 95.0),
        p99_ms: compute_percentile(&latencies_ms, 99.0),
        status_counts,
        histogram_buckets: build_latency_histogram(&latencies_ms),
    };

    Ok(HttpDiagnosticBenchResult {
        base,
        dns_ms,
        tcp_connect_ms: compute_percentile(&tcp_samples_ms, 50.0),
        tls_handshake_ms: if tls_samples_ms.is_empty() {
            None
        } else {
            Some(compute_percentile(&tls_samples_ms, 50.0))
        },
        ttfb_p50_ms: compute_percentile(&ttfb_samples_ms, 50.0),
        ttfb_p95_ms: compute_percentile(&ttfb_samples_ms, 95.0),
        ttfb_p99_ms: compute_percentile(&ttfb_samples_ms, 99.0),
        tls: first_tls,
        response_headers_preview: first_headers.unwrap_or_default(),
    })
}

async fn execute_single_http1_diagnostic(
    addr: SocketAddr,
    request_bytes: &[u8],
) -> Result<DiagnosticSingleOutcome, RequestFailureKind> {
    let tcp_start = Instant::now();
    let mut stream = TcpStream::connect(addr).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::ConnectionRefused {
            RequestFailureKind::Refused
        } else if err.kind() == std::io::ErrorKind::TimedOut {
            RequestFailureKind::Timeout
        } else {
            RequestFailureKind::Other
        }
    })?;
    let tcp_ms = tcp_start.elapsed().as_secs_f64() * 1000.0;

    stream
        .write_all(request_bytes)
        .await
        .map_err(|_| RequestFailureKind::Other)?;
    stream
        .flush()
        .await
        .map_err(|_| RequestFailureKind::Other)?;
    let write_done = Instant::now();

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let mut ttfb_ms = None;
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| RequestFailureKind::Other)?;
        if n == 0 {
            break None;
        }
        if ttfb_ms.is_none() {
            ttfb_ms = Some(write_done.elapsed().as_secs_f64() * 1000.0);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos);
        }
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(RequestFailureKind::Other);
        }
    };

    let header_len = header_end.unwrap_or(buf.len());
    let (status_code, headers, content_length) =
        parse_http1_response_head(&buf[..header_len]).ok_or(RequestFailureKind::Other)?;

    if !response_forbids_body(request_bytes, status_code) {
        if let Some(expected_body_len) = content_length {
            let body_start = header_end.map_or(buf.len(), |p| p + 4);
            let mut received = buf.len().saturating_sub(body_start);
            while received < expected_body_len && received < MAX_BODY_DRAIN_BYTES {
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|_| RequestFailureKind::Other)?;
                if n == 0 {
                    break;
                }
                received = received.saturating_add(n);
            }
        } else if header_end.is_some() {
            let mut drained = 0usize;
            while drained < MAX_BODY_DRAIN_BYTES {
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|_| RequestFailureKind::Other)?;
                if n == 0 {
                    break;
                }
                drained = drained.saturating_add(n);
            }
        }
    }

    Ok(DiagnosticSingleOutcome {
        status_code,
        tcp_ms,
        tls_ms: None,
        ttfb_ms: ttfb_ms.unwrap_or_else(|| write_done.elapsed().as_secs_f64() * 1000.0),
        headers,
        tls: None,
    })
}

/// Connects directly to the pre-verified loopback `SocketAddr` (never re-resolving DNS!) and
/// executes a single bounded HTTPS/TLS diagnostic request via `rustls::ClientConnection`.
fn execute_single_tls_diagnostic_blocking(
    verified_addr: SocketAddr,
    timeout: Duration,
    request_bytes: &[u8],
    tls_cfg: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    verified: bool,
) -> Result<DiagnosticSingleOutcome, RequestFailureKind> {
    let tcp_start = std::time::Instant::now();
    let mut tcp = std::net::TcpStream::connect_timeout(&verified_addr, timeout).map_err(|err| {
        if err.kind() == std::io::ErrorKind::ConnectionRefused {
            RequestFailureKind::Refused
        } else if err.kind() == std::io::ErrorKind::TimedOut {
            RequestFailureKind::Timeout
        } else {
            RequestFailureKind::Other
        }
    })?;
    drop(tcp.set_read_timeout(Some(timeout)));
    drop(tcp.set_write_timeout(Some(timeout)));
    drop(tcp.set_nodelay(true));
    let tcp_ms = tcp_start.elapsed().as_secs_f64() * 1000.0;

    let mut conn =
        ClientConnection::new(tls_cfg, server_name).map_err(|_| RequestFailureKind::Other)?;
    let tls_start = std::time::Instant::now();
    conn.complete_io(&mut tcp).map_err(|err| {
        if err.kind() == std::io::ErrorKind::TimedOut
            || err.kind() == std::io::ErrorKind::WouldBlock
        {
            RequestFailureKind::Timeout
        } else {
            RequestFailureKind::Other
        }
    })?;
    let tls_ms = tls_start.elapsed().as_secs_f64() * 1000.0;
    let tls_summary = extract_tls_diagnostic_summary(&conn, verified);

    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
    stream
        .write_all(request_bytes)
        .map_err(|_| RequestFailureKind::Other)?;
    stream.flush().map_err(|_| RequestFailureKind::Other)?;
    let write_done = std::time::Instant::now();

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let mut ttfb_ms = None;
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) => break None,
            Ok(n) => {
                if ttfb_ms.is_none() {
                    ttfb_ms = Some(write_done.elapsed().as_secs_f64() * 1000.0);
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                if buf.len() > MAX_RESPONSE_HEADER_BYTES {
                    return Err(RequestFailureKind::Other);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break None,
            Err(err)
                if err.kind() == std::io::ErrorKind::TimedOut
                    || err.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(RequestFailureKind::Timeout);
            }
            Err(_) => return Err(RequestFailureKind::Other),
        }
    };

    let header_len = header_end.unwrap_or(buf.len());
    let (status_code, headers, content_length) =
        parse_http1_response_head(&buf[..header_len]).ok_or(RequestFailureKind::Other)?;

    if !response_forbids_body(request_bytes, status_code) {
        if let Some(expected_body_len) = content_length {
            let body_start = header_end.map_or(buf.len(), |p| p + 4);
            let mut received = buf.len().saturating_sub(body_start);
            while received < expected_body_len && received < MAX_BODY_DRAIN_BYTES {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => received = received.saturating_add(n),
                    Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(_) => break,
                }
            }
        } else if header_end.is_some() {
            let mut drained = 0usize;
            while drained < MAX_BODY_DRAIN_BYTES {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => drained = drained.saturating_add(n),
                    Err(_) => break,
                }
            }
        }
    }

    Ok(DiagnosticSingleOutcome {
        status_code,
        tcp_ms,
        tls_ms: Some(tls_ms),
        ttfb_ms: ttfb_ms.unwrap_or_else(|| write_done.elapsed().as_secs_f64() * 1000.0),
        headers,
        tls: Some(tls_summary),
    })
}

fn extract_tls_diagnostic_summary(conn: &ClientConnection, verified: bool) -> TlsDiagnosticSummary {
    let protocol_version = conn
        .protocol_version()
        .map(|v| match v {
            rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
            rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
            other => format!("{other:?}"),
        })
        .unwrap_or_default();
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_default();
    let peer_certs = conn.peer_certificates().unwrap_or_default();
    let chain_length = peer_certs.len();
    let (cert_subject, cert_issuer, cert_not_after, san_dns_names) = peer_certs
        .first()
        .and_then(|leaf| parse_x509_cert_summary(leaf.as_ref()).ok())
        .unwrap_or_default();

    TlsDiagnosticSummary {
        protocol_version,
        cipher_suite,
        cert_subject,
        cert_issuer,
        cert_not_after,
        san_dns_names,
        chain_length,
        verified,
    }
}

/// Parses an X.509 DER leaf certificate into `(subject, issuer, not_after_rfc3339, san_dns_names)`.
pub fn parse_x509_cert_summary(
    der: &[u8],
) -> Result<(String, String, Option<String>, Vec<String>), String> {
    let (cert_tag, cert_val, _) = der_read_tlv(der, 0)?;
    if cert_tag != 0x30 {
        return Err("X.509 root is not SEQUENCE".to_owned());
    }
    let (tbs_tag, tbs, _) = der_read_tlv(cert_val, 0)?;
    if tbs_tag != 0x30 {
        return Err("X.509 TBSCertificate is not SEQUENCE".to_owned());
    }
    let mut pos = 0usize;
    let (tag, _, next) = der_read_tlv(tbs, pos)?;
    if tag == 0xa0 {
        pos = next;
    }
    // serialNumber
    let (_, _, next) = der_read_tlv(tbs, pos)?;
    pos = next;
    // signature AlgorithmIdentifier
    let (_, _, next) = der_read_tlv(tbs, pos)?;
    pos = next;
    // issuer Name
    let (iss_tag, iss_body, next) = der_read_tlv(tbs, pos)?;
    let issuer = if iss_tag == 0x30 {
        format_x509_name(iss_body)
    } else {
        String::new()
    };
    pos = next;
    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, next) = der_read_tlv(tbs, pos)?;
    let not_after = if val_tag == 0x30 {
        let (_, _, nb_next) = der_read_tlv(val_body, 0)?;
        der_read_tlv(val_body, nb_next)
            .ok()
            .and_then(|(na_tag, na_bytes, _)| format_asn1_time_iso(na_tag, na_bytes))
    } else {
        None
    };
    pos = next;
    // subject Name
    let (subj_tag, subj_body, next) = der_read_tlv(tbs, pos)?;
    let subject = if subj_tag == 0x30 {
        format_x509_name(subj_body)
    } else {
        String::new()
    };
    pos = next;
    // Scan optional trailing fields for X.509v3 extensions `[3]` (tag `0xA3`).
    let mut san_dns_names = Vec::new();
    while pos < tbs.len() {
        let Ok((t, body, next_pos)) = der_read_tlv(tbs, pos) else {
            break;
        };
        pos = next_pos;
        if t == 0xa3
            && let Ok((ext_seq_tag, ext_seq, _)) = der_read_tlv(body, 0)
            && ext_seq_tag == 0x30
        {
            san_dns_names = parse_san_extension_names(ext_seq);
            break;
        }
    }
    Ok((subject, issuer, not_after, san_dns_names))
}

fn format_x509_name(name_seq: &[u8]) -> String {
    let mut cn = None;
    let mut org = None;
    let mut pos = 0usize;
    while pos < name_seq.len() {
        let Ok((set_tag, set_body, next)) = der_read_tlv(name_seq, pos) else {
            break;
        };
        pos = next;
        if set_tag != 0x31 {
            continue;
        }
        let mut rdn_pos = 0usize;
        while rdn_pos < set_body.len() {
            let Ok((seq_tag, atv, rdn_next)) = der_read_tlv(set_body, rdn_pos) else {
                break;
            };
            rdn_pos = rdn_next;
            if seq_tag != 0x30 {
                continue;
            }
            if let Ok((oid_tag, oid_bytes, vpos)) = der_read_tlv(atv, 0)
                && oid_tag == 0x06
                && let Ok((_, val_bytes, _)) = der_read_tlv(atv, vpos)
            {
                let val_str = String::from_utf8_lossy(val_bytes).into_owned();
                if oid_bytes == OID_CN {
                    cn = Some(val_str);
                } else if oid_bytes == OID_O {
                    org = Some(val_str);
                }
            }
        }
    }
    match (cn, org) {
        (Some(c), Some(o)) if !c.is_empty() && !o.is_empty() => format!("CN={c}, O={o}"),
        (Some(c), _) if !c.is_empty() => format!("CN={c}"),
        (_, Some(o)) if !o.is_empty() => format!("O={o}"),
        _ => String::new(),
    }
}

fn parse_san_extension_names(ext_seq: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < ext_seq.len() {
        let Ok((seq_tag, ext_body, next)) = der_read_tlv(ext_seq, pos) else {
            break;
        };
        pos = next;
        if seq_tag != 0x30 {
            continue;
        }
        let Ok((oid_tag, oid_bytes, mut epos)) = der_read_tlv(ext_body, 0) else {
            continue;
        };
        if oid_tag != 0x06 || oid_bytes != OID_SAN {
            continue;
        }
        // Optional critical BOOLEAN (tag 0x01)
        if let Ok((t, _, n)) = der_read_tlv(ext_body, epos)
            && t == 0x01
        {
            epos = n;
        }
        let Ok((oct_tag, oct_body, _)) = der_read_tlv(ext_body, epos) else {
            break;
        };
        if oct_tag != 0x04 {
            break;
        }
        let Ok((gn_seq_tag, gn_seq, _)) = der_read_tlv(oct_body, 0) else {
            break;
        };
        if gn_seq_tag != 0x30 {
            break;
        }
        let mut gpos = 0usize;
        while gpos < gn_seq.len() {
            let Ok((gtag, gval, gnext)) = der_read_tlv(gn_seq, gpos) else {
                break;
            };
            gpos = gnext;
            if gtag == 0x82 {
                // dNSName
                out.push(String::from_utf8_lossy(gval).into_owned());
            } else if gtag == 0x87 {
                // iPAddress (4 bytes IPv4 or 16 bytes IPv6)
                if gval.len() == 4 {
                    out.push(format!("{}.{}.{}.{}", gval[0], gval[1], gval[2], gval[3]));
                } else if gval.len() == 16 {
                    let bytes: [u8; 16] = match gval.try_into() {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    out.push(Ipv6Addr::from(bytes).to_string());
                }
            }
        }
        break;
    }
    out
}

fn format_asn1_time_iso(tag: u8, bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.is_ascii() {
        return None;
    }
    let (year, rest) = match tag {
        0x17 if s.len() >= 12 => {
            let yy: i32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 if s.len() >= 14 => (s[0..4].parse::<i32>().ok()?, &s[4..]),
        _ => return None,
    };
    Some(format!(
        "{year:04}-{}-{}T{}:{}:{}Z",
        &rest[0..2],
        &rest[2..4],
        &rest[4..6],
        &rest[6..8],
        &rest[8..10]
    ))
}

fn der_read_tlv(data: &[u8], offset: usize) -> Result<(u8, &[u8], usize), String> {
    if offset + 2 > data.len() {
        return Err("truncated DER TLV".to_owned());
    }
    let tag = data[offset];
    let first_len = data[offset + 1];
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > 4 || offset + 2 + num_bytes > data.len() {
            return Err("invalid DER length".to_owned());
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | usize::from(data[offset + 2 + i]);
        }
        (l, 2 + num_bytes)
    };
    let val_start = offset + hdr_len;
    let val_end = val_start
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    if val_end > data.len() {
        return Err("DER value exceeds slice bounds".to_owned());
    }
    Ok((tag, &data[val_start..val_end], val_end))
}

async fn resolve_verified_loopback_addr_inner(
    host: &str,
    port: u16,
) -> Result<SocketAddr, AppError> {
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

/// Strictly resolves and verifies that `(host, port)` targets a canonical loopback IP address
/// (`127.0.0.0/8`, `::1`, `[::1]`, or `localhost` resolving exclusively to loopback addresses).
/// Rejects IPv4-mapped IPv6 (`::ffff:169.254.169.254`), non-canonical literals (`0x7f000001`,
/// `127.1`), and non-loopback hostnames.
pub async fn resolve_verified_loopback_addr(host: &str, port: u16) -> Result<SocketAddr, AppError> {
    resolve_verified_loopback_addr_inner(host, port).await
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
            ..HttpBenchmarkSpec::default()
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
            ..HttpBenchmarkSpec::default()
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
            ..HttpBenchmarkSpec::default()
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
            ..HttpBenchmarkSpec::default()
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
            ..HttpBenchmarkSpec::default()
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

    #[tokio::test]
    async fn response_forbids_body_skips_drain_for_head_and_204_304_1xx() {
        use tokio::net::TcpListener;

        assert!(response_forbids_body(b"HEAD / HTTP/1.1\r\n\r\n", 200));
        assert!(response_forbids_body(b"GET / HTTP/1.1\r\n\r\n", 100));
        assert!(response_forbids_body(b"GET / HTTP/1.1\r\n\r\n", 204));
        assert!(response_forbids_body(b"GET / HTTP/1.1\r\n\r\n", 304));
        assert!(!response_forbids_body(b"GET / HTTP/1.1\r\n\r\n", 200));

        // Verify HEAD with Content-Length completes immediately even while server keeps socket open.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            drop(sock.read(&mut req).await);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n";
            drop(sock.write_all(resp.as_bytes()).await);
            let mut hold = [0u8; 16];
            drop(sock.read(&mut hold).await);
        });
        let spec = HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-head"),
            path: "/head".to_owned(),
            method: "HEAD".to_owned(),
            total_requests: 1,
            concurrency: 1,
            timeout_ms: 1_500,
            headers: BTreeMap::new(),
            ..HttpBenchmarkSpec::default()
        };
        let res =
            run_http_benchmark_for_endpoint("127.0.0.1", port, &spec, CancellationToken::new())
                .await
                .unwrap();
        assert_eq!(res.succeeded, 1);
        assert_eq!(res.status_counts.get(&200), Some(&1));
        drop(srv.await);
    }
}

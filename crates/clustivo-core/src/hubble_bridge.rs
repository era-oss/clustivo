//! Opt-in Cilium Hubble Relay CLI bridge & L7 flow streaming engine (`F-23.3`).
//!
//! Spawns `hubble observe --output json --follow` via [`command_no_window`] with strict argv
//! validation (rejecting option injection, control chars, and shell metacharacters), retains a
//! bounded ring of at most [`MAX_HUBBLE_FLOWS`] (5,000) records, aggregates per-edge L7 latencies
//! and Topology traffic edges every 200 ms, and cleanly kills/reaps the child on cancellation.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_analysis::hubble_flows::{
    MAX_HUBBLE_FLOWS, aggregate_hubble_l7_summaries, hubble_flows_to_traffic_edges,
    parse_hubble_flow_json_line,
};
use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_types::{
    AppError, ClusterId, ErrorKind, HubbleFlowBatch, HubbleFlowRecord, HubbleL7Protocol,
    HubbleStreamFilter, HubbleVerdict,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// Batching cadence for streaming Hubble L7 flow records into UI/core subscribers (`F-23.3`).
/// Coalescing interval between emitted [`HubbleFlowBatch`] snapshots (500ms).
pub const HUBBLE_BATCH_INTERVAL: Duration = Duration::from_millis(500);
/// Minimum backoff between full-ring re-aggregations under continuous high-rate flow traffic.
const HUBBLE_FULL_REAGG_MIN_INTERVAL: Duration = Duration::from_millis(1_000);

const MAX_HUBBLE_LINE_BYTES: usize = 1024 * 1024;
const MAX_HUBBLE_STDERR_BYTES: usize = 16 * 1024;
const HUBBLE_REAP_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_FALLBACK_BIN_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

/// Managed handle wrapping a running Hubble flow bridge task and its [`CancellationToken`].
///
/// Dropping the handle cancels the underlying token so the child `hubble` process is killed and
/// reaped promptly without leaking background processes.
#[derive(Debug)]
pub struct HubbleBridgeHandle {
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<Result<(), AppError>>>,
}

impl Drop for HubbleBridgeHandle {
    fn drop(&mut self) {
        if self.task.is_some() {
            self.cancel.cancel();
        }
    }
}

impl HubbleBridgeHandle {
    /// Spawns a new managed Hubble flow bridge.
    pub async fn spawn(
        filter: HubbleStreamFilter,
        binary_override: Option<PathBuf>,
        batch_tx: mpsc::Sender<HubbleFlowBatch>,
        cancel: CancellationToken,
    ) -> Result<Self, AppError> {
        let task =
            spawn_hubble_flow_bridge(filter, binary_override, batch_tx, cancel.clone()).await?;
        Ok(Self {
            cancel,
            task: Some(task),
        })
    }

    /// Signals cancellation to the bridge task and child `hubble` process.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Returns a clone of the bridge's [`CancellationToken`].
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Cancels the bridge and awaits clean task exit and child process reaping.
    pub async fn stop(mut self) -> Result<(), AppError> {
        self.cancel.cancel();
        let Some(task) = self.task.take() else {
            return Ok(());
        };
        match task.await {
            Ok(res) => res,
            Err(err) => Err(AppError::internal(format!(
                "hubble bridge task panicked or aborted: {err}"
            ))),
        }
    }

    /// Extracts the underlying [`tokio::task::JoinHandle`] without cancelling the bridge.
    #[must_use]
    pub fn into_join_handle(mut self) -> Option<tokio::task::JoinHandle<Result<(), AppError>>> {
        self.task.take()
    }
}

/// Validates [`HubbleStreamFilter`] fields and builds the explicit `hubble observe` argument list.
///
/// Always enforces `--output json --follow` and rejects empty values, whitespace, control
/// characters, leading `-` option flags, and shell metacharacters.
pub fn build_hubble_observe_args(filter: &HubbleStreamFilter) -> Result<Vec<String>, AppError> {
    let mut args = vec![
        "observe".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
        "--follow".to_owned(),
    ];

    if let Some(ref server) = filter.relay_server {
        let validated = validate_hubble_relay_server(server)?;
        args.push("--server".to_owned());
        args.push(validated.to_owned());
    }

    if let Some(ref ns) = filter.namespace {
        let validated = validate_hubble_namespace(ns)?;
        args.push("--namespace".to_owned());
        args.push(validated.to_owned());
    }

    if let Some(ref pod) = filter.pod {
        let validated = validate_hubble_pod(pod)?;
        args.push("--pod".to_owned());
        args.push(validated.to_owned());
    }

    if let Some(verdict) = filter.verdict
        && let Some(flag_val) = verdict_cli_value(verdict)
    {
        args.push("--verdict".to_owned());
        args.push(flag_val.to_owned());
    }

    if let Some(protocol) = filter.protocol
        && let Some(flag_val) = protocol_cli_value(protocol)
    {
        args.push("--protocol".to_owned());
        args.push(flag_val.to_owned());
    }

    Ok(args)
}

/// Probes for the local `hubble` CLI binary using `path_override` or pure-Rust `PATH` lookup
/// (checking `.exe`, `.cmd`, and `.bat` on Windows and standard Homebrew directories on macOS).
#[must_use]
pub fn probe_hubble_cli_path(path_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(override_path) = path_override {
        return override_path.is_file().then(|| override_path.to_path_buf());
    }
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    if let Some(found) = find_executable_in_path_for_mode("hubble", &path_env, cfg!(windows)) {
        return Some(found);
    }
    #[cfg(target_os = "macos")]
    {
        for dir in MACOS_FALLBACK_BIN_DIRS {
            let candidate = Path::new(dir).join("hubble");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Async variant of [`probe_hubble_cli_path`] that additionally hydrates macOS login-shell `PATH`
/// for Finder/Spotlight GUI launches.
pub async fn probe_hubble_cli_path_async(path_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(found) = probe_hubble_cli_path(path_override) {
        return Some(found);
    }
    if path_override.is_some() {
        return None;
    }
    #[cfg(target_os = "macos")]
    if let Some(login_path) = resolve_login_shell_path().await {
        return find_executable_in_path_for_mode("hubble", OsStr::new(&login_path), false);
    }
    None
}

/// Minimum drop ratio (`0.25` = 25%) triggering a [`HubbleAnomalySummary::drop_surge_warning`].
pub const HUBBLE_DROP_SURGE_RATIO_THRESHOLD: f64 = 0.25;
/// Minimum dropped flow count required before emitting a drop-surge warning.
pub const HUBBLE_DROP_SURGE_MIN_DROPS: usize = 5;

/// Aggregated DNS NXDOMAIN, L7 HTTP `5xx`, and drop-reason surge summary over a slice of
/// [`HubbleFlowRecord`]s (additive helper preserving [`HubbleFlowBatch`] ABI).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HubbleAnomalySummary {
    pub total_flows: usize,
    pub dropped_flows: usize,
    pub dns_nxdomain_count: usize,
    pub http_5xx_count: usize,
    pub top_drop_reasons: Vec<(String, usize)>,
    pub drop_surge_warning: Option<String>,
}

/// Incremental O(1)/O(log R) anomaly counter maintained as Hubble records enter/leave the ring.
#[derive(Default)]
struct IncrementalHubbleAnomalies {
    dropped_flows: usize,
    dns_nxdomain_count: usize,
    http_5xx_count: usize,
    drop_reasons: std::collections::BTreeMap<String, usize>,
}

impl IncrementalHubbleAnomalies {
    fn is_nxdomain(rec: &HubbleFlowRecord) -> bool {
        rec.protocol == HubbleL7Protocol::Dns
            && rec
                .l7_summary
                .as_deref()
                .is_some_and(|s| s.to_ascii_uppercase().contains("NXDOMAIN"))
    }

    fn is_http_5xx(rec: &HubbleFlowRecord) -> bool {
        rec.protocol == HubbleL7Protocol::Http
            && rec.status_code.is_some_and(|c| (500..600).contains(&c))
    }

    fn drop_reason_key(rec: &HubbleFlowRecord) -> &str {
        rec.drop_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("UNKNOWN")
    }

    fn record(&mut self, rec: &HubbleFlowRecord) {
        if rec.verdict == HubbleVerdict::Dropped {
            self.dropped_flows = self.dropped_flows.saturating_add(1);
            *self
                .drop_reasons
                .entry(Self::drop_reason_key(rec).to_owned())
                .or_insert(0) += 1;
        }
        if Self::is_nxdomain(rec) {
            self.dns_nxdomain_count = self.dns_nxdomain_count.saturating_add(1);
        }
        if Self::is_http_5xx(rec) {
            self.http_5xx_count = self.http_5xx_count.saturating_add(1);
        }
    }

    fn unrecord(&mut self, rec: &HubbleFlowRecord) {
        if rec.verdict == HubbleVerdict::Dropped {
            self.dropped_flows = self.dropped_flows.saturating_sub(1);
            let key = Self::drop_reason_key(rec);
            if let Some(cnt) = self.drop_reasons.get_mut(key) {
                if *cnt <= 1 {
                    self.drop_reasons.remove(key);
                } else {
                    *cnt -= 1;
                }
            }
        }
        if Self::is_nxdomain(rec) {
            self.dns_nxdomain_count = self.dns_nxdomain_count.saturating_sub(1);
        }
        if Self::is_http_5xx(rec) {
            self.http_5xx_count = self.http_5xx_count.saturating_sub(1);
        }
    }

    fn summary(&self, total_flows: usize) -> HubbleAnomalySummary {
        let mut top_drop_reasons: Vec<(String, usize)> = self
            .drop_reasons
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_drop_reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_drop_reasons.truncate(5);

        let drop_surge_warning = if total_flows > 0
            && self.dropped_flows >= HUBBLE_DROP_SURGE_MIN_DROPS
            && (self.dropped_flows as f64 / total_flows as f64) >= HUBBLE_DROP_SURGE_RATIO_THRESHOLD
        {
            let pct = (self.dropped_flows as f64 / total_flows as f64) * 100.0;
            let top = top_drop_reasons
                .first()
                .map_or("UNKNOWN", |(reason, _)| reason.as_str());
            Some(format!(
                "Hubble drop surge: {}/{total_flows} flows dropped ({pct:.1}%), top reason `{top}`",
                self.dropped_flows
            ))
        } else {
            None
        };

        HubbleAnomalySummary {
            total_flows,
            dropped_flows: self.dropped_flows,
            dns_nxdomain_count: self.dns_nxdomain_count,
            http_5xx_count: self.http_5xx_count,
            top_drop_reasons,
            drop_surge_warning,
        }
    }
}

/// Computes DNS `NXDOMAIN`, L7 HTTP `5xx`, top drop reasons, and drop-reason surge warnings
/// from parsed [`HubbleFlowRecord`]s.
#[must_use]
pub fn summarize_hubble_anomalies(records: &[HubbleFlowRecord]) -> HubbleAnomalySummary {
    let mut dropped_flows = 0usize;
    let mut dns_nxdomain_count = 0usize;
    let mut http_5xx_count = 0usize;
    let mut drop_reasons: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();

    for rec in records {
        if rec.verdict == HubbleVerdict::Dropped {
            dropped_flows += 1;
            let reason = rec
                .drop_reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("UNKNOWN");
            *drop_reasons.entry(reason.to_owned()).or_insert(0) += 1;
        }
        if rec.protocol == HubbleL7Protocol::Dns
            && rec
                .l7_summary
                .as_deref()
                .is_some_and(|s| s.to_ascii_uppercase().contains("NXDOMAIN"))
        {
            dns_nxdomain_count += 1;
        }
        if rec.protocol == HubbleL7Protocol::Http
            && rec.status_code.is_some_and(|c| (500..600).contains(&c))
        {
            http_5xx_count += 1;
        }
    }

    let mut top_drop_reasons: Vec<(String, usize)> = drop_reasons.into_iter().collect();
    top_drop_reasons.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_drop_reasons.truncate(5);

    let total_flows = records.len();
    let drop_surge_warning = if total_flows > 0
        && dropped_flows >= HUBBLE_DROP_SURGE_MIN_DROPS
        && (dropped_flows as f64 / total_flows as f64) >= HUBBLE_DROP_SURGE_RATIO_THRESHOLD
    {
        let pct = (dropped_flows as f64 / total_flows as f64) * 100.0;
        let top = top_drop_reasons
            .first()
            .map_or("UNKNOWN", |(reason, _)| reason.as_str());
        Some(format!(
            "Hubble drop surge: {dropped_flows}/{total_flows} flows dropped ({pct:.1}%), top reason `{top}`"
        ))
    } else {
        None
    };

    HubbleAnomalySummary {
        total_flows,
        dropped_flows,
        dns_nxdomain_count,
        http_5xx_count,
        top_drop_reasons,
        drop_surge_warning,
    }
}

/// Builds a [`HubbleFlowBatch`] synchronously from parsed [`HubbleFlowRecord`]s, enforcing the
/// [`MAX_HUBBLE_FLOWS`] bound and computing aggregated L7 latency summaries + Topology edges.
#[must_use]
pub fn build_hubble_batch_from_records(
    cluster_id: ClusterId,
    mut records: Vec<HubbleFlowRecord>,
) -> HubbleFlowBatch {
    if records.len() > MAX_HUBBLE_FLOWS {
        let drop_prefix = records.len() - MAX_HUBBLE_FLOWS;
        records.drain(..drop_prefix);
    }
    let service_summaries = aggregate_hubble_l7_summaries(&records);
    let topology_edges = hubble_flows_to_traffic_edges(&records);
    HubbleFlowBatch {
        cluster_id,
        flows: records,
        service_summaries,
        topology_edges,
    }
}

/// Spawns `hubble observe --output json --follow` via [`command_no_window`] (`kill_on_drop(true)`),
/// parses NDJSON flow lines into a bounded [`MAX_HUBBLE_FLOWS`] ring, batches aggregated
/// [`HubbleFlowBatch`] payloads every 200 ms, and cleanly kills/reaps the child on `cancel`.
pub async fn spawn_hubble_flow_bridge(
    filter: HubbleStreamFilter,
    binary_override: Option<PathBuf>,
    batch_tx: mpsc::Sender<HubbleFlowBatch>,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<(), AppError>>, AppError> {
    let args = build_hubble_observe_args(&filter)?;
    let binary_path = match binary_override {
        Some(path) => path,
        None => probe_hubble_cli_path_async(None).await.ok_or_else(|| {
            AppError::new(
                ErrorKind::Unsupported,
                "Hubble CLI (`hubble`) is not installed or not found on PATH",
            )
        })?,
    };

    let mut cmd = command_no_window(&binary_path);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(login_path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", login_path);
    }

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            AppError::new(
                ErrorKind::Unsupported,
                format!(
                    "Hubble CLI `{}` is not installed or not executable",
                    binary_path.display()
                ),
            )
        } else {
            AppError::internal(format!("failed spawning hubble CLI: {err}"))
        }
    })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::internal("failed attaching piped stdout on hubble CLI process"))?;
    let stderr = child.stderr.take();

    let task = tokio::spawn(async move {
        let stderr_task = tokio::spawn(drain_stderr_bounded(stderr, MAX_HUBBLE_STDERR_BYTES));
        let mut reader = BufReader::new(stdout);
        let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut line_oversized = false;
        let mut ring: VecDeque<HubbleFlowRecord> = VecDeque::new();
        let mut anomaly_tracker = IncrementalHubbleAnomalies::default();
        let mut dirty = false;
        let mut new_since_emit: usize = 0;
        let mut last_full_emit: Option<std::time::Instant> = None;
        let mut ticker = tokio::time::interval(HUBBLE_BATCH_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut cancelled = false;
        let mut read_error: Option<AppError> = None;

        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    cancelled = true;
                    break;
                }
                line_res = read_bounded_hubble_line(
                    &mut reader,
                    &mut line_buf,
                    &mut line_oversized,
                    MAX_HUBBLE_LINE_BYTES,
                ) => {
                    match line_res {
                        Ok(BoundedLineRead::Line(line)) => {
                            let Some(rec) = parse_hubble_flow_json_line(&line) else {
                                continue;
                            };
                            if !record_matches_filter(&rec, &filter) {
                                continue;
                            }
                            if ring.len() >= MAX_HUBBLE_FLOWS
                                && let Some(evicted) = ring.pop_front()
                            {
                                anomaly_tracker.unrecord(&evicted);
                            }
                            anomaly_tracker.record(&rec);
                            ring.push_back(rec);
                            dirty = true;
                            new_since_emit = new_since_emit.saturating_add(1);
                        }
                        Ok(BoundedLineRead::SkippedOversized) => {
                            continue;
                        }
                        Ok(BoundedLineRead::Eof) => {
                            break;
                        }
                        Err(err) => {
                            read_error = Some(AppError::internal(format!(
                                "failed reading hubble observe stdout: {err}"
                            )));
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if dirty {
                        let ring_is_large = ring.len() >= 1_000;
                        let throttled = ring_is_large
                            && new_since_emit < 50
                            && last_full_emit
                                .is_some_and(|t| t.elapsed() < HUBBLE_FULL_REAGG_MIN_INTERVAL);
                        if !throttled {
                            let mut snapshot_vec = Vec::with_capacity(ring.len());
                            snapshot_vec.extend(ring.iter().cloned());
                            let batch = build_hubble_batch_from_records(
                                filter.cluster_id.clone(),
                                snapshot_vec,
                            );
                            let anomalies = anomaly_tracker.summary(ring.len());
                            if let Some(ref warn_msg) = anomalies.drop_surge_warning {
                                tracing::warn!(
                                    cluster = %filter.cluster_id,
                                    dns_nxdomain = anomalies.dns_nxdomain_count,
                                    http_5xx = anomalies.http_5xx_count,
                                    "{warn_msg}"
                                );
                            } else if anomalies.dns_nxdomain_count > 0
                                || anomalies.http_5xx_count > 0
                            {
                                tracing::debug!(
                                    cluster = %filter.cluster_id,
                                    dns_nxdomain = anomalies.dns_nxdomain_count,
                                    http_5xx = anomalies.http_5xx_count,
                                    "Hubble L7 anomalies observed in flow batch"
                                );
                            }
                            dirty = false;
                            new_since_emit = 0;
                            last_full_emit = Some(std::time::Instant::now());
                            if !send_batch_cancellable(&batch_tx, batch, &cancel).await {
                                cancelled = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if cancelled {
            kill_and_reap_child(&mut child).await;
            stderr_task.abort();
            return Ok(());
        }

        if dirty {
            let batch = build_hubble_batch_from_records(
                filter.cluster_id.clone(),
                ring.iter().cloned().collect(),
            );
            let _ = send_batch_cancellable(&batch_tx, batch, &cancel).await;
        }

        let exit_status = match tokio::time::timeout(HUBBLE_REAP_TIMEOUT, child.wait()).await {
            Ok(Ok(status)) => Some(status),
            Ok(Err(_)) | Err(_) => {
                kill_and_reap_child(&mut child).await;
                None
            }
        };

        let stderr_text = tokio::time::timeout(HUBBLE_REAP_TIMEOUT, stderr_task)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();

        if let Some(err) = read_error {
            return Err(err);
        }

        if let Some(status) = exit_status
            && !status.success()
            && !cancel.is_cancelled()
        {
            let detail = stderr_text.trim();
            let msg = if detail.is_empty() {
                format!("hubble observe exited with status {status}")
            } else {
                format!("hubble observe exited with status {status}: {detail}")
            };
            return Err(AppError::new(ErrorKind::Network, msg));
        }

        Ok(())
    });

    Ok(task)
}

async fn send_batch_cancellable(
    tx: &mpsc::Sender<HubbleFlowBatch>,
    batch: HubbleFlowBatch,
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = tx.send(batch) => res.is_ok(),
    }
}

async fn kill_and_reap_child(child: &mut tokio::process::Child) {
    drop(child.start_kill());
    if tokio::time::timeout(HUBBLE_REAP_TIMEOUT, child.wait())
        .await
        .is_err()
    {
        drop(child.kill().await);
        drop(tokio::time::timeout(HUBBLE_REAP_TIMEOUT, child.wait()).await);
    }
}

enum BoundedLineRead {
    Line(String),
    SkippedOversized,
    Eof,
}

/// Cancel-safe bounded line reader using `fill_buf()` so malformed Hubble streams without `\n`
/// can never allocate unbounded memory beyond `max_bytes` (`DR-31`).
async fn read_bounded_hubble_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    oversized: &mut bool,
    max_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() && !*oversized {
                return Ok(BoundedLineRead::Eof);
            }
            let was_oversized = *oversized;
            *oversized = false;
            if was_oversized {
                buf.clear();
                return Ok(BoundedLineRead::SkippedOversized);
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            let line = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLineRead::Line(line));
        }

        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let segment = &avail[..nl_pos];
            if !*oversized {
                if buf.len().saturating_add(segment.len()) > max_bytes {
                    *oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(segment);
                }
            }
            reader.consume(nl_pos + 1);
            let was_oversized = *oversized;
            *oversized = false;
            if was_oversized {
                buf.clear();
                return Ok(BoundedLineRead::SkippedOversized);
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            let line = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLineRead::Line(line));
        }

        let len = avail.len();
        if !*oversized {
            if buf.len().saturating_add(len) > max_bytes {
                *oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
}

async fn drain_stderr_bounded(stderr: Option<tokio::process::ChildStderr>, cap: usize) -> String {
    let Some(mut reader) = stderr else {
        return String::new();
    };
    let mut captured = Vec::new();
    let mut chunk = [0_u8; 2048];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < cap {
                    let take = (cap - captured.len()).min(n);
                    captured.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

fn record_matches_filter(rec: &HubbleFlowRecord, filter: &HubbleStreamFilter) -> bool {
    if let Some(verdict) = filter.verdict
        && verdict != HubbleVerdict::Unknown
        && rec.verdict != verdict
    {
        return false;
    }
    if let Some(protocol) = filter.protocol
        && protocol != HubbleL7Protocol::Unknown
        && rec.protocol != protocol
    {
        return false;
    }
    true
}

fn verdict_cli_value(verdict: HubbleVerdict) -> Option<&'static str> {
    match verdict {
        HubbleVerdict::Forwarded => Some("FORWARDED"),
        HubbleVerdict::Dropped => Some("DROPPED"),
        HubbleVerdict::Audit => Some("AUDIT"),
        HubbleVerdict::Error => Some("ERROR"),
        HubbleVerdict::Unknown => None,
    }
}

fn protocol_cli_value(protocol: HubbleL7Protocol) -> Option<&'static str> {
    match protocol {
        HubbleL7Protocol::Http => Some("http"),
        HubbleL7Protocol::Dns => Some("dns"),
        HubbleL7Protocol::Grpc => Some("grpc"),
        HubbleL7Protocol::Tcp => Some("tcp"),
        HubbleL7Protocol::Udp => Some("udp"),
        HubbleL7Protocol::Unknown => None,
    }
}

fn contains_shell_or_control(value: &str) -> bool {
    value.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\\'
                    | '\''
                    | '"'
                    | '*'
                    | '?'
                    | '{'
                    | '}'
                    | '~'
                    | '#'
                    | '!'
            )
    })
}

fn validate_hubble_namespace(raw: &str) -> Result<&str, AppError> {
    if raw.is_empty() || raw.len() > 63 {
        return Err(AppError::validation(
            "Hubble filter namespace must be 1..=63 characters",
        ));
    }
    if raw.starts_with('-') || contains_shell_or_control(raw) {
        return Err(AppError::validation(format!(
            "invalid Hubble filter namespace `{raw}`"
        )));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AppError::validation(format!(
            "Hubble filter namespace `{raw}` contains disallowed characters"
        )));
    }
    Ok(raw)
}

fn validate_hubble_pod(raw: &str) -> Result<&str, AppError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(AppError::validation(
            "Hubble filter pod must be 1..=253 characters",
        ));
    }
    if raw.starts_with('-')
        || raw.ends_with('/')
        || raw.contains("..")
        || raw.contains("//")
        || contains_shell_or_control(raw)
    {
        return Err(AppError::validation(format!(
            "invalid Hubble filter pod `{raw}`"
        )));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(AppError::validation(format!(
            "Hubble filter pod `{raw}` contains disallowed characters"
        )));
    }
    Ok(raw)
}

fn validate_hubble_relay_server(raw: &str) -> Result<&str, AppError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(AppError::validation(
            "Hubble relay_server must be 1..=253 characters",
        ));
    }
    if raw.starts_with('-') || contains_shell_or_control(raw) {
        return Err(AppError::validation(format!(
            "invalid Hubble relay_server `{raw}`"
        )));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'[')
        || !bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/' | b'[' | b']')
        })
    {
        return Err(AppError::validation(format!(
            "Hubble relay_server `{raw}` contains disallowed characters"
        )));
    }
    Ok(raw)
}

fn find_executable_in_path_for_mode(
    binary: &str,
    path_env: &OsStr,
    windows_mode: bool,
) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        if windows_mode {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{binary}.{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_hubble_observe_args_validates_and_builds_flags() {
        let filter = HubbleStreamFilter {
            cluster_id: ClusterId::from("dev-1"),
            namespace: Some("payments".to_owned()),
            pod: Some("payments/checkout-0".to_owned()),
            verdict: Some(HubbleVerdict::Dropped),
            protocol: Some(HubbleL7Protocol::Http),
            relay_server: Some("127.0.0.1:4245".to_owned()),
        };

        let args = build_hubble_observe_args(&filter).unwrap();
        assert_eq!(
            args,
            vec![
                "observe",
                "--output",
                "json",
                "--follow",
                "--server",
                "127.0.0.1:4245",
                "--namespace",
                "payments",
                "--pod",
                "payments/checkout-0",
                "--verdict",
                "DROPPED",
                "--protocol",
                "http",
            ]
        );
    }

    #[test]
    fn build_hubble_observe_args_rejects_option_and_shell_injection() {
        let bad_namespaces = [
            "",
            "   ",
            "-n",
            "--all-namespaces",
            "default;rm -rf /",
            "default|cat",
            "default$(whoami)",
            "default`id`",
            "default\n--server=evil",
            "default space",
        ];
        for ns in bad_namespaces {
            let filter = HubbleStreamFilter {
                cluster_id: ClusterId::from("dev-1"),
                namespace: Some(ns.to_owned()),
                ..HubbleStreamFilter::default()
            };
            assert!(
                build_hubble_observe_args(&filter).is_err(),
                "namespace `{ns:?}` must be rejected"
            );
        }

        for pod in ["", "-evil", "ns/../etc", "pod;id", "pod\x00name"] {
            let filter = HubbleStreamFilter {
                cluster_id: ClusterId::from("dev-1"),
                pod: Some(pod.to_owned()),
                ..HubbleStreamFilter::default()
            };
            assert!(
                build_hubble_observe_args(&filter).is_err(),
                "pod `{pod:?}` must be rejected"
            );
        }

        for server in [
            "",
            "--tls-allow-insecure",
            "127.0.0.1:4245;id",
            "127.0.0.1:4245\n",
            "127.0.0.1 4245",
        ] {
            let filter = HubbleStreamFilter {
                cluster_id: ClusterId::from("dev-1"),
                relay_server: Some(server.to_owned()),
                ..HubbleStreamFilter::default()
            };
            assert!(
                build_hubble_observe_args(&filter).is_err(),
                "relay_server `{server:?}` must be rejected"
            );
        }
    }

    #[test]
    fn probe_hubble_cli_path_supports_override_and_windows_extensions() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = tmp.path().join("hubble.exe");
        std::fs::write(&fake_bin, b"MZ").unwrap();

        assert_eq!(
            probe_hubble_cli_path(Some(&fake_bin)),
            Some(fake_bin.clone())
        );
        assert!(probe_hubble_cli_path(Some(&tmp.path().join("missing-hubble"))).is_none());

        assert_eq!(
            find_executable_in_path_for_mode("hubble", tmp.path().as_os_str(), true),
            Some(fake_bin)
        );
        assert!(
            find_executable_in_path_for_mode("hubble", tmp.path().as_os_str(), false).is_none()
        );
    }

    #[test]
    fn build_hubble_batch_from_records_caps_ring_and_computes_summaries() {
        let mut records = Vec::with_capacity(MAX_HUBBLE_FLOWS + 10);
        for idx in 0..(MAX_HUBBLE_FLOWS + 10) {
            records.push(HubbleFlowRecord {
                timestamp_epoch_ms: idx as i64,
                verdict: HubbleVerdict::Forwarded,
                source_namespace: "edge".to_owned(),
                source_pod: "gw-0".to_owned(),
                source_workload: "gateway".to_owned(),
                dest_namespace: "payments".to_owned(),
                dest_pod: "api-0".to_owned(),
                dest_workload: "checkout".to_owned(),
                dest_port: 8080,
                protocol: HubbleL7Protocol::Http,
                l7_summary: Some("GET /healthz -> 200".to_owned()),
                status_code: Some(200),
                latency_ms: Some(12.5),
                is_error: false,
                drop_reason: None,
            });
        }

        let batch = build_hubble_batch_from_records(ClusterId::from("prod-1"), records);
        assert_eq!(batch.flows.len(), MAX_HUBBLE_FLOWS);
        assert_eq!(batch.flows[0].timestamp_epoch_ms, 10);
        assert_eq!(batch.service_summaries.len(), 1);
        assert_eq!(
            batch.service_summaries[0].total_flows,
            MAX_HUBBLE_FLOWS as u64
        );
        assert_eq!(batch.topology_edges.len(), 1);
        assert_eq!(batch.topology_edges[0].source_workload, "gateway");
        assert_eq!(batch.topology_edges[0].target_workload, "checkout");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_hubble_flow_bridge_batches_ndjson_and_filters_verdict() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("fake-hubble.sh");
        let content = concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"flow\":{\"time\":\"2026-01-01T00:00:01Z\",\"verdict\":\"FORWARDED\",\"source\":{\"namespace\":\"edge\",\"pod_name\":\"gw-0\",\"workloads\":[{\"name\":\"gateway\"}]},\"destination\":{\"namespace\":\"payments\",\"pod_name\":\"api-0\",\"workloads\":[{\"name\":\"checkout\"}]},\"l4\":{\"TCP\":{\"destination_port\":8080}},\"l7\":{\"latency_ns\":15000000,\"http\":{\"method\":\"GET\",\"url\":\"/pay\",\"code\":200}}}}'\n",
            "printf '%s\\n' 'not valid json line'\n",
            "printf '%s\\n' '{\"flow\":{\"time\":\"2026-01-01T00:00:02Z\",\"verdict\":\"DROPPED\",\"drop_reason_desc\":\"POLICY_DENIED\",\"source\":{\"namespace\":\"edge\",\"pod_name\":\"gw-0\",\"workloads\":[{\"name\":\"gateway\"}]},\"destination\":{\"namespace\":\"payments\",\"pod_name\":\"db-0\",\"workloads\":[{\"name\":\"postgres\"}]},\"l4\":{\"TCP\":{\"destination_port\":5432}}}}'\n",
        );
        std::fs::write(&script, content).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let filter = HubbleStreamFilter {
            cluster_id: ClusterId::from("staging-1"),
            verdict: Some(HubbleVerdict::Dropped),
            ..HubbleStreamFilter::default()
        };
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let join = spawn_hubble_flow_bridge(filter, Some(script), tx, cancel)
            .await
            .unwrap();

        let batch = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("expected hubble flow batch")
            .expect("batch channel should yield a batch");

        assert_eq!(batch.cluster_id, ClusterId::from("staging-1"));
        assert_eq!(batch.flows.len(), 1);
        assert_eq!(batch.flows[0].verdict, HubbleVerdict::Dropped);
        assert_eq!(batch.flows[0].dest_workload, "postgres");
        assert_eq!(batch.service_summaries.len(), 1);
        assert_eq!(batch.service_summaries[0].dropped_flows, 1);
        assert_eq!(batch.topology_edges.len(), 1);

        tokio::time::timeout(Duration::from_secs(3), join)
            .await
            .expect("bridge task must exit promptly")
            .unwrap()
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_hubble_flow_bridge_kills_and_reaps_child_on_cancel() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("streaming-hubble.sh");
        let content = concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' '{\"flow\":{\"time\":\"2026-01-01T00:00:01Z\",\"verdict\":\"FORWARDED\",\"source\":{\"namespace\":\"edge\",\"pod_name\":\"gw-0\"},\"destination\":{\"namespace\":\"payments\",\"pod_name\":\"api-0\"},\"l4\":{\"TCP\":{\"destination_port\":8080}}}}'\n",
            "exec sleep 60\n",
        );
        std::fs::write(&script, content).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let filter = HubbleStreamFilter {
            cluster_id: ClusterId::from("staging-1"),
            ..HubbleStreamFilter::default()
        };
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let handle = HubbleBridgeHandle::spawn(filter, Some(script), tx, cancel)
            .await
            .unwrap();

        // Wait deterministically for the first batched flow before cancelling.
        let batch = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("expected initial batch")
            .expect("channel must remain open until cancel");
        assert_eq!(batch.flows.len(), 1);

        tokio::time::timeout(Duration::from_secs(3), handle.stop())
            .await
            .expect("cancelled bridge must kill and reap child promptly")
            .unwrap();
    }

    #[tokio::test]
    async fn dr31_bounded_hubble_line_reader_skips_oversized_without_unbounded_alloc() {
        let huge_line = "x".repeat(512);
        let data = format!("ok-1\n{huge_line}\nok-2\r\n");
        let mut reader = BufReader::new(std::io::Cursor::new(data.into_bytes()));
        let mut buf = Vec::new();
        let mut oversized = false;

        let r1 = read_bounded_hubble_line(&mut reader, &mut buf, &mut oversized, 64)
            .await
            .unwrap();
        assert!(matches!(r1, BoundedLineRead::Line(ref s) if s == "ok-1"));

        let r2 = read_bounded_hubble_line(&mut reader, &mut buf, &mut oversized, 64)
            .await
            .unwrap();
        assert!(matches!(r2, BoundedLineRead::SkippedOversized));
        assert!(buf.len() <= 64);

        let r3 = read_bounded_hubble_line(&mut reader, &mut buf, &mut oversized, 64)
            .await
            .unwrap();
        assert!(matches!(r3, BoundedLineRead::Line(ref s) if s == "ok-2"));

        let r4 = read_bounded_hubble_line(&mut reader, &mut buf, &mut oversized, 64)
            .await
            .unwrap();
        assert!(matches!(r4, BoundedLineRead::Eof));
    }

    #[test]
    fn summarize_hubble_anomalies_counts_nxdomain_http_5xx_and_drop_surge() {
        let mut records = Vec::new();
        for i in 0..5 {
            records.push(HubbleFlowRecord {
                verdict: HubbleVerdict::Dropped,
                drop_reason: Some(if i < 4 {
                    "POLICY_DENIED".to_owned()
                } else {
                    "CT_TRUNCATED_OR_INVALID_HEADER".to_owned()
                }),
                protocol: HubbleL7Protocol::Tcp,
                ..HubbleFlowRecord::default()
            });
        }
        records.push(HubbleFlowRecord {
            verdict: HubbleVerdict::Forwarded,
            protocol: HubbleL7Protocol::Dns,
            l7_summary: Some("A missing.internal. -> NXDOMAIN".to_owned()),
            ..HubbleFlowRecord::default()
        });
        records.push(HubbleFlowRecord {
            verdict: HubbleVerdict::Forwarded,
            protocol: HubbleL7Protocol::Http,
            status_code: Some(503),
            is_error: true,
            ..HubbleFlowRecord::default()
        });
        records.push(HubbleFlowRecord {
            verdict: HubbleVerdict::Forwarded,
            protocol: HubbleL7Protocol::Http,
            status_code: Some(200),
            ..HubbleFlowRecord::default()
        });

        let summary = super::summarize_hubble_anomalies(&records);
        assert_eq!(summary.total_flows, 8);
        assert_eq!(summary.dropped_flows, 5);
        assert_eq!(summary.dns_nxdomain_count, 1);
        assert_eq!(summary.http_5xx_count, 1);
        assert_eq!(summary.top_drop_reasons[0], ("POLICY_DENIED".to_owned(), 4));
        let warn = summary
            .drop_surge_warning
            .expect("expected drop surge warning");
        assert!(warn.contains("POLICY_DENIED"), "got: {warn}");
        assert!(warn.contains("5/8"), "got: {warn}");
    }
}

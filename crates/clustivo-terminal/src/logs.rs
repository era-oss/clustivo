//! Stern-style multi-pod streaming log ring buffer, ANSI SGR parser, severity detector,
//! fast SIMD/regex/fuzzy filter engine, and plain-text/NDJSON exporter.

use std::collections::{BinaryHeap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anstyle_parse::{Params, Parser, Perform};
use clustivo_types::{
    LogDensityBucket, LogLine, LogSeverity, LogSpan, LogStreamId, extract_json_log_fields,
};
use dashmap::DashMap;
use memchr::memmem;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as NucleoConfig, Matcher, Utf32Str};
use regex::{Regex, RegexBuilder};

/// Default maximum buffered lines per log stream.
pub const DEFAULT_MAX_LOG_LINES: usize = 100_000;

/// Default maximum buffered raw+plain bytes per log stream (`64 MiB`).
pub const DEFAULT_MAX_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Soft global cap on simultaneously tracked log streams before evicting oldest streams.
pub const MAX_GLOBAL_STREAMS: usize = 64;

/// Soft global cap on total buffered bytes across all streams (`256 MiB`).
pub const MAX_TOTAL_LOG_BYTES: usize = 256 * 1024 * 1024;

/// Maximum compiled NFA/DFA size (`1 MiB`) for user-supplied log regex filters.
const MAX_LOG_REGEX_SIZE_BYTES: usize = 1 << 20;

/// High-contrast deterministic palette used to distinguish pods/containers in merged log views.
pub const POD_COLOR_PALETTE: [[u8; 3]; 12] = [
    [97, 175, 239],  // blue
    [152, 195, 121], // green
    [229, 192, 123], // amber
    [198, 120, 221], // purple
    [86, 182, 194],  // cyan
    [224, 108, 117], // coral
    [209, 154, 102], // orange
    [130, 170, 255], // indigo
    [127, 219, 202], // teal
    [240, 113, 120], // rose
    [195, 232, 141], // lime
    [199, 146, 234], // violet
];

/// Deterministically hashes `(pod_name, container_name)` onto a palette index `0..12`.
#[must_use]
pub fn color_index_for_pod(pod_name: &str, container_name: &str) -> u8 {
    // FNV-1a 64-bit hash for stable cross-run deterministic pod colors.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in pod_name
        .bytes()
        .chain(std::iter::once(b':'))
        .chain(container_name.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    u8::try_from(hash % POD_COLOR_PALETTE.len() as u64).unwrap_or(0)
}

/// Returns the RGB color corresponding to a `pod_color_index`.
#[must_use]
pub fn color_rgb(index: u8) -> [u8; 3] {
    POD_COLOR_PALETTE[usize::from(index) % POD_COLOR_PALETTE.len()]
}

/// Matching strategy for [`LogFilter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogFilterMode {
    #[default]
    Substring,
    Regex,
    Fuzzy,
}

/// Filter specification evaluated over buffered log lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub query: String,
    pub mode: LogFilterMode,
    pub case_sensitive: bool,
    pub include_regex: Option<String>,
    pub exclude_regex: Option<String>,
    pub min_severity: Option<LogSeverity>,
    pub pod_filter: Option<String>,
    pub container_filter: Option<String>,
    /// Optional relative lookback window in seconds (e.g. `300` for `5m`) (`F-07.3`).
    pub since_seconds: Option<u64>,
    /// Optional reference UTC epoch ms used when evaluating `since_seconds` (defaults to now).
    pub now_epoch_ms: Option<i64>,
}

/// Per-stream UI view toggles persisted inside [`LogEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogViewOptions {
    pub follow: bool,
    pub paused: bool,
    pub wrap: bool,
    pub show_timestamps: bool,
}

impl Default for LogViewOptions {
    fn default() -> Self {
        Self {
            follow: true,
            paused: false,
            wrap: false,
            show_timestamps: true,
        }
    }
}

/// Export format supported by [`LogEngine::export`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogExportFormat {
    PlainText,
    Ndjson,
    /// Strips pod, container, timestamp prefixes, and ANSI escapes for clean clipboard copy (`F-07.3`).
    RawLinesOnly,
}

/// Key/value summary entry produced by [`pretty_format_json_line`] for the JSON side drawer (`F-07.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonLogField {
    pub key: String,
    pub value: String,
    pub value_type: &'static str,
}

/// Pretty-printed JSON payload plus structured top-level key/value fields (`F-07.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrettyJsonLogLine {
    pub pretty_json: String,
    pub fields: Vec<JsonLogField>,
}

/// Maximum compiled `(pattern, case_sensitive)` regex entries cached in `LogEngine`.
const MAX_CACHED_LOG_REGEXES: usize = 16;

#[derive(Default)]
struct StreamBuffer {
    lines: VecDeque<LogLine>,
    timestamp_ns: VecDeque<Option<i128>>,
    total_bytes: usize,
    last_touch_seq: u64,
    options: LogViewOptions,
    include_pattern: Option<String>,
    include_regex: Option<Regex>,
    exclude_pattern: Option<String>,
    exclude_regex: Option<Regex>,
    since_seconds: Option<u64>,
}

impl StreamBuffer {
    fn push(
        &mut self,
        line: LogLine,
        max_lines: usize,
        max_bytes: usize,
        touch_seq: u64,
    ) -> (usize, usize) {
        let approx_bytes = line_byte_size(&line);
        let ts_ns = line
            .timestamp_rfc3339
            .as_deref()
            .and_then(parse_rfc3339_epoch_ns);
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        self.lines.push_back(line);
        self.timestamp_ns.push_back(ts_ns);
        self.last_touch_seq = touch_seq;

        let mut evicted_bytes = 0usize;
        while self.lines.len() > max_lines || (self.total_bytes > max_bytes && self.lines.len() > 1)
        {
            if let Some(evicted) = self.lines.pop_front() {
                let _ = self.timestamp_ns.pop_front();
                let sz = line_byte_size(&evicted);
                self.total_bytes = self.total_bytes.saturating_sub(sz);
                evicted_bytes = evicted_bytes.saturating_add(sz);
            } else {
                break;
            }
        }
        (approx_bytes, evicted_bytes)
    }
}

struct HeapLineRef<'a> {
    ts_ns: Option<i128>,
    raw_ts: Option<&'a str>,
    seq: u64,
    idx: usize,
}

impl HeapLineRef<'_> {
    fn cmp_chrono(&self, other: &Self) -> std::cmp::Ordering {
        self.ts_ns
            .cmp(&other.ts_ns)
            .then_with(|| {
                if self.ts_ns.is_none() {
                    self.raw_ts.cmp(&other.raw_ts)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.idx.cmp(&other.idx))
    }
}

// Reversed ordering so `BinaryHeap` pops the chronologically oldest item.
impl Ord for HeapLineRef<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.cmp_chrono(self)
    }
}

impl PartialOrd for HeapLineRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for HeapLineRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_chrono(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for HeapLineRef<'_> {}

struct EvictGuard<'a>(&'a AtomicBool);

impl Drop for EvictGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn line_byte_size(line: &LogLine) -> usize {
    line.raw_text.as_ref().map_or(0, |r| r.len())
        + line.plain_text.len()
        + line.pod_name.len()
        + line.container_name.len()
        + line.timestamp_rfc3339.as_ref().map_or(0, String::len)
        + line.trace_id.as_ref().map_or(0, |t| t.len())
        + line.span_id.as_ref().map_or(0, |s| s.len())
        + line.json_level.as_ref().map_or(0, |l| l.len())
        + line.spans.len() * std::mem::size_of::<LogSpan>()
        + 64
}

/// Bounded multi-pod log ring buffer and SIMD/regex/fuzzy search engine.
pub struct LogEngine {
    streams: DashMap<LogStreamId, StreamBuffer>,
    regex_cache: std::sync::Mutex<VecDeque<((String, bool), Regex)>>,
    next_seq: AtomicU64,
    touch_clock: AtomicU64,
    global_bytes: AtomicUsize,
    evicting: AtomicBool,
    max_lines: usize,
    max_bytes: usize,
    max_global_streams: usize,
    max_total_bytes: usize,
}

impl std::fmt::Debug for LogEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogEngine")
            .field("stream_count", &self.streams.len())
            .field("max_lines", &self.max_lines)
            .field("max_bytes", &self.max_bytes)
            .field("global_bytes", &self.global_bytes.load(Ordering::Relaxed))
            .field("max_global_streams", &self.max_global_streams)
            .field("max_total_bytes", &self.max_total_bytes)
            .finish()
    }
}

impl Default for LogEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl LogEngine {
    /// Creates a [`LogEngine`] with default limits (`100,000` lines / `64 MiB` per stream).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_LOG_LINES, DEFAULT_MAX_LOG_BYTES)
    }

    /// Creates a [`LogEngine`] with custom per-stream line and byte limits.
    #[must_use]
    pub fn with_limits(max_lines: usize, max_bytes: usize) -> Self {
        let clamped_bytes = max_bytes.max(1);
        Self {
            streams: DashMap::new(),
            regex_cache: std::sync::Mutex::new(VecDeque::new()),
            next_seq: AtomicU64::new(1),
            touch_clock: AtomicU64::new(1),
            global_bytes: AtomicUsize::new(0),
            evicting: AtomicBool::new(false),
            max_lines: max_lines.max(1),
            max_bytes: clamped_bytes,
            max_global_streams: MAX_GLOBAL_STREAMS,
            max_total_bytes: MAX_TOTAL_LOG_BYTES.max(clamped_bytes),
        }
    }

    fn adjust_global_bytes(&self, added: usize, removed: usize) {
        if added >= removed {
            let delta = added - removed;
            if delta > 0 {
                self.global_bytes.fetch_add(delta, Ordering::Relaxed);
            }
        } else {
            let delta = removed - added;
            let mut cur = self.global_bytes.load(Ordering::Relaxed);
            while let Err(next) = self.global_bytes.compare_exchange_weak(
                cur,
                cur.saturating_sub(delta),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                cur = next;
            }
        }
    }

    fn evict_oldest_streams_if_needed(&self, protected: &LogStreamId) {
        let over_streams = self.streams.len() > self.max_global_streams;
        let over_bytes = self.global_bytes.load(Ordering::Relaxed) > self.max_total_bytes;
        if !over_streams && !over_bytes {
            return;
        }
        if self
            .evicting
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = EvictGuard(&self.evicting);

        let mut candidates: Vec<(LogStreamId, u64)> = self
            .streams
            .iter()
            .filter_map(|entry| {
                if entry.key() == protected {
                    None
                } else {
                    Some((entry.key().clone(), entry.value().last_touch_seq))
                }
            })
            .collect();
        candidates.sort_by_key(|(_, touch)| *touch);

        for (victim_id, _) in candidates {
            if self.streams.len() <= self.max_global_streams
                && self.global_bytes.load(Ordering::Relaxed) <= self.max_total_bytes
            {
                break;
            }
            if let Some((_, removed)) = self.streams.remove(&victim_id) {
                self.adjust_global_bytes(0, removed.total_bytes);
            }
        }
    }

    fn get_or_compile_regex(&self, pattern: &str, case_sensitive: bool) -> Option<Regex> {
        if let Ok(guard) = self.regex_cache.lock()
            && let Some((_, re)) = guard
                .iter()
                .find(|((p, cs), _)| *cs == case_sensitive && p == pattern)
        {
            return Some(re.clone());
        }
        let compiled = RegexBuilder::new(pattern)
            .case_insensitive(!case_sensitive)
            .size_limit(MAX_LOG_REGEX_SIZE_BYTES)
            .build()
            .ok()?;
        if let Ok(mut guard) = self.regex_cache.lock() {
            if guard.len() >= MAX_CACHED_LOG_REGEXES {
                let _ = guard.pop_front();
            }
            guard.push_back(((pattern.to_owned(), case_sensitive), compiled.clone()));
        }
        Some(compiled)
    }

    /// Pushes a pre-built [`LogLine`] into the bounded ring buffer for `stream_id`.
    pub fn push_line(&self, stream_id: &LogStreamId, line: LogLine) {
        let touch_seq = self.touch_clock.fetch_add(1, Ordering::Relaxed);
        let (added, evicted) = {
            let mut entry = self.streams.entry(stream_id.clone()).or_default();
            entry.push(line, self.max_lines, self.max_bytes, touch_seq)
        };
        self.adjust_global_bytes(added, evicted);
        self.evict_oldest_streams_if_needed(stream_id);
    }

    /// Parses a raw log line (ANSI escapes, JSON detection, severity, deterministic pod color),
    /// appends it to `stream_id`, and returns the stored [`LogLine`].
    pub fn ingest_raw(
        &self,
        stream_id: &LogStreamId,
        pod_name: &str,
        container_name: &str,
        raw_text: &str,
        timestamp_rfc3339: Option<String>,
        pod_terminated: bool,
    ) -> LogLine {
        let (plain_text, spans) = parse_ansi_spans(raw_text);
        let is_json = looks_like_json(&plain_text);
        let severity = detect_severity(&plain_text, is_json);
        let (trace_id, span_id, json_level) = if is_json {
            extract_json_log_fields(&plain_text)
        } else {
            (None, None, None)
        };
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let raw_opt = (raw_text != plain_text).then(|| raw_text.to_owned().into_boxed_str());
        let line = LogLine {
            seq,
            timestamp_rfc3339,
            pod_name: std::sync::Arc::from(pod_name),
            container_name: std::sync::Arc::from(container_name),
            pod_color_index: color_index_for_pod(pod_name, container_name),
            raw_text: raw_opt,
            plain_text,
            severity,
            is_json,
            pod_terminated,
            spans,
            trace_id,
            span_id,
            json_level,
        };
        self.push_line(stream_id, line.clone());
        line
    }

    /// Returns the number of currently buffered lines for `stream_id`.
    #[must_use]
    pub fn line_count(&self, stream_id: &LogStreamId) -> usize {
        self.streams.get(stream_id).map_or(0, |b| b.lines.len())
    }

    /// Returns the estimated buffered bytes for `stream_id`.
    #[must_use]
    pub fn byte_count(&self, stream_id: &LogStreamId) -> usize {
        self.streams.get(stream_id).map_or(0, |b| b.total_bytes)
    }

    /// Returns up to the `limit` most-recent buffered lines in chronological timestamp order.
    ///
    /// Selects the top `limit` entries by `(timestamp_ns, raw_ts, seq)` under the read lock
    /// so merged multi-pod streams with out-of-order arrivals stay strictly accurate while
    /// cloning only `<= limit` `LogLine` records.
    #[must_use]
    pub fn recent_lines(&self, stream_id: &LogStreamId, limit: usize) -> Vec<LogLine> {
        if limit == 0 {
            return Vec::new();
        }
        let mut keyed: Vec<(Option<i128>, LogLine)> = {
            let Some(buf) = self.streams.get(stream_id) else {
                return Vec::new();
            };
            if buf.lines.len() <= limit {
                buf.lines
                    .iter()
                    .enumerate()
                    .map(|(idx, line)| {
                        let ns = buf.timestamp_ns.get(idx).copied().flatten();
                        (ns, line.clone())
                    })
                    .collect()
            } else if limit.saturating_mul(4) < buf.lines.len() {
                // Bounded min-heap avoids allocating a full `O(N)` indices vec when `limit << N`.
                let mut heap: BinaryHeap<HeapLineRef<'_>> = BinaryHeap::with_capacity(limit);
                for (idx, line) in buf.lines.iter().enumerate() {
                    let entry = HeapLineRef {
                        ts_ns: buf.timestamp_ns.get(idx).copied().flatten(),
                        raw_ts: line.timestamp_rfc3339.as_deref(),
                        seq: line.seq,
                        idx,
                    };
                    if heap.len() < limit {
                        heap.push(entry);
                    } else if let Some(mut oldest) = heap.peek_mut()
                        && entry.cmp_chrono(&oldest) == std::cmp::Ordering::Greater
                    {
                        *oldest = entry;
                    }
                }
                heap.into_iter()
                    .filter_map(|entry| {
                        buf.lines
                            .get(entry.idx)
                            .cloned()
                            .map(|line| (entry.ts_ns, line))
                    })
                    .collect()
            } else {
                let mut indices: Vec<(Option<i128>, Option<&str>, u64, usize)> = buf
                    .lines
                    .iter()
                    .enumerate()
                    .map(|(idx, line)| {
                        let raw_ts = line.timestamp_rfc3339.as_deref();
                        let ns = buf.timestamp_ns.get(idx).copied().flatten();
                        (ns, raw_ts, line.seq, idx)
                    })
                    .collect();
                let cmp_desc =
                    |a: &(Option<i128>, Option<&str>, u64, usize),
                     b: &(Option<i128>, Option<&str>, u64, usize)| {
                        b.0.cmp(&a.0)
                            .then_with(|| {
                                if a.0.is_none() {
                                    b.1.cmp(&a.1)
                                } else {
                                    std::cmp::Ordering::Equal
                                }
                            })
                            .then_with(|| b.2.cmp(&a.2))
                    };
                indices.select_nth_unstable_by(limit, cmp_desc);
                indices[..limit]
                    .iter()
                    .filter_map(|&(ns, _, _, idx)| {
                        buf.lines.get(idx).cloned().map(|line| (ns, line))
                    })
                    .collect()
            }
        };
        sort_keyed_lines(&mut keyed);
        keyed.into_iter().map(|(_, line)| line).collect()
    }

    /// Returns all buffered lines merged chronologically by parsed RFC3339Nano timestamp
    /// (falling back to raw timestamp string and `seq`).
    ///
    /// Drops the `DashMap` shard read lock immediately after cloning before sorting, and uses
    /// a strict total-order comparator so mixed timestamped/untimestamped logs never violate
    /// transitivity (`CONC-13`) and variable-precision fractional seconds or mixed timezone
    /// offsets sort in exact chronological order (`DOM-30`).
    #[must_use]
    pub fn merged_lines(&self, stream_id: &LogStreamId) -> Vec<LogLine> {
        self.merged_lines_with_ts(stream_id)
            .into_iter()
            .map(|(_, line)| line)
            .collect()
    }

    fn merged_lines_with_ts(&self, stream_id: &LogStreamId) -> Vec<(Option<i128>, LogLine)> {
        let mut keyed: Vec<(Option<i128>, LogLine)> = {
            let Some(buf) = self.streams.get(stream_id) else {
                return Vec::new();
            };
            buf.lines
                .iter()
                .enumerate()
                .map(|(idx, line)| {
                    let ns = buf.timestamp_ns.get(idx).copied().flatten();
                    (ns, line.clone())
                })
                .collect()
        };
        sort_keyed_lines(&mut keyed);
        keyed
    }

    /// Fast default substring search over plain log lines (case-insensitive).
    #[must_use]
    pub fn search(&self, stream_id: &LogStreamId, query: &str) -> Vec<LogLine> {
        let filter = LogFilter {
            query: query.to_owned(),
            mode: LogFilterMode::Substring,
            case_sensitive: false,
            ..LogFilter::default()
        };
        self.filter(stream_id, &filter)
    }

    /// Evaluates a full [`LogFilter`] (substring via `memchr`, regex, fuzzy via `nucleo-matcher`,
    /// include/exclude regex, severity floor, pod/container selectors) over `stream_id`.
    ///
    /// Predicates run directly over borrowed ring-buffer entries so only matching lines are
    /// cloned and sorted.
    #[must_use]
    pub fn filter(&self, stream_id: &LogStreamId, filter: &LogFilter) -> Vec<LogLine> {
        let (cached_include, cached_exclude) = {
            let Some(b) = self.streams.get(stream_id) else {
                return Vec::new();
            };
            if b.lines.is_empty() {
                return Vec::new();
            }
            if !filter.case_sensitive {
                let inc = filter
                    .include_regex
                    .as_deref()
                    .filter(|p| b.include_pattern.as_deref() == Some(*p))
                    .and_then(|_| b.include_regex.clone());
                let exc = filter
                    .exclude_regex
                    .as_deref()
                    .filter(|p| b.exclude_pattern.as_deref() == Some(*p))
                    .and_then(|_| b.exclude_regex.clone());
                (inc, exc)
            } else {
                (None, None)
            }
        };

        let include_re = cached_include.or_else(|| {
            filter
                .include_regex
                .as_deref()
                .and_then(|p| self.get_or_compile_regex(p, filter.case_sensitive))
        });
        let exclude_re = cached_exclude.or_else(|| {
            filter
                .exclude_regex
                .as_deref()
                .and_then(|p| self.get_or_compile_regex(p, filter.case_sensitive))
        });
        let query_re = if filter.mode == LogFilterMode::Regex && !filter.query.is_empty() {
            match self.get_or_compile_regex(&filter.query, filter.case_sensitive) {
                Some(re) => Some(re),
                None => return Vec::new(),
            }
        } else {
            None
        };

        let query_needle = if filter.mode == LogFilterMode::Substring && !filter.query.is_empty() {
            if filter.case_sensitive {
                Some(filter.query.as_bytes().to_vec())
            } else {
                Some(filter.query.to_ascii_lowercase().into_bytes())
            }
        } else {
            None
        };
        let finder = if filter.case_sensitive {
            query_needle.as_deref().map(memmem::Finder::new)
        } else {
            None
        };

        let mut fuzzy_matcher = if filter.mode == LogFilterMode::Fuzzy && !filter.query.is_empty() {
            Some((
                Matcher::new(NucleoConfig::DEFAULT),
                Pattern::parse(
                    &filter.query,
                    if filter.case_sensitive {
                        CaseMatching::Respect
                    } else {
                        CaseMatching::Ignore
                    },
                    Normalization::Smart,
                ),
            ))
        } else {
            None
        };
        let mut fuzzy_buf = Vec::new();

        let cutoff_epoch_ns = filter.since_seconds.map(|secs| {
            let now_ms = filter.now_epoch_ms.unwrap_or_else(current_epoch_ms);
            let window_ms = i64::try_from(secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            i128::from(now_ms.saturating_sub(window_ms)) * 1_000_000
        });

        // Evaluate predicates directly against borrowed ring-buffer entries so only
        // matching lines are cloned and sorted (avoids cloning up to 100k pre-filtered lines).
        let mut matched: Vec<(Option<i128>, LogLine)> = {
            let Some(buf) = self.streams.get(stream_id) else {
                return Vec::new();
            };
            buf.lines
                .iter()
                .enumerate()
                .filter_map(|(idx, line)| {
                    let line_ns = buf.timestamp_ns.get(idx).copied().flatten();
                    if let Some(cutoff) = cutoff_epoch_ns
                        && let Some(ns) = line_ns
                        && ns < cutoff
                    {
                        return None;
                    }
                    if let Some(pod) = &filter.pod_filter
                        && !line.pod_name.contains(pod.as_str())
                    {
                        return None;
                    }
                    if let Some(container) = &filter.container_filter
                        && !line.container_name.contains(container.as_str())
                    {
                        return None;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && severity_rank(line.severity) < severity_rank(min_sev)
                    {
                        return None;
                    }
                    if let Some(re) = &include_re
                        && !re.is_match(&line.plain_text)
                    {
                        return None;
                    }
                    if let Some(re) = &exclude_re
                        && re.is_match(&line.plain_text)
                    {
                        return None;
                    }
                    let query_ok = match filter.mode {
                        LogFilterMode::Substring => {
                            if let Some(f) = &finder {
                                f.find(line.plain_text.as_bytes()).is_some()
                            } else if let Some(needle) = query_needle.as_deref() {
                                contains_ascii_ci(line.plain_text.as_bytes(), needle)
                            } else {
                                true
                            }
                        }
                        LogFilterMode::Regex => query_re
                            .as_ref()
                            .is_none_or(|re| re.is_match(&line.plain_text)),
                        LogFilterMode::Fuzzy => {
                            if let Some((matcher, pattern)) = &mut fuzzy_matcher {
                                let haystack = Utf32Str::new(&line.plain_text, &mut fuzzy_buf);
                                pattern.score(haystack, matcher).is_some()
                            } else {
                                true
                            }
                        }
                    };
                    query_ok.then(|| (line_ns, line.clone()))
                })
                .collect()
        };
        sort_keyed_lines(&mut matched);
        matched.into_iter().map(|(_, line)| line).collect()
    }

    /// Reads the UI view options (`follow`, `paused`, `wrap`, `show_timestamps`) for a stream.
    #[must_use]
    pub fn view_options(&self, stream_id: &LogStreamId) -> LogViewOptions {
        self.streams
            .get(stream_id)
            .map(|b| b.options.clone())
            .unwrap_or_default()
    }

    /// Updates the UI view options for a stream.
    pub fn set_view_options(&self, stream_id: &LogStreamId, options: LogViewOptions) {
        let mut entry = self.streams.entry(stream_id.clone()).or_default();
        entry.options = options;
    }

    /// Sets (or clears) the active include regex pattern for `stream_id` (`F-07.3`).
    ///
    /// Rejects invalid regular expressions without overwriting the existing pattern.
    pub fn set_include_pattern(
        &self,
        stream_id: &LogStreamId,
        pattern: Option<String>,
    ) -> Result<(), String> {
        let normalized = normalize_optional_pattern(pattern)?;
        let mut entry = self.streams.entry(stream_id.clone()).or_default();
        if let Some((pat, re)) = normalized {
            entry.include_pattern = Some(pat);
            entry.include_regex = Some(re);
        } else {
            entry.include_pattern = None;
            entry.include_regex = None;
        }
        Ok(())
    }

    /// Returns the active include regex pattern for `stream_id`.
    #[must_use]
    pub fn include_pattern(&self, stream_id: &LogStreamId) -> Option<String> {
        self.streams
            .get(stream_id)
            .and_then(|b| b.include_pattern.clone())
    }

    /// Sets (or clears) the active exclude regex pattern for `stream_id` (`F-07.3`).
    ///
    /// Rejects invalid regular expressions without overwriting the existing pattern.
    pub fn set_exclude_pattern(
        &self,
        stream_id: &LogStreamId,
        pattern: Option<String>,
    ) -> Result<(), String> {
        let normalized = normalize_optional_pattern(pattern)?;
        let mut entry = self.streams.entry(stream_id.clone()).or_default();
        if let Some((pat, re)) = normalized {
            entry.exclude_pattern = Some(pat);
            entry.exclude_regex = Some(re);
        } else {
            entry.exclude_pattern = None;
            entry.exclude_regex = None;
        }
        Ok(())
    }

    /// Returns the active exclude regex pattern for `stream_id`.
    #[must_use]
    pub fn exclude_pattern(&self, stream_id: &LogStreamId) -> Option<String> {
        self.streams
            .get(stream_id)
            .and_then(|b| b.exclude_pattern.clone())
    }

    /// Sets (or clears) the relative `since` time-window (in seconds) for `stream_id` (`F-07.3`).
    pub fn set_since_seconds(&self, stream_id: &LogStreamId, since_seconds: Option<u64>) {
        let mut entry = self.streams.entry(stream_id.clone()).or_default();
        entry.since_seconds = since_seconds;
    }

    /// Returns the active relative `since` time-window (in seconds) for `stream_id`.
    #[must_use]
    pub fn since_seconds(&self, stream_id: &LogStreamId) -> Option<u64> {
        self.streams.get(stream_id).and_then(|b| b.since_seconds)
    }

    /// Returns buffered lines filtered by the stream's configured include/exclude regexes and
    /// relative `since` time window (`F-07.3`).
    #[must_use]
    pub fn filtered_lines(&self, stream_id: &LogStreamId) -> Vec<LogLine> {
        self.filtered_lines_at(stream_id, None)
    }

    /// Deterministic variant of [`Self::filtered_lines`] accepting an explicit reference epoch ms.
    #[must_use]
    pub fn filtered_lines_at(
        &self,
        stream_id: &LogStreamId,
        now_epoch_ms: Option<i64>,
    ) -> Vec<LogLine> {
        let (include_regex, exclude_regex, since_seconds) = self
            .streams
            .get(stream_id)
            .map(|b| {
                (
                    b.include_pattern.clone(),
                    b.exclude_pattern.clone(),
                    b.since_seconds,
                )
            })
            .unwrap_or((None, None, None));
        let filter = LogFilter {
            include_regex,
            exclude_regex,
            since_seconds,
            now_epoch_ms,
            ..LogFilter::default()
        };
        self.filter(stream_id, &filter)
    }

    /// Exports buffered lines for `stream_id` to plain text, NDJSON, or raw lines only.
    #[must_use]
    pub fn export(&self, stream_id: &LogStreamId, format: LogExportFormat) -> String {
        let options = self.view_options(stream_id);
        let lines = self.merged_lines(stream_id);
        format_export(&lines, format, options.show_timestamps)
    }

    /// Exports lines matching `filter` in the requested format.
    #[must_use]
    pub fn export_filtered(
        &self,
        stream_id: &LogStreamId,
        filter: &LogFilter,
        format: LogExportFormat,
    ) -> String {
        let options = self.view_options(stream_id);
        let lines = self.filter(stream_id, filter);
        format_export(&lines, format, options.show_timestamps)
    }

    /// Builds a clipboard string containing only raw stripped log lines (no prefixes/timestamps) (`F-07.3`).
    #[must_use]
    pub fn export_raw_lines(&self, stream_id: &LogStreamId) -> String {
        let lines = self.merged_lines(stream_id);
        build_raw_lines_clipboard(&lines)
    }

    /// Clears all buffered lines for `stream_id` and releases retained ring-buffer capacity.
    pub fn clear_stream(&self, stream_id: &LogStreamId) {
        let removed = if let Some(mut entry) = self.streams.get_mut(stream_id) {
            let prev = entry.total_bytes;
            entry.lines.clear();
            entry.lines.shrink_to_fit();
            entry.timestamp_ns.clear();
            entry.timestamp_ns.shrink_to_fit();
            entry.total_bytes = 0;
            prev
        } else {
            0
        };
        if removed > 0 {
            self.adjust_global_bytes(0, removed);
        }
    }

    /// Removes a stream and frees its buffer completely.
    pub fn remove_stream(&self, stream_id: &LogStreamId) {
        if let Some((_, removed)) = self.streams.remove(stream_id) {
            self.adjust_global_bytes(0, removed.total_bytes);
        }
    }
}

/// Builds a newline-delimited clipboard string containing only stripped plain log lines,
/// omitting timestamps, pod/container prefixes, and ANSI escapes (`F-07.3`).
#[must_use]
pub fn build_raw_lines_clipboard(lines: &[LogLine]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&line.plain_text);
    }
    out
}

fn sort_keyed_lines(keyed: &mut [(Option<i128>, LogLine)]) {
    keyed.sort_by(|(ns_a, a), (ns_b, b)| {
        ns_a.cmp(ns_b)
            .then_with(|| {
                if ns_a.is_none() {
                    a.timestamp_rfc3339
                        .as_deref()
                        .cmp(&b.timestamp_rfc3339.as_deref())
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.seq.cmp(&b.seq))
    });
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let Some(&first_lower) = needle_lower.first() else {
        return true;
    };
    if needle_lower.len() > haystack.len() {
        return false;
    }
    let first_upper = first_lower.to_ascii_uppercase();
    let max_start = haystack.len() - needle_lower.len();
    let mut pos = 0usize;
    while pos <= max_start {
        let rel = if first_lower == first_upper {
            memchr::memchr(first_lower, &haystack[pos..=max_start])
        } else {
            memchr::memchr2(first_lower, first_upper, &haystack[pos..=max_start])
        };
        let Some(offset) = rel else {
            return false;
        };
        let start = pos + offset;
        let tail_ok = haystack[start + 1..start + needle_lower.len()]
            .iter()
            .zip(&needle_lower[1..])
            .all(|(&h, &n)| h.to_ascii_lowercase() == n);
        if tail_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let Some(&first_lower) = needle_lower.first() else {
        return Some(0);
    };
    if needle_lower.len() > haystack.len() {
        return None;
    }
    let first_upper = first_lower.to_ascii_uppercase();
    let max_start = haystack.len() - needle_lower.len();
    let mut pos = 0usize;
    while pos <= max_start {
        let rel = if first_lower == first_upper {
            memchr::memchr(first_lower, &haystack[pos..=max_start])
        } else {
            memchr::memchr2(first_lower, first_upper, &haystack[pos..=max_start])
        };
        let offset = rel?;
        let start = pos + offset;
        let tail_ok = haystack[start + 1..start + needle_lower.len()]
            .iter()
            .zip(&needle_lower[1..])
            .all(|(&h, &n)| h.to_ascii_lowercase() == n);
        if tail_ok {
            return Some(start);
        }
        pos = start + 1;
    }
    None
}

fn starts_with_ascii_ci(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    haystack
        .get(..prefix_lower.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_lower))
}

fn normalize_optional_pattern(pattern: Option<String>) -> Result<Option<(String, Regex)>, String> {
    let Some(raw) = pattern else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let re = RegexBuilder::new(&raw)
        .case_insensitive(true)
        .size_limit(MAX_LOG_REGEX_SIZE_BYTES)
        .build()
        .map_err(|err| format!("invalid regex `{raw}`: {err}"))?;
    Ok(Some((raw, re)))
}

fn format_export(lines: &[LogLine], format: LogExportFormat, show_timestamps: bool) -> String {
    let mut out = String::new();
    match format {
        LogExportFormat::PlainText => {
            for line in lines {
                if show_timestamps && let Some(ts) = &line.timestamp_rfc3339 {
                    out.push_str(ts);
                    out.push(' ');
                }
                out.push('[');
                out.push_str(&line.pod_name);
                if !line.container_name.is_empty() {
                    out.push('/');
                    out.push_str(&line.container_name);
                }
                out.push_str("] ");
                out.push_str(&line.plain_text);
                out.push('\n');
            }
        }
        LogExportFormat::RawLinesOnly => {
            return build_raw_lines_clipboard(lines);
        }
        LogExportFormat::Ndjson => {
            for line in lines {
                out.push_str("{\"seq\":");
                push_u64_decimal(&mut out, line.seq);
                if let Some(ts) = &line.timestamp_rfc3339 {
                    out.push_str(",\"timestamp\":\"");
                    push_json_escaped(&mut out, ts);
                    out.push('"');
                }
                out.push_str(",\"pod\":\"");
                push_json_escaped(&mut out, &line.pod_name);
                out.push_str("\",\"container\":\"");
                push_json_escaped(&mut out, &line.container_name);
                out.push_str("\",\"severity\":\"");
                out.push_str(severity_label(line.severity));
                out.push_str("\",\"message\":\"");
                push_json_escaped(&mut out, &line.plain_text);
                out.push_str("\"}\n");
            }
        }
    }
    out
}

fn push_u64_decimal(out: &mut String, mut value: u64) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    for &b in &buf[pos..] {
        out.push(b as char);
    }
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

fn severity_label(sev: LogSeverity) -> &'static str {
    match sev {
        LogSeverity::Trace => "trace",
        LogSeverity::Debug => "debug",
        LogSeverity::Info => "info",
        LogSeverity::Warn => "warn",
        LogSeverity::Error => "error",
        LogSeverity::Fatal => "fatal",
    }
}

fn severity_rank(sev: LogSeverity) -> u8 {
    match sev {
        LogSeverity::Trace => 0,
        LogSeverity::Debug => 1,
        LogSeverity::Info => 2,
        LogSeverity::Warn => 3,
        LogSeverity::Error => 4,
        LogSeverity::Fatal => 5,
    }
}

/// Detects whether a plain-text log line appears to be a JSON object payload.
#[must_use]
pub fn looks_like_json(plain_text: &str) -> bool {
    let trimmed = plain_text.trim();
    trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains(':')
}

/// Parses a relative time-window string (`"30s"`, `"5m"`, `"1h"`, `"24h"`, `"7d"`, or plain seconds)
/// into seconds for `LogFilter::since_seconds` (`F-07.3`).
#[must_use]
pub fn parse_relative_since_seconds(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let last = trimmed.as_bytes().last().copied()?;
    if last.is_ascii_digit() {
        return trimmed.parse::<u64>().ok();
    }
    let num_str = trimmed.get(..trimmed.len() - 1)?.trim();
    let num = num_str.parse::<u64>().ok()?;
    let multiplier = match last {
        b's' | b'S' => 1,
        b'm' | b'M' => 60,
        b'h' | b'H' => 3_600,
        b'd' | b'D' => 86_400,
        b'w' | b'W' => 604_800,
        _ => return None,
    };
    num.checked_mul(multiplier)
}

/// Parses a structured JSON log line into a pretty-printed string and ordered key/value field list
/// suitable for the JSON log inspector side drawer (`F-07.2`).
#[must_use]
pub fn pretty_format_json_line(line: &str) -> Option<PrettyJsonLogLine> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let mut parser = JsonParser::new(trimmed);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return None;
    }
    let JsonValue::Object(entries) = &value else {
        return None;
    };

    let fields = entries
        .iter()
        .map(|(key, val)| JsonLogField {
            key: key.clone(),
            value: format_json_field_value(val),
            value_type: json_value_type(val),
        })
        .collect();

    let mut pretty_json = String::new();
    write_pretty_json(&value, 0, &mut pretty_json);

    Some(PrettyJsonLogLine {
        pretty_json,
        fields,
    })
}

const MAX_JSON_DEPTH: usize = 32;

#[derive(Clone, Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Option<JsonValue> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(val)
        } else {
            None
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        if self.next_byte() != Some(b'{') {
            return None;
        }
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return None;
            }
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => return Some(JsonValue::Object(entries)),
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        if self.next_byte() != Some(b'[') {
            return None;
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b']' => return Some(JsonValue::Array(items)),
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.next_byte() != Some(b'"') {
            return None;
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.next_byte()?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u') {
                                return None;
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            out.push(char::from_u32(combined)?);
                        } else {
                            out.push(char::from_u32(u32::from(code))?);
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x20 {
                return None;
            } else {
                let rest = self.src.get(self.pos..)?;
                let ch = rest.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.src.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        u16::from_str_radix(slice, 16).ok()
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.pos == int_start {
            return None;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return None;
            }
        }
        self.src.get(start..self.pos).map(str::to_owned)
    }
}

fn json_value_type(val: &JsonValue) -> &'static str {
    match val {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "boolean",
        JsonValue::Number(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}

fn format_json_field_value(val: &JsonValue) -> String {
    match val {
        JsonValue::Null => "null".to_owned(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => n.clone(),
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => {
            let mut compact = String::new();
            write_compact_json(val, &mut compact);
            compact
        }
    }
}

fn write_compact_json(val: &JsonValue, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => {
            out.push('"');
            push_json_escaped(out, s);
            out.push('"');
        }
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_compact_json(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                push_json_escaped(out, k);
                out.push_str("\":");
                write_compact_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_pretty_json(val: &JsonValue, indent: usize, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => {
            out.push('"');
            push_json_escaped(out, s);
            out.push('"');
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                push_indent(out, indent + 1);
                write_pretty_json(item, indent + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (k, v)) in entries.iter().enumerate() {
                push_indent(out, indent + 1);
                out.push('"');
                push_json_escaped(out, k);
                out.push_str("\": ");
                write_pretty_json(v, indent + 1, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push('}');
        }
    }
}

fn push_indent(out: &mut String, levels: usize) {
    for _ in 0..levels {
        out.push_str("  ");
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn parse_rfc3339_epoch_ns(input: &str) -> Option<i128> {
    let s = input.trim();
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }

    let year = s.get(0..4)?.parse::<i64>().ok()?;
    let month = s.get(5..7)?.parse::<u32>().ok()?;
    let day = s.get(8..10)?.parse::<u32>().ok()?;
    let hour = s.get(11..13)?.parse::<i64>().ok()?;
    let minute = s.get(14..16)?.parse::<i64>().ok()?;
    let second = s.get(17..19)?.parse::<i64>().ok()?;

    if year < 0
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut nanos: i128 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac = after_dot.get(..digits_len)?;
        let mut scale: i128 = 100_000_000;
        for b in frac.bytes().take(9) {
            nanos += i128::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = after_dot.get(digits_len..)?;
    }

    let offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if let Some(off) = rest.strip_prefix('+') {
        parse_tz_offset_secs(off)?
    } else {
        let off = rest.strip_prefix('-')?;
        -parse_tz_offset_secs(off)?
    };

    let days = i128::from(days_from_civil(year, month, day));
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(i128::from(hour * 3_600 + minute * 60 + second))?
        .checked_sub(i128::from(offset_secs))?;
    total_secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

fn parse_tz_offset_secs(off: &str) -> Option<i64> {
    if off.len() != 5 || off.as_bytes().get(2) != Some(&b':') {
        return None;
    }
    let h = off.get(0..2)?.parse::<i64>().ok()?;
    let m = off.get(3..5)?.parse::<i64>().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(h * 3_600 + m * 60)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = i64::from(m);
    let d = i64::from(d);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Finds the byte index immediately after `:` for a top-level (brace depth `1`) JSON key
/// matching `key_lower` (ASCII case-insensitive), ignoring keys inside nested objects/arrays
/// or quoted string values.
fn find_top_level_json_key_value_start(bytes: &[u8], key_lower: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                let key_start = i + 1;
                let mut j = key_start;
                let mut key_esc = false;
                while j < bytes.len() {
                    let kb = bytes[j];
                    if key_esc {
                        key_esc = false;
                    } else if kb == b'\\' {
                        key_esc = true;
                    } else if kb == b'"' {
                        break;
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    return None;
                }
                let key_slice = &bytes[key_start..j];
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b':' && key_slice.eq_ignore_ascii_case(key_lower)
                {
                    return Some(k + 1);
                }
                i = j + 1;
            }
            b'"' => {
                in_string = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// Heuristically detects log severity from plain-text or JSON log lines without heap allocation.
#[must_use]
pub fn detect_severity(plain_text: &str, is_json: bool) -> LogSeverity {
    let bytes = plain_text.as_bytes();
    if is_json {
        for key in [b"level" as &[u8], b"severity", b"lvl"] {
            if let Some(mut idx) = find_top_level_json_key_value_start(bytes, key) {
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                while idx < bytes.len() && bytes[idx] == b'"' {
                    idx += 1;
                }
                let head = &bytes[idx..];
                if starts_with_ascii_ci(head, b"fatal")
                    || starts_with_ascii_ci(head, b"panic")
                    || starts_with_ascii_ci(head, b"critical")
                {
                    return LogSeverity::Fatal;
                }
                if starts_with_ascii_ci(head, b"err") {
                    return LogSeverity::Error;
                }
                if starts_with_ascii_ci(head, b"warn") {
                    return LogSeverity::Warn;
                }
                if starts_with_ascii_ci(head, b"debug") {
                    return LogSeverity::Debug;
                }
                if starts_with_ascii_ci(head, b"trace") {
                    return LogSeverity::Trace;
                }
                if starts_with_ascii_ci(head, b"info") {
                    return LogSeverity::Info;
                }
            }
        }
    }

    if contains_ascii_ci(bytes, b"fatal")
        || contains_ascii_ci(bytes, b"panic")
        || contains_ascii_ci(bytes, b"critical")
    {
        LogSeverity::Fatal
    } else if contains_token_ci(bytes, b"error") || contains_token_ci(bytes, b"err") {
        LogSeverity::Error
    } else if contains_token_ci(bytes, b"warn") || contains_token_ci(bytes, b"warning") {
        LogSeverity::Warn
    } else if contains_token_ci(bytes, b"debug") || contains_token_ci(bytes, b"dbg") {
        LogSeverity::Debug
    } else if contains_token_ci(bytes, b"trace") {
        LogSeverity::Trace
    } else {
        LogSeverity::Info
    }
}

fn contains_token_ci(bytes: &[u8], needle_lower: &[u8]) -> bool {
    let mut start = 0usize;
    while let Some(rel) = find_ascii_ci(&bytes[start..], needle_lower) {
        let pos = start + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after_idx = pos + needle_lower.len();
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Alias for [`LogSpan`] exported for callers parsing ANSI SGR spans (`F-07.2`, T1-08).
pub type AnsiSpan = LogSpan;

/// Strips ANSI escape sequences and parses SGR styling into byte-offset [`AnsiSpan`] ranges
/// within the returned plain text (`F-07.2`, T1-08).
#[must_use]
pub fn strip_and_parse_ansi(raw: &str) -> (String, Vec<AnsiSpan>) {
    parse_ansi_spans(raw)
}

/// Parses ANSI SGR escape sequences using `anstyle-parse`, returning plain stripped text
/// and styled [`LogSpan`] byte ranges within that plain text.
#[must_use]
pub fn parse_ansi_spans(raw: &str) -> (String, Vec<LogSpan>) {
    let bytes = raw.as_bytes();
    // Fast path for plain lines with no ESC (`0x1b`) or stripped C0/DEL control bytes.
    if memchr::memchr(b'\x1b', bytes).is_none()
        && bytes
            .iter()
            .all(|&b| (b >= 0x20 && b != 0x7f) || matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return (raw.to_owned(), Vec::new());
    }
    let mut parser = Parser::<anstyle_parse::Utf8Parser>::new();
    let mut collector = SpanCollector::default();
    for &byte in bytes {
        parser.advance(&mut collector, byte);
    }
    collector.finish()
}

#[derive(Default)]
struct SpanCollector {
    plain: String,
    spans: Vec<LogSpan>,
    fg_rgb: Option<[u8; 3]>,
    bg_rgb: Option<[u8; 3]>,
    bold: bool,
    dim: bool,
    current_start: Option<usize>,
}

impl SpanCollector {
    fn has_style(&self) -> bool {
        self.fg_rgb.is_some() || self.bg_rgb.is_some() || self.bold || self.dim
    }

    fn close_current_span(&mut self) {
        if let Some(start) = self.current_start.take() {
            let end = self.plain.len();
            if end > start && self.has_style() {
                self.spans.push(LogSpan::new(
                    u32::try_from(start).unwrap_or(u32::MAX),
                    u32::try_from(end).unwrap_or(u32::MAX),
                    self.fg_rgb,
                    self.bg_rgb,
                    self.bold,
                    self.dim,
                ));
            }
        }
    }

    fn finish(mut self) -> (String, Vec<LogSpan>) {
        self.close_current_span();
        (self.plain, self.spans)
    }

    fn apply_sgr(&mut self, params: &Params) {
        let mut iter = params.iter();
        let Some(first) = iter.next() else {
            // Empty CSI m resets attributes.
            self.reset_style();
            return;
        };

        let mut pending = Some(first);
        while let Some(part) = pending.take() {
            let code = part.first().copied().unwrap_or(0);
            match code {
                0 => self.reset_style(),
                1 => self.bold = true,
                2 => self.dim = true,
                22 => {
                    self.bold = false;
                    self.dim = false;
                }
                30..=37 => self.fg_rgb = Some(ansi16_to_rgb(code - 30)),
                39 => self.fg_rgb = None,
                40..=47 => self.bg_rgb = Some(ansi16_to_rgb(code - 40)),
                49 => self.bg_rgb = None,
                90..=97 => self.fg_rgb = Some(ansi16_to_rgb(code - 90 + 8)),
                100..=107 => self.bg_rgb = Some(ansi16_to_rgb(code - 100 + 8)),
                38 | 48 => {
                    let is_fg = code == 38;
                    if part.len() >= 3 && part[1] == 5 {
                        // Colon-separated 256-color form: `38:5:N` / `48:5:N`.
                        let rgb = ansi256_to_rgb(u8::try_from(part[2].min(255)).unwrap_or(0));
                        if is_fg {
                            self.fg_rgb = Some(rgb);
                        } else {
                            self.bg_rgb = Some(rgb);
                        }
                    } else if part.len() >= 5 && part[1] == 2 {
                        // Colon-separated truecolor: `38:2:cs:R:G:B` or `38:2:R:G:B`.
                        let (r, g, b) = if part.len() >= 6 {
                            (part[3], part[4], part[5])
                        } else {
                            (part[2], part[3], part[4])
                        };
                        let rgb = [
                            u8::try_from(r.min(255)).unwrap_or(0),
                            u8::try_from(g.min(255)).unwrap_or(0),
                            u8::try_from(b.min(255)).unwrap_or(0),
                        ];
                        if is_fg {
                            self.fg_rgb = Some(rgb);
                        } else {
                            self.bg_rgb = Some(rgb);
                        }
                    } else if let Some(mode_part) = iter.next() {
                        match mode_part.first().copied().unwrap_or(0) {
                            5 => {
                                if let Some(idx_part) = iter.next() {
                                    let idx = idx_part.first().copied().unwrap_or(0);
                                    let rgb =
                                        ansi256_to_rgb(u8::try_from(idx.min(255)).unwrap_or(0));
                                    if is_fg {
                                        self.fg_rgb = Some(rgb);
                                    } else {
                                        self.bg_rgb = Some(rgb);
                                    }
                                }
                            }
                            2 => {
                                let r = iter.next().and_then(|p| p.first().copied()).unwrap_or(0);
                                let g = iter.next().and_then(|p| p.first().copied()).unwrap_or(0);
                                let b = iter.next().and_then(|p| p.first().copied()).unwrap_or(0);
                                let rgb = [
                                    u8::try_from(r.min(255)).unwrap_or(0),
                                    u8::try_from(g.min(255)).unwrap_or(0),
                                    u8::try_from(b.min(255)).unwrap_or(0),
                                ];
                                if is_fg {
                                    self.fg_rgb = Some(rgb);
                                } else {
                                    self.bg_rgb = Some(rgb);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            pending = iter.next();
        }
    }

    fn reset_style(&mut self) {
        self.fg_rgb = None;
        self.bg_rgb = None;
        self.bold = false;
        self.dim = false;
    }
}

impl Perform for SpanCollector {
    fn print(&mut self, c: char) {
        if self.has_style() && self.current_start.is_none() {
            self.current_start = Some(self.plain.len());
        }
        self.plain.push(c);
    }

    fn execute(&mut self, byte: u8) {
        if matches!(byte, b'\t' | b'\n' | b'\r') {
            self.plain.push(byte as char);
        }
    }

    fn csi_dispatch(&mut self, params: &Params, _intermediates: &[u8], _ignore: bool, action: u8) {
        if action == b'm' {
            self.close_current_span();
            self.apply_sgr(params);
            if self.has_style() {
                self.current_start = Some(self.plain.len());
            }
        }
    }
}

fn ansi16_to_rgb(idx: u16) -> [u8; 3] {
    match idx {
        0 => [40, 44, 52],
        1 => [224, 108, 117],
        2 => [152, 195, 121],
        3 => [229, 192, 123],
        4 => [97, 175, 239],
        5 => [198, 120, 221],
        6 => [86, 182, 194],
        7 => [171, 178, 191],
        8 => [92, 99, 112],
        9 => [240, 113, 120],
        10 => [195, 232, 141],
        11 => [255, 203, 107],
        12 => [130, 170, 255],
        13 => [199, 146, 234],
        14 => [137, 221, 255],
        _ => [255, 255, 255],
    }
}

fn ansi256_to_rgb(idx: u8) -> [u8; 3] {
    if idx < 16 {
        return ansi16_to_rgb(u16::from(idx));
    }
    if idx >= 232 {
        let gray = 8 + (idx - 232) * 10;
        return [gray, gray, gray];
    }
    let n = idx - 16;
    let r = n / 36;
    let g = (n % 36) / 6;
    let b = n % 6;
    let map = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
    [map(r), map(g), map(b)]
}

/// Aggregates `lines` into up to `bucket_count` sequential density buckets for the log minimap
/// (`UPG-2`), counting `total_lines`, `warn_count`, and `error_count` (`Error` + `Fatal`).
///
/// Returns an empty `Vec` when `lines` is empty or `bucket_count == 0`.
#[must_use]
pub fn compute_log_density_buckets(
    lines: &[LogLine],
    bucket_count: usize,
) -> Vec<LogDensityBucket> {
    if lines.is_empty() || bucket_count == 0 {
        return Vec::new();
    }
    let len = lines.len();
    let effective = bucket_count.min(len);
    let mut out = Vec::with_capacity(effective);

    for bucket_index in 0..effective {
        let start = (bucket_index as u128 * len as u128 / effective as u128) as usize;
        let end = ((bucket_index + 1) as u128 * len as u128 / effective as u128) as usize;
        let slice = &lines[start..end];
        let mut start_seq = slice[0].seq;
        let mut end_seq = slice[0].seq;
        let mut warn_count = 0u32;
        let mut error_count = 0u32;

        for line in slice {
            start_seq = start_seq.min(line.seq);
            end_seq = end_seq.max(line.seq);
            match line.severity {
                LogSeverity::Warn => warn_count = warn_count.saturating_add(1),
                LogSeverity::Error | LogSeverity::Fatal => {
                    error_count = error_count.saturating_add(1);
                }
                LogSeverity::Trace | LogSeverity::Debug | LogSeverity::Info => {}
            }
        }

        out.push(LogDensityBucket {
            bucket_index,
            start_seq,
            end_seq,
            total_lines: u32::try_from(slice.len()).unwrap_or(u32::MAX),
            warn_count,
            error_count,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_raw_promotes_json_trace_span_and_level_fields() {
        let engine = LogEngine::new();
        let stream = LogStreamId::new("upg2-json");

        let json_line = engine.ingest_raw(
            &stream,
            "api-0",
            "server",
            r#"{"level":"error","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","msg":"upstream timeout"}"#,
            Some("2026-12-27T11:00:00Z".to_owned()),
            false,
        );
        assert!(json_line.is_json);
        assert_eq!(json_line.severity, LogSeverity::Error);
        assert_eq!(
            json_line.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(json_line.span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(json_line.json_level.as_deref(), Some("error"));

        let ansi_json = engine.ingest_raw(
            &stream,
            "api-0",
            "server",
            "\x1b[33m{\"severity\":\"WARNING\",\"traceId\":\"trace-abc\",\"spanID\":\"span-9\"}\x1b[0m",
            None,
            false,
        );
        assert_eq!(ansi_json.trace_id.as_deref(), Some("trace-abc"));
        assert_eq!(ansi_json.span_id.as_deref(), Some("span-9"));
        assert_eq!(ansi_json.json_level.as_deref(), Some("WARNING"));

        let plain = engine.ingest_raw(
            &stream,
            "api-0",
            "server",
            "INFO plain text trace_id=should-not-extract",
            None,
            false,
        );
        assert!(!plain.is_json);
        assert_eq!(plain.trace_id, None);
        assert_eq!(plain.span_id, None);
        assert_eq!(plain.json_level, None);
    }

    #[test]
    fn compute_log_density_buckets_handles_empty_single_and_multi() {
        assert!(compute_log_density_buckets(&[], 8).is_empty());

        let engine = LogEngine::new();
        let stream = LogStreamId::new("upg2-buckets");
        let lines = vec![
            engine.ingest_raw(&stream, "p", "c", "INFO started", None, false),
            engine.ingest_raw(&stream, "p", "c", "WARN retrying", None, false),
            engine.ingest_raw(&stream, "p", "c", "ERROR failed", None, false),
            engine.ingest_raw(&stream, "p", "c", "FATAL crash", None, false),
        ];

        assert!(compute_log_density_buckets(&lines, 0).is_empty());

        let single = compute_log_density_buckets(&lines, 1);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].bucket_index, 0);
        assert_eq!(single[0].total_lines, 4);
        assert_eq!(single[0].warn_count, 1);
        assert_eq!(single[0].error_count, 2);
        assert_eq!(single[0].start_seq, lines[0].seq);
        assert_eq!(single[0].end_seq, lines[3].seq);

        let two = compute_log_density_buckets(&lines, 2);
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].total_lines, 2);
        assert_eq!(two[0].warn_count, 1);
        assert_eq!(two[0].error_count, 0);
        assert_eq!(two[1].total_lines, 2);
        assert_eq!(two[1].warn_count, 0);
        assert_eq!(two[1].error_count, 2);

        // Requesting more buckets than lines clamps to lines.len() non-empty buckets.
        let clamped = compute_log_density_buckets(&lines, 32);
        assert_eq!(clamped.len(), lines.len());

        // Out-of-order seqs still keep start_seq <= end_seq per bucket.
        let mut reversed = lines;
        reversed.reverse();
        let rev_buckets = compute_log_density_buckets(&reversed, 2);
        assert!(rev_buckets.iter().all(|b| b.start_seq <= b.end_seq));
    }

    #[test]
    fn recent_lines_heap_path_matches_chronological_tail() {
        let engine = LogEngine::new();
        let stream = LogStreamId::new("heap-tail");
        for i in 0..40_u32 {
            let sec = 39 - i;
            engine.ingest_raw(
                &stream,
                "pod-a",
                "app",
                &format!("msg-{sec:02}"),
                Some(format!("2026-12-28T10:00:{sec:02}Z")),
                false,
            );
        }
        // `limit = 5` satisfies `limit * 4 < 40`, exercising the bounded min-heap branch.
        let tail = engine.recent_lines(&stream, 5);
        assert_eq!(tail.len(), 5);
        let texts: Vec<&str> = tail.iter().map(|l| l.plain_text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["msg-35", "msg-36", "msg-37", "msg-38", "msg-39"]
        );
    }

    #[test]
    fn global_stream_cap_evicts_oldest_streams_and_keeps_active() {
        let engine = LogEngine::new();
        let first = LogStreamId::new("stream-0");
        for i in 0..=MAX_GLOBAL_STREAMS {
            let sid = LogStreamId::new(format!("stream-{i}"));
            engine.ingest_raw(&sid, "p", "c", "hello", None, false);
        }
        let newest = LogStreamId::new(format!("stream-{MAX_GLOBAL_STREAMS}"));
        assert_eq!(engine.streams.len(), MAX_GLOBAL_STREAMS);
        assert_eq!(engine.line_count(&first), 0);
        assert_eq!(engine.line_count(&newest), 1);
    }

    #[test]
    fn global_byte_cap_evicts_oldest_streams() {
        let mut engine = LogEngine::with_limits(100, 1024);
        engine.max_total_bytes = 500;
        let s1 = LogStreamId::new("byte-1");
        let s2 = LogStreamId::new("byte-2");
        let s3 = LogStreamId::new("byte-3");
        let payload = "x".repeat(200);
        engine.ingest_raw(&s1, "p", "c", &payload, None, false);
        engine.ingest_raw(&s2, "p", "c", &payload, None, false);
        engine.ingest_raw(&s3, "p", "c", &payload, None, false);
        assert_eq!(engine.line_count(&s1), 0);
        assert_eq!(engine.line_count(&s3), 1);
        assert!(engine.global_bytes.load(Ordering::Relaxed) <= 500);
    }
}

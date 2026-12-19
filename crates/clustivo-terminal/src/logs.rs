//! Stern-style multi-pod streaming log ring buffer, ANSI SGR parser, severity detector,
//! fast SIMD/regex/fuzzy filter engine, and plain-text/NDJSON exporter.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use anstyle_parse::{Params, Parser, Perform};
use clustivo_types::{LogLine, LogSeverity, LogSpan, LogStreamId};
use dashmap::DashMap;
use memchr::memmem;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config as NucleoConfig, Matcher, Utf32Str};
use regex::RegexBuilder;

/// Default maximum buffered lines per log stream.
pub const DEFAULT_MAX_LOG_LINES: usize = 100_000;

/// Default maximum buffered raw+plain bytes per log stream (`64 MiB`).
pub const DEFAULT_MAX_LOG_BYTES: usize = 64 * 1024 * 1024;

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
}

#[derive(Default)]
struct StreamBuffer {
    lines: VecDeque<LogLine>,
    total_bytes: usize,
    options: LogViewOptions,
}

impl StreamBuffer {
    fn push(&mut self, line: LogLine, max_lines: usize, max_bytes: usize) {
        let approx_bytes = line_byte_size(&line);
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        self.lines.push_back(line);

        while self.lines.len() > max_lines || (self.total_bytes > max_bytes && self.lines.len() > 1)
        {
            if let Some(evicted) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(line_byte_size(&evicted));
            } else {
                break;
            }
        }
    }
}

fn line_byte_size(line: &LogLine) -> usize {
    line.raw_text.len()
        + line.plain_text.len()
        + line.pod_name.len()
        + line.container_name.len()
        + line.timestamp_rfc3339.as_ref().map_or(0, String::len)
        + 64
}

/// Bounded multi-pod log ring buffer and SIMD/regex/fuzzy search engine.
pub struct LogEngine {
    streams: DashMap<LogStreamId, StreamBuffer>,
    next_seq: AtomicU64,
    max_lines: usize,
    max_bytes: usize,
}

impl std::fmt::Debug for LogEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogEngine")
            .field("stream_count", &self.streams.len())
            .field("max_lines", &self.max_lines)
            .field("max_bytes", &self.max_bytes)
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
        Self {
            streams: DashMap::new(),
            next_seq: AtomicU64::new(1),
            max_lines: max_lines.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Pushes a pre-built [`LogLine`] into the bounded ring buffer for `stream_id`.
    pub fn push_line(&self, stream_id: &LogStreamId, line: LogLine) {
        let mut entry = self.streams.entry(stream_id.clone()).or_default();
        entry.push(line, self.max_lines, self.max_bytes);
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
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let line = LogLine {
            seq,
            timestamp_rfc3339,
            pod_name: pod_name.to_owned(),
            container_name: container_name.to_owned(),
            pod_color_index: color_index_for_pod(pod_name, container_name),
            raw_text: raw_text.to_owned(),
            plain_text,
            severity,
            is_json,
            pod_terminated,
            spans,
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

    /// Returns all buffered lines merged chronologically by timestamp (falling back to `seq`).
    #[must_use]
    pub fn merged_lines(&self, stream_id: &LogStreamId) -> Vec<LogLine> {
        let Some(buf) = self.streams.get(stream_id) else {
            return Vec::new();
        };
        let mut lines: Vec<LogLine> = buf.lines.iter().cloned().collect();
        lines.sort_by(|a, b| match (&a.timestamp_rfc3339, &b.timestamp_rfc3339) {
            (Some(ta), Some(tb)) => ta.cmp(tb).then_with(|| a.seq.cmp(&b.seq)),
            _ => a.seq.cmp(&b.seq),
        });
        lines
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
    #[must_use]
    pub fn filter(&self, stream_id: &LogStreamId, filter: &LogFilter) -> Vec<LogLine> {
        let lines = self.merged_lines(stream_id);
        if lines.is_empty() {
            return Vec::new();
        }

        let include_re = filter.include_regex.as_deref().and_then(|p| {
            RegexBuilder::new(p)
                .case_insensitive(!filter.case_sensitive)
                .build()
                .ok()
        });
        let exclude_re = filter.exclude_regex.as_deref().and_then(|p| {
            RegexBuilder::new(p)
                .case_insensitive(!filter.case_sensitive)
                .build()
                .ok()
        });
        let query_re = if filter.mode == LogFilterMode::Regex && !filter.query.is_empty() {
            match RegexBuilder::new(&filter.query)
                .case_insensitive(!filter.case_sensitive)
                .build()
            {
                Ok(re) => Some(re),
                Err(_) => return Vec::new(),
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
        let finder = query_needle.as_deref().map(memmem::Finder::new);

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

        lines
            .into_iter()
            .filter(|line| {
                if let Some(pod) = &filter.pod_filter
                    && !line.pod_name.contains(pod.as_str())
                {
                    return false;
                }
                if let Some(container) = &filter.container_filter
                    && !line.container_name.contains(container.as_str())
                {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && severity_rank(line.severity) < severity_rank(min_sev)
                {
                    return false;
                }
                if let Some(re) = &include_re
                    && !re.is_match(&line.plain_text)
                {
                    return false;
                }
                if let Some(re) = &exclude_re
                    && re.is_match(&line.plain_text)
                {
                    return false;
                }
                match filter.mode {
                    LogFilterMode::Substring => {
                        if let Some(f) = &finder {
                            if filter.case_sensitive {
                                f.find(line.plain_text.as_bytes()).is_some()
                            } else {
                                let lower = line.plain_text.to_ascii_lowercase();
                                f.find(lower.as_bytes()).is_some()
                            }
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
                }
            })
            .collect()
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

    /// Exports buffered lines for `stream_id` to plain text or NDJSON.
    #[must_use]
    pub fn export(&self, stream_id: &LogStreamId, format: LogExportFormat) -> String {
        let options = self.view_options(stream_id);
        let lines = self.merged_lines(stream_id);
        format_export(&lines, format, options.show_timestamps)
    }

    /// Clears all buffered lines for `stream_id`.
    pub fn clear_stream(&self, stream_id: &LogStreamId) {
        if let Some(mut entry) = self.streams.get_mut(stream_id) {
            entry.lines.clear();
            entry.total_bytes = 0;
        }
    }

    /// Removes a stream and frees its buffer completely.
    pub fn remove_stream(&self, stream_id: &LogStreamId) {
        self.streams.remove(stream_id);
    }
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
        LogExportFormat::Ndjson => {
            for line in lines {
                let mut record = String::new();
                record.push('{');
                record.push_str("\"seq\":");
                record.push_str(&line.seq.to_string());
                if let Some(ts) = &line.timestamp_rfc3339 {
                    record.push_str(",\"timestamp\":\"");
                    push_json_escaped(&mut record, ts);
                    record.push('"');
                }
                record.push_str(",\"pod\":\"");
                push_json_escaped(&mut record, &line.pod_name);
                record.push_str("\",\"container\":\"");
                push_json_escaped(&mut record, &line.container_name);
                record.push_str("\",\"severity\":\"");
                record.push_str(severity_label(line.severity));
                record.push_str("\",\"message\":\"");
                push_json_escaped(&mut record, &line.plain_text);
                record.push_str("\"}\n");
                out.push_str(&record);
            }
        }
    }
    out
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

/// Heuristically detects log severity from plain-text or JSON log lines.
#[must_use]
pub fn detect_severity(plain_text: &str, is_json: bool) -> LogSeverity {
    let lower = plain_text.to_ascii_lowercase();
    if is_json {
        for key in ["\"level\":", "\"severity\":", "\"lvl\":"] {
            if let Some(pos) = lower.find(key) {
                let slice = &lower[pos + key.len()..];
                let head = slice.trim_start().trim_start_matches('"');
                if head.starts_with("fatal")
                    || head.starts_with("panic")
                    || head.starts_with("critical")
                {
                    return LogSeverity::Fatal;
                }
                if head.starts_with("err") {
                    return LogSeverity::Error;
                }
                if head.starts_with("warn") {
                    return LogSeverity::Warn;
                }
                if head.starts_with("debug") {
                    return LogSeverity::Debug;
                }
                if head.starts_with("trace") {
                    return LogSeverity::Trace;
                }
                if head.starts_with("info") {
                    return LogSeverity::Info;
                }
            }
        }
    }

    if lower.contains("fatal") || lower.contains("panic") || lower.contains("critical") {
        LogSeverity::Fatal
    } else if contains_token(&lower, "error") || contains_token(&lower, "err") {
        LogSeverity::Error
    } else if contains_token(&lower, "warn") || contains_token(&lower, "warning") {
        LogSeverity::Warn
    } else if contains_token(&lower, "debug") || contains_token(&lower, "dbg") {
        LogSeverity::Debug
    } else if contains_token(&lower, "trace") {
        LogSeverity::Trace
    } else {
        LogSeverity::Info
    }
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = token.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = memmem::find(&bytes[start..], needle) {
        let pos = start + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after_idx = pos + needle.len();
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Parses ANSI SGR escape sequences using `anstyle-parse`, returning plain stripped text
/// and styled [`LogSpan`] byte ranges within that plain text.
#[must_use]
pub fn parse_ansi_spans(raw: &str) -> (String, Vec<LogSpan>) {
    let mut parser = Parser::<anstyle_parse::Utf8Parser>::new();
    let mut collector = SpanCollector::default();
    for byte in raw.bytes() {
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
                self.spans.push(LogSpan {
                    start,
                    end,
                    fg_rgb: self.fg_rgb,
                    bg_rgb: self.bg_rgb,
                    bold: self.bold,
                    dim: self.dim,
                });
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
                    if let Some(mode_part) = iter.next() {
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

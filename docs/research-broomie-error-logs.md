# Broomie Error Logging & Diagnostics Deep-Dive & Clustivo Implementation Blueprint

> **Study Source (Read-Only Reference):** `/home/oo00spy00oo/Work/Sources/broomie`
> **Target Repository:** `/home/oo00spy00oo/Work/Sources/clustivo` (9-crate acyclic DAG, Rust `1.100.1`, Edition `2024`, Rune GPU GUI)
> **Companion Specs:** [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) · [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) · [AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md)

---

## Executive Summary

Broomie's Error Logging & Diagnostics subsystem provides end-to-end, zero-telemetry local observability across its GUI, TUI, CLI, and detached daemon without leaking credentials or flooding users with noise. Its defining engineering traits are:

1. **Zero-Dependency Rotating File Log + In-Memory Ring Buffer:** Every process opens `<state_dir>/broomie.log` with startup size rotation (`5 MiB` → `broomie.log.1`, symlink-safe) and attaches both a `tracing_subscriber::fmt` file layer (wrapped in `SuppressBenignUpstreamLayer`) and a live `TracingDiagnosticLayer` feeding a process-wide 500-entry `DiagnosticLogStore` ring buffer with 60-second burst deduplication (`×N` occurrence collapse).
2. **Deadlock-Free, Scrubbed Panic Capture:** `install_diagnostic_panic_hook()` installs an idempotent `Once`-guarded hook with thread-local recursion guards (`IN_DIAGNOSTIC_PANIC_HOOK` + `DIAGNOSTIC_REENTRY_DEPTH`) and non-blocking `try_lock()` fallback so unhandled panics in GUI/CLI/daemon threads are scrubbed and recorded (`error_code = "PANIC"`) before chaining onto the default panic hook.
3. **Two-Tier Secret Redaction & Home-Path Scrubbing:** Capture-time `scrub_secret_value()` (guarded by a zero-allocation `may_contain_secret()` prefilter) strips URL credentials, query tokens, `Bearer` tokens, API key prefixes, AWS keys, PEM private keys, and sensitive `k=v` pairs inline while keeping local file paths usable; export-time `redact_diagnostic_text(raw, true)` additionally scrubs whole secret lines and OS home-directory usernames (`/Users/<user>`, `/home/<user>`, `C:\Users\<user>`) before clipboard copy, report save, or GitHub Issue prefill.
4. **Resilient Cross-Platform Clear Watermark:** Clearing logs truncates `broomie.log` on a best-effort basis and atomically persists `logs_cleared_after` in `<state_dir>/diagnostics_state.json`, preventing cleared history from resurrecting on Windows where open file locks block truncation.
5. **High-Signal Triage UX:** A dedicated Error Logs surface displays live + persisted history with severity and session filters, search, `×N` burst badges, an unread error sidebar badge, a spacious 760 px Detail Modal (message, structured metadata KV card, span trace, collapsible raw detail with mini copy button, copyable redacted Markdown bug report, and prefilled GitHub Issue URL respecting OS URL budgets), plus bulk Copy All and bounded Saved Reports (`<log_dir>/reports`, max 30 files, `0o600`).

**Clustivo Adaptation Strategy:** Clustivo ships a single unified binary (`clustivo`, zero daemon) and already maintains a WAL-backed SQLite `LocalStore` (`clustivo.db`, currently schema v2) and a comprehensive Kubernetes `SafetyGuard`. Clustivo should adopt every battle-tested Broomie diagnostic mechanic while upgrading persistence to **SQLite schema v3 (`app_error_logs` table with retention cap + indexes) combined with rotating `clustivo.log`**, layering **Kubernetes-specific secret/kubeconfig/token redaction via `SafetyGuard`**, and exposing a dedicated **`ActiveView::ErrorLogs`** (`:errors` / `:errlog`) cleanly separated from the existing Kubernetes Pod Logs dock (`BottomDockTab::Logs`).

---

## Part 1 — Broomie Reference Architecture Inventory

| Broomie File | Layer / Role | Key Symbols & Mechanics |
| :--- | :--- | :--- |
| `crates/broomie-platform/src/paths.rs` | OS-standard paths & log layout | `StandardPaths::broomie_log_file()` (`state_dir/broomie.log`), `BROOMIE_HOME` override, XDG on Linux (`~/.local/state/broomie`), `ProjectDirs` fallback (`data_dir/state`) on macOS/Windows |
| `crates/broomie-core/src/diagnostics.rs` (5,098 LOC) | Complete diagnostics engine | `DiagnosticEntry`, `DiagnosticLevel`, `DiagnosticOrigin`, `DiagnosticCategory` (12 variants), `DiagnosticLogStore` (500-cap ring buffer, 60 s burst collapse), `BreadcrumbStore` (15-cap), `DiagnosticEnvironment`, `TracingDiagnosticLayer`, `SuppressBenignUpstreamLayer`, `init_process_session`, `install_diagnostic_panic_hook`, `rotate_log_file_if_oversized` (`5 MiB`), `read_recent_log_file_after` (`256 KiB` tail parser), `diagnostics_state.json` clear watermark, `scrub_secret_value`, `redact_diagnostic_text`, `format_bug_report_with_env`, `format_bundle_report`, `save_diagnostic_report_to_dir` (30-file cap, `0o600`) |
| `crates/broomie-core/src/events/{mod,system,policy}.rs` | Backend bus contracts | `CoreCommand::ListDiagnosticLogs { limit }`, `CoreCommand::ClearDiagnosticLogs { cleared_after }`, `CoreEvent::DiagnosticLogsReady(Vec<DiagnosticEntry>)`, read-only policy gating on clear |
| `crates/broomie-core/src/engine/monitor_agents.rs` & `mock.rs` | Core handlers & deduplication | `cmd_list_diagnostic_logs`, `cmd_clear_diagnostic_logs`, `merge_diagnostic_entries` (merges live ring buffer + `broomie.log` `>= Warn` tail with 2 s prefix dedup), `MockCoreBackend` parity |
| `crates/broomie-gui/src/main.rs` | GUI startup logging & panic hook | `init_process_session("gui")`, `try_open_log_file` (5 MiB rotate + append), `init_tracing` (`SuppressBenignUpstreamLayer` + `Mutex<File>` + `TracingDiagnosticLayer::global()`), `install_diagnostic_panic_hook()`, startup session banner |
| `crates/broomie-gui/src/state/logs.rs` (1,071 LOC) | GUI diagnostic state & dedup | `GuiLogFilter`, `GuiLogSessionFilter`, `push_diagnostic`, `merge_diagnostic_logs`, synthetic ID bit (`1 << 63`), persisted-echo suppression, `unread_error_count`, `build_diagnostic_environment` (zero syscalls), `record_command_error` |
| `crates/broomie-gui/src/views/logs.rs` (1,135 LOC) | Error Logs view & Detail Modal | `FilterToolbar` (severity + session + info count + search chip + Copy All + Save Report + Reload + Clear), paginated list with `×N` badge, 760 px `Dialog` Detail Modal, collapsible raw detail, copyable Markdown preview, prefilled GitHub Issue URL (`1950` Win / `7500` Unix byte budget) |
| `crates/broomie-gui/src/app/{tasks,tray_poll,dispatch/system,dispatch/sync,mod}.rs` & `components/sidebar.rs` | Live drain, actions & badges | `drain_live_diagnostics` on task completion & poll tick, `CopyBugReport`, `CopyAllBugReports`, `SaveDiagnosticReport`, `ReloadFileLogs`, `ClearLogs`, sidebar danger badge + `SidebarToggle::unread(has_unread)`, keyboard `Enter` → open modal & `/` → search |
| `crates/broomie-cli/src/main.rs` & `commands/diagnostics.rs` | CLI logging & subcommands | Rotating file logger with stderr fallback (never touches stdout for `--json`/MCP), `broomie diagnostics list\|clear\|bundle`, atomic symlink-refusing bundle export (`0o600`) |
| `crates/broomie-gui/tests/v14_gui_tests.rs` | Headless GUI audit test | `gui_error_logs_burst_collapse_and_enriched_detail_modal`: verifies `×2` burst collapse, `IPC_TIMEOUT`, `log-copy-all-btn`, `log-save-report-btn`, and zero layout overflow at `1280x900` |

> **Storage Architecture Note:** Broomie intentionally does **not** store error logs in `broomie-storage` (SQLite); it merges the live in-memory `DiagnosticLogStore` with a `256 KiB` tail parse of `broomie.log` plus `diagnostics_state.json`. For Clustivo, persisting structured error logs in SQLite (`app_error_logs` schema v3) **in addition to** rotating `clustivo.log` eliminates fragile regex/text reparsing of structured fields (`cluster_id`, `span_trace`, `occurrence_count`, `error_code`, `os_errno`) across restarts while still preserving `clustivo.log` for raw panic/crash post-mortems and external support attachments.

---

## Part 2 — Deep-Dive Analysis of Broomie's Error Logging Mechanics

### 2.1 File Layout, Rotation & Tracing Initialization
- **Log Path (`broomie_platform::paths`):** `StandardPaths::broomie_log_file()` resolves to `state_dir/broomie.log` (`~/.local/state/broomie/broomie.log` on Linux, `ProjectDirs::state_dir` or `data_dir/state` on macOS/Windows, or `<BROOMIE_HOME>/.local/state/broomie/broomie.log` in sandboxes/tests).
- **Startup Rotation (`rotate_log_file_if_oversized`):** Runs synchronously before opening the log file for append. Uses `std::fs::symlink_metadata`:
  - Returns `Ok(false)` if missing, symlink, non-regular file, or `len <= 5 MiB` (`DEFAULT_LOG_ROTATE_BYTES`).
  - Removes any existing symlink at `<path>.1` before `std::fs::rename(path, "<path>.1")` (single rotated backup, bounded disk footprint ≤ ~10 MiB).
- **Tracing Pipeline (`broomie-gui/src/main.rs` & `broomie-cli/src/main.rs`):**
  - `try_open_log_file()` creates parent directories, rotates if oversized, and opens with `OpenOptions::new().create(true).append(true)`.
  - Builds a `tracing_subscriber::registry()` composing:
    1. `SuppressBenignUpstreamLayer::new(fmt_layer)` with `Mutex::new(file)`, `.with_ansi(false)`, `.with_file(true)`, `.with_line_number(true)`, filtered by `RUST_LOG` (default `"info"` for file, `"warn"` for stderr fallback).
    2. `TracingDiagnosticLayer::global()` (unfiltered by `RUST_LOG` so `ERROR`, `WARN`, and `broomie*` `INFO` events always reach the in-app Error Logs view).
  - Emits a single structured startup banner (`"broomie-gui session started"` with `version`, `schema`, `session_id`, `target`, `git_sha`, `build_id`) which is written to `broomie.log` (so tail-parsed entries inherit session metadata) while suppressed from the live UI ring buffer via `is_routine_session_banner()`.
  - **Known Benign Noise Suppression:** `SuppressBenignUpstreamLayer` drops `WARN winit::platform_impl::macos::window_delegate: got screen with invalid display ID` before formatting or storing.

### 2.2 Process Session Identity, Ring Buffers & Burst Collapse
- **Session ID (`init_process_session`):** Generates `<frontend>-<pid>-<6hex>` once in a `OnceLock<String>` using splitmix-style mixing of wall-clock nanos and PID (e.g., `gui-48215-a1b2c3`).
- **Live Diagnostic Ring Buffer (`DiagnosticLogStore`):**
  - Bounded `Mutex<VecDeque<DiagnosticEntry>>` (capacity `500`) + `AtomicU64` monotonic `next_id` starting at `1`.
  - **Burst Deduplication:** On `record_entry()` for `DiagnosticOrigin::Live`, scans the newest `BURST_DEDUP_SCAN_DEPTH = 32` entries in reverse. If an entry matches `(origin == Live, level, source, message, category, callsite)` within `BURST_DEDUP_WINDOW_SECS = 60`:
    - Removes and re-pushes it to the back (MRU), increments `occurrence_count`, updates `first_seen_at` / `last_seen_at` / `timestamp`, fills any previously missing metadata (`error_code`, `os_errno`, `span_trace`, etc.), appends a single truncated `latest_sample: ...` line if `detail` changed, and assigns a **fresh monotonic `id`** so `entries_since(after_id)` consumers pick up updated burst counts.
  - **Breadcrumb Ring Buffer (`BreadcrumbStore`):** Global 15-entry `VecDeque<DiagnosticBreadcrumb>` (`Lifecycle`, `Nav`, `Action`, `Cmd`, `Event`), scrubbed single-line summaries capped at 160 chars, attached to exported reports under `### Recent Breadcrumbs`.
- **Span & Callsite Capture (`TracingDiagnosticLayer`):**
  - Implements `on_new_span` / `on_record` storing scrubbed `SpanSummary` in `span.extensions_mut()`.
  - On `on_event`, collects outermost → innermost active spans (capped at 6 frames, 128 chars each), normalizes `meta.file():line` relative to workspace `crates/` (or redacts home segments on external paths), captures `thread_name`, `error_code`, `os_errno`, and runs `infer_diagnostic_category()`.

### 2.3 Deadlock-Safe Panic Hook (`install_diagnostic_panic_hook`)
- Guarded by `static DIAGNOSTIC_PANIC_HOOK_ONCE: Once`.
- Uses two thread-locals: `IN_DIAGNOSTIC_PANIC_HOOK: Cell<bool>` and `DIAGNOSTIC_REENTRY_DEPTH: Cell<usize>` (incremented by `DiagnosticReentryGuard` around every `DiagnosticLogStore` lock and `TracingDiagnosticLayer` callback).
- If a panic occurs outside reentry, formats scrubbed single-line payload + `file:line:col` + thread name and emits `tracing::error!(error_code = "PANIC", ...)`. Inside `DiagnosticLogStore::record_entry()`, when `IN_DIAGNOSTIC_PANIC_HOOK` is true, it uses `try_lock()` (recovering poisoned locks, skipping on `WouldBlock`) to guarantee zero panic-time deadlocks before invoking the chained previous hook `prev(info)`.

### 2.4 Secret Redaction Pipeline
- **Zero-Allocation Fast Path (`may_contain_secret`):** Scans raw bytes once for trigger punctuation/substrings (`://`+`@`, `-----`, `bearer `, token prefixes, `=`/`:` with `key|token|secret|auth|pass|pwd`, `?`/`&` with `sig|cred`). Ordinary log lines bypass all regex/allocation work.
- **Capture-Time Inline Scrubbing (`scrub_secret_value`):** Replaces in place with `[REDACTED]`:
  - URL credentials (`scheme://user:pass@host` → `scheme://[REDACTED]@host`),
  - Sensitive query parameters (`x-amz-signature`, `access_token`, `api_key`, `token`, `sig`, etc.),
  - `Bearer <token>` values (≥ 8 chars with entropy heuristics),
  - Known provider token prefixes (`ghp_`, `github_pat_`, `sk-`, `gsk_`, `xai-`, `hf_`, `xoxb-`, `AIza`, AWS `AKIA`/`ASIA` + 16 chars),
  - Multi-line `-----BEGIN ... PRIVATE KEY-----` … `-----END ... PRIVATE KEY-----` blocks,
  - Sensitive key-value pairs (`password=`, `authorization:`, `api_key:`, `client_secret:`, etc., up to 8 passes per line).
- **Export-Time Redaction (`redact_diagnostic_text(raw, redact_home_paths)`):**
  - Replaces any line still matching a secret detector with `[REDACTED SECRET LINE]`, tracks PEM block boundaries (breaking safely at Markdown ` ``` ` / `---` / headings), and when `redact_home_paths == true`, scrubs `/Users/<name>`, `/home/<name>`, and `<drive>:\Users\<name>` to `<user>`.

### 2.5 Persisted Log Tail Parser, Clear Watermark & Report Export
- **Tail Read (`read_recent_log_file_after`):** Never creates or touches the log file; seeks to `End(-256 KiB)` when oversized, drops partial first line, strips ANSI codes, parses `tracing_subscriber::fmt` timestamps/levels/spans/source/callsite/kv fields, propagates `session_id`/`version`/`schema` from startup banners, folds multiline continuations (redacting PEM blocks), and filters entries `<= logs_cleared_after` or retired/resolved historical warnings.
- **Clear Watermark (`clear_persisted_logs`):** Best-effort truncates `broomie.log` (silently ignoring Windows open-file lock errors) and atomically writes `{"logs_cleared_after": "<rfc3339>"}` to `state_dir/diagnostics_state.json` via `NamedTempFile` + `sync_all()` + `persist()`.
- **Saved Reports (`save_diagnostic_report_to_dir`):** Writes redacted Markdown to `<log_dir>/reports/diagnostic-report-YYYYMMDD-HHMMSS[-NN].md` using `OpenOptions::create_new(true)` (`0o600` on Unix) and prunes oldest files beyond `MAX_SAVED_DIAGNOSTIC_REPORTS = 30`.

### 2.6 GUI State, Live Draining, Filters, Detail Modal & UX Details
- **Dual-Source Reconciliation (`state/logs.rs`):**
  - `push_diagnostic(entry, emit_toast)` deduplicates against the newest 20 entries within ±5 s, assigns unique synthetic IDs (`1 << 63 | seq`) when `id == 0` or colliding cross-process, sorts newest-first capped at 500, increments `unread_error_count` **only** when `level == Error && section != Logs`, and optionally shows a Warn/Error toast.
  - `merge_diagnostic_logs(entries)` suppresses persisted-file echoes of live events (within ±1 s and matching `session_id`) so reloading the file never double-counts `occurrence_count`, and upgrades synthetic IDs to live IDs while preserving `selected_log_id`.
- **Live Drain (`tasks.rs` & `tray_poll.rs`):** `drain_live_diagnostics_from(store, last_diag_id)` advances an `AtomicU64` cursor on every task batch completion and poll tick, dropping entries `<= logs_cleared_after`.
- **Error Logs View (`views/logs.rs`):**
  - **Toolbar:** Severity segmented pills (`All`, `Errors`, `Warnings` with counts) + Session segmented pills (`All Sessions`, `Current Session`, `History` with live/history counts) + `Info <N>` dot indicator + active search chip + filtered count label + `Copy All ({count})` + `Save Report` + `Reload File Logs` + `Clear Logs` (Danger).
  - **List Rows:** Full-width paginated clickable rows showing: Severity pill, Origin pill (`Current` / `History`), Category pill, 2-line truncated message + `source • timestamp`, optional `×N` warning pill (`occurrence_count > 1`), optional `Detail` badge, and eye icon.
  - **Detail Modal (`Dialog`, `width(760.0)`, `fit()`):**
    - Summary strip (wrapping level pill, origin pill, source badge, RFC 3339 timestamp).
    - Full wrapped Message card.
    - Structured Metadata KV card: Level, Category, Origin, Source, Timestamp, plus conditional Error Code, OS Errno, Callsite, Thread, Session / Build, Occurrences (`{count}x ({first} — {last})`), and Span Trace (`a › b › c`).
    - Collapsible raw Detail card (`Collapsible`, expanded state per `entry.id`) with mini Copy button.
    - Copyable redacted Markdown Bug Report preview box.
    - Footer: `Open GitHub Issue (Prefilled)` (strictly validates URL prefix, binary-searches char cut to fit `1950` bytes on Windows / `7500` bytes on Unix), `Copy Bug Report` (Submit), `Close` (Ghost).
- **Navigation, Badges & Shortcuts:**
  - Sidebar row for Logs renders a crimson badge (`unread_error_count.to_string()`, `k.c.danger.bg`/`fg`) and updates `a11y_label` to `"Logs (N)"`; `SidebarToggle::unread(has_unread)` pulses when the sidebar is collapsed.
  - Opening the Logs view calls `mark_logs_read()` (`unread_error_count = 0`) and dispatches `ListDiagnosticLogs { limit: 200 }`.
  - Keyboard shortcuts: `Enter` activates focused row and opens the Detail Modal; `/` focuses search; `Esc` closes the Detail Modal.

---

## Part 3 — Clustivo 9-Crate DAG Implementation Blueprint

Clustivo strictly enforces an acyclic 9-crate DAG ([AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md)) and uses **`i64` epoch milliseconds** (zero `chrono` dependency in the workspace). Every new type and function below respects those exact boundaries.

```mermaid
flowchart LR
    L0["L0 clustivo-types\nAppErrorLogEntry, AppErrorSeverity,\nAppErrorSource, AppErrorLogFilter,\nDiagnosticBundleSummary,\nCoreCommand / CoreEvent"]
    L05["L0.5 clustivo-platform\nStandardPaths::clustivo_log_file(),\nSQLite v3 app_error_logs + cap,\nrotate_log_file_if_oversized(),\ntry_open_log_file(),\ninit_process_session(),\ninstall_diagnostic_panic_hook(),\nTracingDiagnosticLayer + RingBuffer"]
    L2["L2 clustivo-core\ndiagnostics.rs (SafetyGuard\nK8s Secret/kubeconfig redaction,\nMD/JSON bundle, GH issue URL),\nAuto-record CoreEvent::Error,\nRealCoreBackend + MockCoreBackend"]
    L25["L2.5 clustivo-i18n\nMsgKey EN + VI\n100% parity"]
    L3["L3 clustivo-gui\nmain.rs rotating file + panic hook,\nActiveView::ErrorLogs (:errors/:errlog),\nSidebar badge + Dock/Settings links,\nviews/error_logs.rs + Detail Modal"]

    L05 --> L0
    L2 --> L05
    L2 --> L0
    L25 --> L0
    L3 --> L2
    L3 --> L25
    L3 --> L05
    L3 --> L0
```

---

### 3.1 Layer 0: `clustivo-types`

**New file:** `crates/clustivo-types/src/error_logs.rs` (re-exported from `crates/clustivo-types/src/lib.rs`).
**Modified file:** `crates/clustivo-types/src/command.rs`.
**Constraint:** Pure DTOs only; zero `tokio`, `kube`, `rusqlite`, `rune`, or `chrono`.

#### Core DTOs (`crates/clustivo-types/src/error_logs.rs`)

```rust
use serde::{Deserialize, Serialize};
use crate::error::ErrorKind;
use crate::identity::ClusterId;

/// Severity level for an application diagnostic / error log record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorSeverity {
    #[default]
    Info,
    Warn,
    Error,
    Panic,
}

impl AppErrorSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Panic => "PANIC",
        }
    }

    #[must_use]
    pub const fn is_error_like(self) -> bool {
        matches!(self, Self::Error | Self::Panic)
    }
}

/// Originating Clustivo subsystem for source filtering and triage badges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorSource {
    #[default]
    Core,
    K8s,
    Helm,
    Terminal,
    Platform,
    Gui,
    Updater,
    Mcp,
    Ai,
    Plugin,
    Tracing,
    Panic,
}

/// Whether an entry came from the live session ring buffer, SQLite history, or `clustivo.log`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorLogOrigin {
    #[default]
    Live,
    Database,
    LogFile,
}

/// Session-scope filter for the Error Logs view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorSessionFilter {
    #[default]
    All,
    CurrentSession,
    History,
}

/// Single structured application error or diagnostic log record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppErrorLogEntry {
    pub id: u64,
    pub timestamp_epoch_ms: i64,
    pub severity: AppErrorSeverity,
    pub source: AppErrorSource,
    /// Raw tracing target or subsystem module path (e.g. `"clustivo_k8s::watch"`).
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_errno: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsite: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub span_trace: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub origin: AppErrorLogOrigin,
    /// Collapsed burst count (`>= 1`).
    #[serde(default = "default_occurrence_count")]
    pub occurrence_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_epoch_ms: Option<i64>,
}

fn default_occurrence_count() -> u32 { 1 }

/// Query filter passed via `CoreCommand::ListAppErrorLogs` and `ExportDiagnosticReport`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppErrorLogFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<AppErrorSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_severity: Option<AppErrorSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<AppErrorSource>,
    #[serde(default)]
    pub session: AppErrorSessionFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_query: Option<String>,
    /// Defaults to 500, clamped to `1..=2000`.
    #[serde(default = "default_error_log_limit")]
    pub limit: usize,
}

fn default_error_log_limit() -> usize { 500 }

/// Lightweight high-level user/command/event breadcrumb attached to exported bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticBreadcrumbKind {
    Lifecycle,
    Nav,
    Action,
    Command,
    Event,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBreadcrumb {
    pub timestamp_epoch_ms: i64,
    pub kind: DiagnosticBreadcrumbKind,
    pub summary: String,
}

/// Export format for sanitized diagnostic bundles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticExportFormat {
    #[default]
    Markdown,
    Json,
}

/// Result metadata returned by `CoreEvent::DiagnosticReportExported`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundleSummary {
    pub saved_path: String,
    pub format: DiagnosticExportFormat,
    pub entry_count: usize,
    pub bytes_written: usize,
    pub redacted_lines: usize,
    pub generated_at_epoch_ms: i64,
    pub preview: String,
}
```

#### `CoreCommand` & `CoreEvent` Additions (`crates/clustivo-types/src/command.rs`)

Add 5 commands to `CoreCommand` (all classified `is_cluster_mutation() == false` so diagnostics remain fully usable even under `global_read_only` or Production cluster locks):

```rust
// Application Error Logs & Diagnostics
ListAppErrorLogs {
    filter: AppErrorLogFilter,
},
RecordAppErrorLog {
    entry: AppErrorLogEntry,
},
ClearAppErrorLogs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cleared_before_epoch_ms: Option<i64>,
},
ExportDiagnosticReport {
    filter: AppErrorLogFilter,
    format: DiagnosticExportFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_view: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    breadcrumbs: Vec<DiagnosticBreadcrumb>,
},
OpenAppLogFile,
```

Add 4 events to `CoreEvent`:

```rust
AppErrorLogsLoaded {
    entries: Vec<AppErrorLogEntry>,
    total_stored: usize,
    log_file_path: String,
},
AppErrorLogRecorded(AppErrorLogEntry),
AppErrorLogsCleared {
    deleted_rows: usize,
    cleared_at_epoch_ms: i64,
},
DiagnosticReportExported(DiagnosticBundleSummary),
```

---

### 3.2 Layer 0.5: `clustivo-platform`

**Modified files:** `crates/clustivo-platform/Cargo.toml` (add `tracing-subscriber = { workspace = true }` — already in root workspace, zero `kube`/`rune` deps), `paths.rs`, `store.rs`, `os_utils.rs`, `lib.rs`.
**New file:** `crates/clustivo-platform/src/diagnostics.rs`.

#### 1. `StandardPaths` (`crates/clustivo-platform/src/paths.rs`)
Clustivo already has `StandardPaths::log_file_path()` returning `self.state_dir.join("clustivo.log")`. Add:
- `pub fn clustivo_log_file(&self) -> PathBuf { self.log_file_path() }` (canonical method name matching Broomie ergonomics while keeping `log_file_path()` backward-compatible).
- `pub fn diagnostic_reports_dir(&self) -> PathBuf { self.state_dir.join("reports") }`.
- `pub fn diagnostics_state_path(&self) -> PathBuf { self.state_dir.join("diagnostics_state.json") }`.

#### 2. SQLite Schema v3 Migration (`crates/clustivo-platform/src/store.rs`)
Bump `pub const LATEST_SCHEMA_VERSION: u32 = 3;` and add `if current_version < 3` migration inside `configure_and_migrate()`:

```sql
CREATE TABLE IF NOT EXISTS app_error_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_epoch_ms INTEGER NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    error_kind TEXT,
    error_code TEXT,
    os_errno INTEGER,
    cluster_id TEXT,
    message TEXT NOT NULL,
    detail TEXT,
    callsite TEXT,
    thread_name TEXT,
    span_trace_json TEXT NOT NULL DEFAULT '[]',
    session_id TEXT,
    app_version TEXT,
    schema_version INTEGER,
    origin TEXT NOT NULL DEFAULT 'live',
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_seen_epoch_ms INTEGER,
    last_seen_epoch_ms INTEGER,
    fingerprint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_error_logs_time
    ON app_error_logs (timestamp_epoch_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_app_error_logs_sev_src
    ON app_error_logs (severity, source, timestamp_epoch_ms DESC);
CREATE INDEX IF NOT EXISTS idx_app_error_logs_fingerprint_time
    ON app_error_logs (fingerprint, timestamp_epoch_ms DESC);

PRAGMA user_version = 3;
```

**Retention Cap & Burst Collapse in `LocalStore`:**
- Constant `pub const MAX_STORED_APP_ERROR_LOGS: usize = 2_000;` and `APP_ERROR_BURST_WINDOW_MS: i64 = 60_000`.
- `fingerprint` is deterministically computed from `(severity, source, target, message, callsite, cluster_id)`.
- `insert_or_collapse_app_error_log(&self, entry: &AppErrorLogEntry) -> Result<AppErrorLogEntry, AppError>`:
  1. Checks within a single SQLite transaction whether a row with matching `fingerprint` and `session_id` exists within `APP_ERROR_BURST_WINDOW_MS` (60 s).
  2. If found: updates `occurrence_count = occurrence_count + max(1, entry.occurrence_count)`, `first_seen_epoch_ms`, `last_seen_epoch_ms`, `timestamp_epoch_ms`, fills null metadata fields, and appends truncated `latest_sample:` if `detail` changed.
  3. Otherwise: inserts a new row and immediately enforces the retention cap via:
     ```sql
     DELETE FROM app_error_logs
     WHERE id NOT IN (
         SELECT id FROM app_error_logs
         ORDER BY timestamp_epoch_ms DESC, id DESC
         LIMIT ?1
     )
     ```
- `list_app_error_logs(&self, filter: &AppErrorLogFilter, current_session_id: Option<&str>) -> Result<(Vec<AppErrorLogEntry>, usize), AppError>` executes on the WAL `ReaderPool` (`with_read_conn`) so UI queries never block writers.
- `clear_app_error_logs(&self, cleared_before_epoch_ms: Option<i64>) -> Result<usize, AppError>` deletes matching rows (`WHERE timestamp_epoch_ms <= ?1`, or all rows when `None`).

#### 3. Runtime Diagnostics, Rotation, Panic Hook & Layer (`crates/clustivo-platform/src/diagnostics.rs`)
- **`DEFAULT_LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024`** (`5 MiB`), **`DEFAULT_DIAGNOSTIC_RING_CAPACITY: usize = 500`**, **`MAX_SAVED_DIAGNOSTIC_REPORTS: usize = 30`**.
- **`init_process_session(frontend: &str) -> &'static str`**, **`current_session_id()`**, **`current_build_target()`**, **`current_git_sha()`** (reading optional `CLUSTIVO_BUILD_TARGET` / `CLUSTIVO_GIT_SHA`).
- **`rotate_log_file_if_oversized(path: &Path, max_bytes: u64) -> std::io::Result<bool>`**: exact symlink-safe rotation to `<path>.1`.
- **`try_open_log_file(log_path: &Path) -> Option<std::fs::File>`**: ensures parent dir (`0o700` on Unix via `ensure_private_dir`), runs `rotate_log_file_if_oversized`, opens append-only (`0o600` on Unix via `OpenOptionsExt::mode(0o600)`).
- **`scrub_platform_secrets(raw: &str) -> String`** (capture-time low-level redactor — zero dependency on `clustivo-core`):
  - Reuses Broomie's fast `may_contain_secret` prefilter + URL userinfo, query tokens, `Bearer` / `Basic` tokens, JWTs (`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`), AWS/GitHub/AI API prefixes, PEM private key blocks, **plus Kubernetes-specific keys**: `certificate-authority-data`, `client-certificate-data`, `client-key-data`, `id-token`, `refresh-token`, `k8s-aws-v1.`, `tls.key`, `.dockerconfigjson`, `kubeconfig`, `token:` / `token=`, and `password:`.
- **`install_diagnostic_panic_hook()`**:
  - Idempotent `Once`, thread-local `IN_DIAGNOSTIC_PANIC_HOOK` + `DIAGNOSTIC_REENTRY_DEPTH` guards.
  - Scrubs panic payload and `file:line:col` via `scrub_platform_secrets` + home-segment redaction so panics while parsing kubeconfigs or Secrets never leak credentials.
  - Emits `tracing::error!(error_code = "PANIC", location = %location, payload = %payload, thread = %thread, "unhandled panic")` (which lands in both `clustivo.log` and `global_diagnostic_ring()` via `try_lock`) before chaining onto the previous hook.
- **`DiagnosticRingBuffer` (`global_diagnostic_ring()`)** & **`BreadcrumbRingBuffer` (`global_breadcrumbs()`)**:
  - Mirrors Broomie's 500-entry ring buffer with 60 s burst collapse, `entries_since(after_id)`, and 15-entry breadcrumb buffer.
- **`TracingDiagnosticLayer`** + **`SuppressBenignUpstreamLayer`**:
  - Captures `ERROR`, `WARN`, and `clustivo*` `INFO` events (suppressing routine `"clustivo-gui session started"` banner from live UI while keeping it in `clustivo.log` and dropping benign `winit` macOS display-ID warning).
  - Infers `AppErrorSource` directly from `meta.target()` (`clustivo_k8s*` → `K8s`, `clustivo_helm*` → `Helm`, `clustivo_terminal*` → `Terminal`, `clustivo_platform*` → `Platform`, `clustivo_gui*` → `Gui`, `*updater*` → `Updater`, `*mcp*` → `Mcp`, `*ai_acp*` → `Ai`, `*plugins*` → `Plugin`, `error_code == "PANIC"` → `Panic`, else `Core`/`Tracing`).
- **Clear Watermark & Tail Reader:** `load_logs_cleared_after`, `save_logs_cleared_after` (atomic `NamedTempFile` + `sync_all` + `persist` with `0o600`), `clear_persisted_log_file`, and `read_recent_log_file_after` (`256 KiB` tail reader for crash/panic lines emitted before SQLite was open or during panic abort).
- **Local Log File Opener (`os_utils.rs`):** `open_local_file_in_os(path: &Path) -> Result<(), AppError>`:
  - Validates `path.is_file()` and rejects symlinks (`!meta.file_type().is_symlink()`) to prevent symlink redirection attacks.
  - Launches OS file opener via `std_command_no_window` (`open -- <path>` on macOS, `xdg-open <path>` on Linux, `explorer.exe /select,<path>` or `cmd /C start` — prefer `explorer.exe <path>` without `cmd.exe` shell invocation and with `CREATE_NO_WINDOW` on Windows!) and reaps child asynchronously via existing `reap_child_async`.

---

### 3.3 Layer 2: `clustivo-core`

**New file:** `crates/clustivo-core/src/diagnostics.rs` (exported from `crates/clustivo-core/src/lib.rs`).
**Modified files:** `crates/clustivo-core/src/real.rs`, `crates/clustivo-core/src/mock.rs`.

#### 1. Kubernetes-Hardened Sanitization & Report Export (`crates/clustivo-core/src/diagnostics.rs`)
- **`redact_diagnostic_text(raw: &str, redact_home_paths: bool) -> (String, usize)`**:
  - Composes **`SafetyGuard::redact_text_secrets(raw)`** (already handles `kind: Secret` YAML `data`/`stringData`, `last-applied-configuration`, PEM blocks, HTTP `Bearer`/`Basic`, JWTs, kubeconfig `client-key-data`, `.dockerconfigjson`) **followed by** `clustivo_platform::diagnostics::scrub_platform_secrets` and home-path username scrubbing (`/Users/<user>`, `/home/<user>`, `<drive>:\Users\<user>`).
  - Additionally strips kubeconfig inline cert blobs (`certificate-authority-data:`, `client-certificate-data:`, `client-key-data:`) and `k8s-aws-v1.*` EKS presigned STS tokens.
  - Returns `(redacted_text, redacted_line_count)` so `DiagnosticBundleSummary` reports how many sensitive lines were scrubbed.
- **`ClustivoDiagnosticEnv`:**
  - `app_version`, `build_target`, `git_sha`, `session_id`, `sqlite_schema_version` (`3`), `os_arch` (from `PlatformProfile`), `connected_clusters: usize`, `global_read_only: bool`, `theme`, `locale`, `active_view`, `breadcrumbs: Vec<DiagnosticBreadcrumb>`.
  - **Zero sensitive K8s data:** Never includes kubeconfig paths with usernames, cluster API server tokens, raw cluster endpoints with userinfo, or decoded Secret payloads.
- **Formatters:**
  - `format_single_error_markdown(entry, profile, env)` — matches Broomie's clean Markdown layout (`## Clustivo Diagnostic Report`, metadata bullets, `### Message`, `### Details`, `### Recent Breadcrumbs`).
  - `format_bundle_markdown(entries, profile, env, filter_summary)` — multi-entry redacted Markdown report.
  - `format_bundle_json(entries, profile, env, filter_summary)` — structured JSON schema (`version: 1`, `generated_at_epoch_ms`, `environment`, `entries`) where every string field has passed `redact_diagnostic_text`.
  - `build_prefilled_github_issue_url(entry, report_md)` — targets **`https://github.com/era-oss/clustivo/issues/new`**, enforces `1950` bytes on Windows / `7500` bytes on Unix, and passes final output through `clustivo_platform::validate_external_url` before opening.
- **Report File Saver:** `save_diagnostic_report_to_dir(reports_dir, content, ext, now_epoch_ms)` — atomic `create_new` (`0o600` on Unix), refuses symlinks, prunes oldest files beyond `30`.

#### 2. Auto-Recording `CoreEvent::Error` & Backend Failures (`real.rs`)
- Add helper on `RealCoreBackend`:
  ```rust
  pub(crate) async fn emit_and_record_error(
      &self,
      events: &mpsc::Sender<CoreEvent>,
      source: AppErrorSource,
      target: &str,
      cluster_id: Option<ClusterId>,
      err: AppError,
  )
  ```
  - Skips benign `ErrorKind::Cancelled` and `ErrorKind::UpdateCheckUnavailable` (recorded at `Info` or ignored to prevent offline noise, matching Broomie's silent update-check failure rule).
  - Builds a redacted `AppErrorLogEntry` (`SafetyGuard::redact_text_secrets` on `message` + `detail`), persists into `LocalStore::insert_or_collapse_app_error_log` via `spawn_blocking`, emits `CoreEvent::AppErrorLogRecorded(saved)`, and emits `CoreEvent::Error(err)`.
- Wrap top-level `RealCoreBackend::execute` error returns (as well as watch/log/port-forward background task error sends in `real.rs` and `real_ops.rs`) so **every** backend failure is persisted automatically with its `source` and `cluster_id`.
- **Command Handlers in `RealCoreBackend`:**
  - `ListAppErrorLogs { filter }`: spawns blocking read of `LocalStore::list_app_error_logs` + live `global_diagnostic_ring().snapshot()` + tail of `clustivo.log` (for crash/panic lines written outside SQLite, filtered by `logs_cleared_after`), deduplicates live/DB/file records (preferring DB/live structured records over file echoes within ±2 s), applies `filter`, emits `CoreEvent::AppErrorLogsLoaded`.
  - `RecordAppErrorLog { entry }`: redacts via `SafetyGuard`, persists to SQLite, emits `CoreEvent::AppErrorLogRecorded`.
  - `ClearAppErrorLogs { cleared_before_epoch_ms }`: clears `global_diagnostic_ring()`, deletes from SQLite `app_error_logs`, truncates `clustivo.log` best-effort + writes `diagnostics_state.json` watermark, emits `CoreEvent::AppErrorLogsCleared`.
  - `ExportDiagnosticReport { filter, format, output_path, active_view, breadcrumbs }`: queries matching entries, formats & redacts Markdown or JSON, validates `output_path` (if provided, rejects symlinks; else saves into `paths.diagnostic_reports_dir()`), emits `CoreEvent::DiagnosticReportExported(summary)`.
  - `OpenAppLogFile`: ensures `paths.clustivo_log_file()` exists (or returns a clean `ErrorKind::NotFound` if never created) and opens it via `clustivo_platform::open_local_file_in_os` inside `spawn_blocking`.
- **`MockCoreBackend` Handlers (`mock.rs`):**
  - Seeds 4 deterministic entries in `LocalStore::open_in_memory()`:
    1. Burst-collapsed `Error` (`×4`, `AppErrorSource::K8s`, `error_code = "K8S_WATCH_403"`, `cluster_id = prod-us-east`, `detail` containing a redacted-at-export test fixture),
    2. `Warn` (`AppErrorSource::K8s`, `error_code = "EXEC_AUTH_TIMEOUT"`, `cluster_id = staging-eu`),
    3. `Error` (`AppErrorSource::Helm`, `error_code = "HELM_DECODE_CRC"`, `origin = Database`),
    4. `Info` (`AppErrorSource::Updater`, offline check skipped).
  - Supports `ListAppErrorLogs`, `RecordAppErrorLog`, `ClearAppErrorLogs`, `ExportDiagnosticReport` (writes into a hermetic `StandardPaths::for_home` temp dir in tests), and `OpenAppLogFile` (no-op success in mock so headless tests never launch host apps!).

---

### 3.4 Layer 2.5: `clustivo-i18n`

**Modified file:** `crates/clustivo-i18n/src/tables.rs` (using `define_i18n_catalog!` macro, automatically tested for 100% EN/VI and placeholder parity by `all_keys_are_unique_and_non_empty_in_every_locale` and `msg_key_enum_matches_string_table_100_percent`).
**Modified file:** `crates/clustivo-i18n/src/format.rs` (add `format_utc_datetime_secs(epoch_ms)` and `format_utc_time_hms(epoch_ms)` pure-integer Gregorian UTC formatters — zero `chrono` needed!).

#### Complete EN + VI Localization Catalog (100% Parity)

| `MsgKey` Variant | Key | English (`en`) | Vietnamese (`vi`) |
| :--- | :--- | :--- | :--- |
| `NavErrorLogs` | `nav.error_logs` | `Error Logs` | `Nhật Ký Lỗi` |
| `ErrorLogsTitle` | `error_logs.title` | `Application Error & Diagnostic Logs` | `Nhật Ký Lỗi & Chẩn Đoán Ứng Dụng` |
| `ErrorLogsSubtitle` | `error_logs.subtitle` | `Captured runtime errors, warnings, panics, and sanitized bug reports` | `Lỗi khi chạy, cảnh báo, panic và báo cáo lỗi đã ẩn bí mật` |
| `ErrorLogsFilterAll` | `error_logs.filter_all` | `All` | `Tất cả` |
| `ErrorLogsFilterErrors` | `error_logs.filter_errors` | `Errors` | `Lỗi` |
| `ErrorLogsFilterWarnings` | `error_logs.filter_warnings` | `Warnings` | `Cảnh báo` |
| `ErrorLogsFilterInfo` | `error_logs.filter_info` | `Info` | `Thông tin` |
| `ErrorLogsSessionLabel` | `error_logs.session_label` | `Session` | `Phiên` |
| `ErrorLogsSessionAll` | `error_logs.session_all` | `All Sessions` | `Tất cả phiên` |
| `ErrorLogsSessionLive` | `error_logs.session_live` | `Current Session` | `Phiên hiện tại` |
| `ErrorLogsSessionHistory` | `error_logs.session_history` | `History` | `Lịch sử` |
| `ErrorLogsSourceLabel` | `error_logs.source_label` | `Source` | `Nguồn` |
| `ErrorLogsSourceAll` | `error_logs.source_all` | `All Sources` | `Mọi nguồn` |
| `ErrorLogsSearchPlaceholder` | `error_logs.search_placeholder` | `Filter error logs by message, code, cluster, or target…` | `Lọc nhật ký lỗi theo thông báo, mã lỗi, cụm hoặc nguồn…` |
| `ErrorLogsEmptyTitle` | `error_logs.empty_title` | `No Error Logs` | `Không Có Nhật Ký Lỗi` |
| `ErrorLogsEmptyBody` | `error_logs.empty_body` | `No diagnostic entries match the current filter.` | `Không có mục chẩn đoán nào khớp bộ lọc hiện tại.` |
| `ErrorLogsBadgeLive` | `error_logs.badge_live` | `Live` | `Trực tiếp` |
| `ErrorLogsBadgeDb` | `error_logs.badge_db` | `Stored` | `Đã lưu` |
| `ErrorLogsBadgeFile` | `error_logs.badge_file` | `Log File` | `Tệp nhật ký` |
| `ErrorLogsBtnCopyReport` | `error_logs.btn_copy_report` | `Copy Bug Report` | `Chép Báo Lỗi` |
| `ErrorLogsBtnCopyAll` | `error_logs.btn_copy_all` | `Copy All ({count})` | `Chép Tất Cả ({count})` |
| `ErrorLogsBtnExportMd` | `error_logs.btn_export_md` | `Export Markdown` | `Xuất Markdown` |
| `ErrorLogsBtnExportJson` | `error_logs.btn_export_json` | `Export JSON` | `Xuất JSON` |
| `ErrorLogsBtnOpenFile` | `error_logs.btn_open_file` | `Open Log File` | `Mở Tệp Nhật Ký` |
| `ErrorLogsBtnReload` | `error_logs.btn_reload` | `Reload` | `Nạp lại` |
| `ErrorLogsBtnClear` | `error_logs.btn_clear` | `Clear Logs` | `Xóa Nhật Ký` |
| `ErrorLogsBtnGithubIssue` | `error_logs.btn_github_issue` | `Open GitHub Issue (Prefilled)` | `Mở GitHub Issue (Điền Sẵn)` |
| `ErrorLogsBtnCopyRaw` | `error_logs.btn_copy_raw` | `Copy Raw` | `Chép Thô` |
| `ErrorLogsDetailTitle` | `error_logs.detail_title` | `Diagnostic Entry Inspector` | `Chi Tiết Mục Chẩn Đoán` |
| `ErrorLogsFieldMessage` | `error_logs.field_message` | `Message` | `Thông báo` |
| `ErrorLogsFieldSeverity` | `error_logs.field_severity` | `Severity` | `Mức độ` |
| `ErrorLogsFieldSource` | `error_logs.field_source` | `Subsystem` | `Phân hệ` |
| `ErrorLogsFieldTarget` | `error_logs.field_target` | `Target` | `Mô-đun` |
| `ErrorLogsFieldOrigin` | `error_logs.field_origin` | `Origin` | `Nguồn gốc` |
| `ErrorLogsFieldCluster` | `error_logs.field_cluster` | `Cluster` | `Cụm` |
| `ErrorLogsFieldTimestamp` | `error_logs.field_timestamp` | `Timestamp` | `Thời điểm` |
| `ErrorLogsFieldErrorCode` | `error_logs.field_error_code` | `Error Code` | `Mã lỗi` |
| `ErrorLogsFieldOsErrno` | `error_logs.field_os_errno` | `OS Error` | `Mã lỗi HĐH` |
| `ErrorLogsFieldCallsite` | `error_logs.field_callsite` | `Callsite` | `Vị trí mã nguồn` |
| `ErrorLogsFieldThread` | `error_logs.field_thread` | `Thread` | `Luồng xử lý` |
| `ErrorLogsFieldSpans` | `error_logs.field_spans` | `Span Trace` | `Chuỗi ngữ cảnh` |
| `ErrorLogsFieldSessionVer` | `error_logs.field_session_ver` | `Session / Build` | `Phiên / Phiên bản` |
| `ErrorLogsFieldOccurrences` | `error_logs.field_occurrences` | `Occurrences` | `Số lần lặp` |
| `ErrorLogsOccurrencesRange` | `error_logs.occurrences_range` | `{count}x ({first} — {last})` | `{count} lần ({first} — {last})` |
| `ErrorLogsFieldDetail` | `error_logs.field_detail` | `Raw Detail` | `Chi tiết gốc` |
| `ErrorLogsFieldReportPreview` | `error_logs.field_report_preview` | `Sanitized Bug Report (Redacted)` | `Báo Cáo Lỗi Đã Ẩn Dữ Liệu Nhạy Cảm` |
| `ErrorLogsToastCopied` | `error_logs.toast_copied` | `Sanitized bug report copied to clipboard.` | `Đã chép báo cáo lỗi đã ẩn bí mật vào bộ nhớ tạm.` |
| `ErrorLogsToastCopiedAll` | `error_logs.toast_copied_all` | `Copied {count} redacted error log entries.` | `Đã chép {count} mục nhật ký lỗi đã ẩn bí mật.` |
| `ErrorLogsToastCopiedRaw` | `error_logs.toast_copied_raw` | `Copied diagnostic detail to clipboard.` | `Đã chép chi tiết chẩn đoán vào bộ nhớ tạm.` |
| `ErrorLogsToastExported` | `error_logs.toast_exported` | `Diagnostic bundle saved to {path}` | `Đã lưu gói chẩn đoán tại {path}` |
| `ErrorLogsToastCleared` | `error_logs.toast_cleared` | `Cleared {count} application error log entries.` | `Đã xóa {count} mục nhật ký lỗi ứng dụng.` |
| `ErrorLogsToastOpenedFile` | `error_logs.toast_opened_file` | `Opened clustivo.log in default system viewer.` | `Đã mở clustivo.log bằng ứng dụng mặc định.` |
| `ErrorLogsToastOpeningIssue` | `error_logs.toast_opening_issue` | `Opening prefilled GitHub issue in browser…` | `Đang mở trang tạo GitHub Issue điền sẵn…` |
| `ErrorLogsSrcCore` | `error_logs.src.core` | `Core` | `Lõi` |
| `ErrorLogsSrcK8s` | `error_logs.src.k8s` | `Kubernetes` | `Kubernetes` |
| `ErrorLogsSrcHelm` | `error_logs.src.helm` | `Helm` | `Helm` |
| `ErrorLogsSrcTerminal` | `error_logs.src.terminal` | `Terminal` | `Thiết bị đầu cuối` |
| `ErrorLogsSrcPlatform` | `error_logs.src.platform` | `Platform` | `Nền tảng` |
| `ErrorLogsSrcGui` | `error_logs.src.gui` | `GUI` | `Giao diện` |
| `ErrorLogsSrcUpdater` | `error_logs.src.updater` | `Updater` | `Cập nhật` |
| `ErrorLogsSrcMcp` | `error_logs.src.mcp` | `MCP` | `MCP` |
| `ErrorLogsSrcAi` | `error_logs.src.ai` | `AI Agent` | `Trợ lý AI` |
| `ErrorLogsSrcPlugin` | `error_logs.src.plugin` | `Plugin` | `Tiện ích` |
| `ErrorLogsSrcTracing` | `error_logs.src.tracing` | `Runtime` | `Vận hành` |
| `ErrorLogsSrcPanic` | `error_logs.src.panic` | `Panic` | `Lỗi nghiêm trọng` |
| `SettingsDiagnosticsCard` | `settings.diagnostics_card` | `Diagnostics & Error Logs` | `Chẩn Đoán & Nhật Ký Lỗi` |
| `SettingsDiagnosticsDesc` | `settings.diagnostics_desc` | `Inspect captured runtime errors, open clustivo.log, or export a secret-redacted diagnostic bundle.` | `Xem lỗi khi chạy đã ghi nhận, mở clustivo.log hoặc xuất gói chẩn đoán đã ẩn bí mật.` |

---

### 3.5 Layer 3: `clustivo-gui`

#### 1. Rotating File Logger & Panic Hook in `crates/clustivo-gui/src/main.rs`
Replace the bare `tracing_subscriber::fmt().try_init()` call with a shared `init_tracing(paths, stderr_only)`:
1. Call `clustivo_platform::diagnostics::init_process_session("gui")` (or `"cli"` for headless `--snapshot`/`--sanitize`/`--diff` invocations).
2. In headless CLI mode (`cli.has_headless_cli_command()` or `--screenshot`), pass `stderr_only = true` so `stdout` remains strictly clean for JSON/YAML automation.
3. In GUI launch mode, resolve `StandardPaths::resolve().ok()`, open `paths.clustivo_log_file()` via `try_open_log_file()` (which rotates at `5 MiB` to `clustivo.log.1` and enforces `0o600` on Unix), and register:
   ```rust
   tracing_subscriber::registry()
       .with(
           SuppressBenignUpstreamLayer::new(
               tracing_subscriber::fmt::layer()
                   .with_writer(Mutex::new(file))
                   .with_ansi(false)
                   .with_file(true)
                   .with_line_number(true),
           )
           .with_filter(env_filter),
       )
       .with(TracingDiagnosticLayer::global())
       .try_init();
   ```
   (falling back cleanly to `std::io::stderr` if the state directory is unwritable).
4. Call `clustivo_platform::diagnostics::install_diagnostic_panic_hook()` immediately after `init_tracing()`.
5. Emit the structured startup banner (`tracing::info!(version, schema = LATEST_SCHEMA_VERSION, session_id, target, git_sha, "clustivo-gui session started")`).

#### 2. State, Routing, k9s Aliases & Live Draining (`state.rs`, `state_models.rs`, `host.rs`, `task_manager.rs`)
- **`ActiveView::ErrorLogs`:**
  - Add `ErrorLogs` to `ActiveView` (`ALL` count `19 → 20`), `i18n_key()` → `"nav.error_logs"`, and `state_models.rs` round-trip string `"error_logs"`.
  - Add `TaskSlot::ErrorLogs` in `state.rs` (`SpawnPolicy::ReplacePrevious`).
- **k9s Command Mode Aliases (`state.rs`):**
  - Match `"errors" | "errlog" | "errlogs" | "diagnostics"` in `execute_k9s_command`: switches `self.active_view = ActiveView::ErrorLogs`, calls `self.mark_app_errors_read()`, and queues `CoreCommand::ListAppErrorLogs { filter: self.current_error_log_filter() }`.
  - Add Command Palette entries (`views/palette.rs`): `"Error Logs (:errors)"`, `"Export Sanitized Diagnostic Bundle"`, and `"Open clustivo.log"`.
- **State Fields on `GuiState` (compiles identically with `--no-default-features`!):**
  - `app_error_logs: Vec<AppErrorLogEntry>`
  - `app_error_total_stored: usize`
  - `app_error_log_file_path: String`
  - `app_error_severity_filter: Option<AppErrorSeverity>` (`None` = All)
  - `app_error_source_filter: Option<AppErrorSource>` (`None` = All)
  - `app_error_session_filter: AppErrorSessionFilter`
  - `app_error_search: String`
  - `selected_app_error_id: Option<u64>`
  - `app_error_detail_modal_open: bool`
  - `app_error_raw_detail_expanded: BTreeSet<u64>`
  - `unread_error_count: usize`
  - `app_errors_cleared_after_ms: Option<i64>`
  - `next_synthetic_error_id: u64` (high bit `1u64 << 63` for live/deduped UI entries)
  - `app_error_page: usize`
- **`GuiAction` Variants:**
  - `SetErrorLogSeverityFilter(Option<AppErrorSeverity>)`
  - `SetErrorLogSourceFilter(Option<AppErrorSource>)`
  - `SetErrorLogSessionFilter(AppErrorSessionFilter)`
  - `SetErrorLogSearch(String)`
  - `SelectErrorLog(u64)` (selects & opens Detail Modal)
  - `CloseErrorLogDetailModal`
  - `ToggleErrorLogRawDetail(u64)`
  - `CopyErrorBugReport`
  - `CopyAllErrorBugReports`
  - `ExportDiagnosticReport(DiagnosticExportFormat)`
  - `OpenAppLogFile`
  - `OpenPrefilledGithubIssue`
  - `ReloadAppErrorLogs`
  - `ClearAppErrorLogs`
- **Live Draining & Unread Badge Logic:**
  - `CoreEvent::AppErrorLogRecorded(entry)` pushes/burst-collapses into `app_error_logs`, increments `unread_error_count` iff `entry.severity.is_error_like() && self.active_view != ActiveView::ErrorLogs`.
  - `CoreEvent::Error(err)` continues driving toasts and 409 conflict merge; if no matching `AppErrorLogRecorded` arrived (e.g., direct test event), synthesizes a local `AppErrorLogEntry` so error counts never diverge.
  - On every `GuiTaskManager` 60 ms batch flush and `WAKE_AGE_TICK` (1 s, paused when window hidden), drain `global_diagnostic_ring().entries_since(last_diag_id)` and merge entries newer than `app_errors_cleared_after_ms`.
  - Navigating to `ActiveView::ErrorLogs` resets `unread_error_count = 0` and dispatches `CoreCommand::ListAppErrorLogs`.
  - Record breadcrumbs (`clustivo_platform::diagnostics::record_breadcrumb`) on `SetActiveView`, `SelectCluster`, `CoreCommand` mutations, and `ClearAppErrorLogs`.

#### 3. Shell Entry Points (`shell.rs` & `views/settings.rs`)
- **Sidebar (`render_sidebar`):** Include `(ActiveView::ErrorLogs, tr(lang, "nav.error_logs"))` in both Operator and Developer personas with a danger pill badge when `gui.unread_error_count > 0` (`theme.k8s.failed` colors) and pass `.unread(gui.unread_error_count > 0)` to `SidebarToggle`.
- **Status Bar & Bottom Dock (`render_status_bar` & `render_bottom_dock`):**
  - Keep `BottomDockTab::Logs` strictly for Kubernetes Pod Logs (Stern `LogEngine`) so cluster logs and app errors never collide.
  - Add a compact clickable **Error Logs** quick button in the bottom status bar (showing `⚠ {unread}` in crimson when `unread_error_count > 0`, muted `Errors` otherwise) and a quick link in the Bottom Dock Audit header ("View App Error Logs →") that navigates directly to `ActiveView::ErrorLogs`.
- **Settings Quick Card (`views/settings.rs` → General tab):**
  - Add a `"Diagnostics & Error Logs"` card with 3 buttons: **Open Error Logs**, **Open `clustivo.log`**, and **Export Sanitized Diagnostic Bundle** (plus read-only display of `clustivo.log` path).

#### 4. Dedicated Error Logs View (`crates/clustivo-gui/src/views/error_logs.rs`)
Follow every Clustivo narrow-pane wrapping invariant (`960x620`, macOS SF Pro / Windows Segoe UI):
- **Header:** `view_header(tr(lang, "error_logs.title"), tr(lang, "error_logs.subtitle"), ...)` with primary toolbar actions wrapping via `.flex_wrap().shrink().min_w(0.0)`.
- **Filter Bar:**
  - Severity pills (`All`, `Errors`, `Warnings`, `Info`) with live counts.
  - Session pills (`All Sessions`, `Current Session`, `History`) with `(live, history)` counts.
  - Source filter pills (wrapping chip bar: `All`, `K8s`, `Core`, `Helm`, `Terminal`, `Updater`, `GUI`, `Panic`).
  - Search `TextInput` (`key("error-logs-search-input")`) + filtered count label (`"Showing X of Y"`).
  - Action buttons: `Copy All ({count})`, `Export Markdown`, `Export JSON`, `Open Log File`, `Reload`, `Clear Logs` (`ButtonVariant::Danger`).
- **List Body:**
  - Scrollable paginated list (50 entries/page) where each clickable row (`key(format!("error-log-row-{idx}"))`) renders:
    - Severity `status_pill` (`ERROR`/`PANIC` crimson, `WARN` amber, `INFO` info),
    - Origin `chip_pill` (`Live` / `Stored` / `Log File`),
    - Source `chip_pill` (`Kubernetes`, `Helm`, etc.) + optional `cluster_id` chip,
    - Growing column (`.grow(1.0).shrink().min_w(0.0)`) with truncated primary message (`.truncate().shrink().min_w(0.0)`) and muted `target • YYYY-MM-DD HH:MM:SS UTC` line,
    - Optional `×N` burst badge when `entry.occurrence_count > 1`,
    - Optional `Detail` chip when `entry.detail.is_some()`.
- **Enriched Detail Modal (`mount_error_log_detail_modal` via `rune_kit::Dialog`, `width(760.0)`, `fit()`):**
  - Wrapping summary strip (severity pill, origin pill, source badge, cluster chip, UTC timestamp).
  - Message card (`.wrap().w_full().min_w(0.0)`).
  - Metadata KV card (Severity, Subsystem, Origin, Target, Cluster, Timestamp, and conditional Error Code, OS Error, Callsite, Thread, Session / Build, Occurrences range `{count}x ({first} — {last})`, Span Trace `a › b › c`).
  - Collapsible Raw Detail card (`rune_kit::Collapsible`, per-entry expanded state, mini `Copy Raw` button, wrapped monospace text).
  - Copyable Redacted Markdown Bug Report preview (`CodeView` / monospace card + copy button).
  - Wrapping footer (`.flex_wrap().shrink().min_w(0.0).justify_end()`):
    - `Open GitHub Issue (Prefilled)` (`ButtonVariant::Outline`, opens `https://github.com/era-oss/clustivo/issues/new?title=...&body=...` via off-UI-thread `PendingOsIo::OpenUrl`),
    - `Copy Bug Report` (`ButtonVariant::Submit`, copies via `PendingOsIo::CopyText`),
    - `Close` (`ButtonVariant::Ghost`).
- **Keyboard Shortcuts:**
  - `/` focuses `error-logs-search-input` when `ActiveView::ErrorLogs` is active.
  - `Enter` opens Detail Modal for selected row; `Esc` closes Detail Modal.
  - `:errors` / `:errlog` jumps from any view; `Cmd/Ctrl+K` palette exposes all Error Log actions.
  - Documented in the `?` Shortcuts Cheat Sheet modal (`views/palette.rs`).

---

## Part 4 — Security, Privacy & Cross-Platform Invariants

| Requirement | Enforcement Mechanism in Clustivo |
| :--- | :--- |
| **Zero K8s Secret / Kubeconfig Leakage** | Two-tier redaction: `scrub_platform_secrets` at capture/panic time + `SafetyGuard::redact_text_secrets` / `redact_yaml_secrets` / `redact_json_secrets` at SQLite write & export time. Explicitly redacts `Secret` `data`/`stringData`, `certificate-authority-data`, `client-certificate-data`, `client-key-data`, `Bearer`/`Basic` auth, JWTs, `k8s-aws-v1.*` tokens, PEM private keys, URL credentials, and OS home usernames. |
| **Zero Telemetry / Local-First** | 100% local storage (`clustivo.db` + `clustivo.log` + `state_dir/reports`). GitHub Issue button only opens a user-clicked browser URL with already-redacted text; zero background network calls. |
| **Private File Permissions (`SEC-19`)** | `state_dir` and `state_dir/reports` created `0o700` on Unix; `clustivo.log`, `diagnostics_state.json`, and exported report files created `0o600` on Unix; symlinks rejected before rotation, truncation, write, or OS file open. |
| **Read-Only Lock Compatibility** | All 5 diagnostic `CoreCommand`s are classified non-cluster-mutations so operators can inspect, export, and clear local app error logs while `global_read_only` or Production cluster locks are engaged. |
| **Windows No Console Flash & File Lock Safety** | `open_local_file_in_os` uses `clustivo_platform::process::std_command_no_window` (`CREATE_NO_WINDOW = 0x0800_0000`). Clear watermark in `diagnostics_state.json` guarantees cleared logs stay hidden even when Windows prevents truncating an open `clustivo.log` handle. |
| **Zero UI-Thread Blocking** | SQLite queries, file rotation/tailing, report writes, clipboard copies, and OS file/browser launches all run off the Rune UI thread (`spawn_blocking` / `PendingOsIo`). |

---

## Part 5 — Sharded Test & Verification Blueprint

Every test below avoids bare `std::thread::sleep` and finishes well under `30s`:

1. **L0 `clustivo-types` unit tests:** JSON serde round-trip for all 5 new `CoreCommand`s, 4 `CoreEvent`s, and `AppErrorLogEntry` defaults; verify `is_cluster_mutation() == false` for all 5 diagnostic commands.
2. **L0.5 `clustivo-platform` unit tests:**
   - SQLite v2 → v3 upgrade migration preserves existing tables (`saved_port_forwards`, `audit_log`, `timeline_events`, `config_snapshots`, `app_projects`) and creates `app_error_logs` + all 3 indexes.
   - Retention cap enforces `<= 2,000` rows on burst insert; 60 s burst collapse increments `occurrence_count` and preserves `first_seen_epoch_ms`.
   - `rotate_log_file_if_oversized` rotates > 5 MiB to `.1` and refuses symlinks; `try_open_log_file` enforces `0o600` on Unix.
   - Panic hook captures scrubbed panic payload/location without deadlocking under reentry.
3. **L2 `clustivo-core` unit & integration tests:**
   - Secret redaction adversarial corpus: kubeconfig YAML (`client-key-data`, `token`, `id-token`), K8s `kind: Secret` (`data`, `stringData`), EKS `k8s-aws-v1.*` token, JWT, `Bearer` header, PEM private key, URL credentials, and `/Users/alice` + `C:\Users\bob` paths → assert zero sensitive substrings survive in Markdown and JSON bundles or GitHub Issue URLs.
   - `RealCoreBackend` auto-records `CoreEvent::Error` into SQLite and skips `ErrorKind::Cancelled`; `ExportDiagnosticReport` creates `0o600` file and prunes beyond 30 reports; `ClearAppErrorLogs` clears DB + ring buffer + writes watermark.
   - `MockCoreBackend` returns seeded entries and honors filter/clear/export deterministically.
4. **L2.5 `clustivo-i18n` tests:** Existing parity tests automatically verify 100% EN/VI presence, non-emptiness, and `{placeholder}` match, plus unit tests for `format_utc_datetime_secs` / `format_utc_time_hms`.
5. **L3 `clustivo-gui` sharded headless tests:**
   - `--no-default-features` state test: burst collapse (`×N`), synthetic ID uniqueness, unread badge increment/reset, `:errors` / `:errlog` k9s alias routing, `ClearAppErrorLogs` watermark suppression.
   - Focused Rune headless layout audit (`error_logs_view_audit.rs`): renders `ActiveView::ErrorLogs` with burst-collapsed entry (`×3`), open Detail Modal, and expanded Raw Detail at both `1280x800` and narrow `960x620` across EN and VI with zero overflow elements; registers `"error_logs"` preview scene for `--screenshot error_logs`.
6. **Mandatory Workspace Verification Gates ([AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md)):**
   ```bash
   mise exec -- cargo fmt --all -- --check
   mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
   mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
   mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
   mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
   ```

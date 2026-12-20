//! Pure DTOs for Application Error Logs & Diagnostics across all Clustivo crates.

use serde::{Deserialize, Serialize};

use crate::error::ErrorKind;
use crate::identity::ClusterId;

/// Default maximum number of error log entries returned per query.
pub const DEFAULT_ERROR_LOG_LIMIT: usize = 500;

/// Severity level for an application diagnostic / error log record.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorSeverity {
    #[default]
    Info,
    Warn,
    Error,
    Panic,
}

impl AppErrorSeverity {
    /// Returns the canonical uppercase display tag for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Panic => "PANIC",
        }
    }

    /// Returns the lowercase storage/wire tag for this severity.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Panic => "panic",
        }
    }

    /// Parses a severity tag case-insensitively.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            "panic" | "fatal" => Some(Self::Panic),
            _ => None,
        }
    }

    /// Returns `true` for [`Self::Error`] and [`Self::Panic`].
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

impl AppErrorSource {
    /// Returns the canonical snake_case storage/wire tag for this subsystem.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::K8s => "k8s",
            Self::Helm => "helm",
            Self::Terminal => "terminal",
            Self::Platform => "platform",
            Self::Gui => "gui",
            Self::Updater => "updater",
            Self::Mcp => "mcp",
            Self::Ai => "ai",
            Self::Plugin => "plugin",
            Self::Tracing => "tracing",
            Self::Panic => "panic",
        }
    }

    /// Parses a source tag case-insensitively, defaulting to [`Self::Core`] on unknown values.
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Self::Core,
            "k8s" | "kubernetes" => Self::K8s,
            "helm" => Self::Helm,
            "terminal" => Self::Terminal,
            "platform" => Self::Platform,
            "gui" => Self::Gui,
            "updater" => Self::Updater,
            "mcp" => Self::Mcp,
            "ai" => Self::Ai,
            "plugin" => Self::Plugin,
            "tracing" => Self::Tracing,
            "panic" => Self::Panic,
            _ => Self::Core,
        }
    }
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

impl AppErrorLogOrigin {
    /// Returns the canonical snake_case storage/wire tag for this origin.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Database => "database",
            Self::LogFile => "log_file",
        }
    }

    /// Parses an origin tag case-insensitively, defaulting to [`Self::Database`].
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "live" => Self::Live,
            "log_file" | "logfile" => Self::LogFile,
            _ => Self::Database,
        }
    }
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

const fn default_occurrence_count() -> u32 {
    1
}

/// Query filter passed via `CoreCommand::ListAppErrorLogs` and `ExportDiagnosticReport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

impl Default for AppErrorLogFilter {
    fn default() -> Self {
        Self {
            min_severity: None,
            exact_severity: None,
            source: None,
            session: AppErrorSessionFilter::All,
            cluster_id: None,
            search_query: None,
            limit: DEFAULT_ERROR_LOG_LIMIT,
        }
    }
}

const fn default_error_log_limit() -> usize {
    DEFAULT_ERROR_LOG_LIMIT
}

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

impl DiagnosticBreadcrumbKind {
    /// Returns the short uppercase tag used in exported diagnostic reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lifecycle => "LIFECYCLE",
            Self::Nav => "NAV",
            Self::Action => "ACTION",
            Self::Command => "CMD",
            Self::Event => "EVENT",
        }
    }
}

/// Single sanitized user/runtime breadcrumb recorded in the global breadcrumb ring buffer.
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

impl DiagnosticExportFormat {
    /// Returns the file extension (without leading dot) for saved diagnostic bundles.
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_helpers() {
        assert!(AppErrorSeverity::Info < AppErrorSeverity::Warn);
        assert!(AppErrorSeverity::Warn < AppErrorSeverity::Error);
        assert!(AppErrorSeverity::Error < AppErrorSeverity::Panic);
        assert!(!AppErrorSeverity::Info.is_error_like());
        assert!(!AppErrorSeverity::Warn.is_error_like());
        assert!(AppErrorSeverity::Error.is_error_like());
        assert!(AppErrorSeverity::Panic.is_error_like());
        assert_eq!(AppErrorSeverity::Panic.as_str(), "PANIC");
        assert_eq!(
            AppErrorSeverity::parse_str("warning"),
            Some(AppErrorSeverity::Warn)
        );
    }

    #[test]
    fn entry_and_filter_serde_defaults_and_round_trip() {
        let minimal_entry_json = r#"{
            "id": 7,
            "timestamp_epoch_ms": 1750000000000,
            "severity": "error",
            "source": "k8s",
            "target": "clustivo_k8s::watch",
            "message": "forbidden listing pods"
        }"#;
        let entry: AppErrorLogEntry = serde_json::from_str(minimal_entry_json).unwrap();
        assert_eq!(entry.occurrence_count, 1);
        assert_eq!(entry.origin, AppErrorLogOrigin::Live);
        assert!(entry.span_trace.is_empty());
        assert_eq!(entry.cluster_id, None);

        let encoded = serde_json::to_string(&entry).unwrap();
        let decoded: AppErrorLogEntry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(entry, decoded);

        let default_filter = AppErrorLogFilter::default();
        assert_eq!(default_filter.limit, 500);
        assert_eq!(default_filter.session, AppErrorSessionFilter::All);

        let from_empty: AppErrorLogFilter = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, default_filter);
    }
}

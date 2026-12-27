//! Layer 1 embedded terminal (`alacritty_terminal` + `portable-pty` + remote stream bridge)
//! and Stern-style multi-pod `LogEngine`.

pub mod emulator;
pub mod logs;
pub mod manager;
pub mod pty;
pub mod remote;
pub mod transport;

pub use emulator::{
    DEFAULT_SCROLLBACK_LINES, KeyModifiers, TerminalCursorShape, TerminalGridSnapshot, TerminalKey,
    TerminalSelection, TerminalSession, encode_bracketed_paste, encode_key,
};
pub use logs::{
    AnsiSpan, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_LOG_LINES, JsonLogField, LogEngine,
    LogExportFormat, LogFilter, LogFilterMode, LogViewOptions, POD_COLOR_PALETTE,
    PrettyJsonLogLine, build_raw_lines_clipboard, color_index_for_pod, color_rgb,
    compute_log_density_buckets, detect_severity, looks_like_json, parse_ansi_spans,
    parse_relative_since_seconds, pretty_format_json_line, strip_and_parse_ansi,
};
pub use manager::{RemoteTerminalOptions, TerminalManager};
pub use pty::{
    EphemeralKubeconfigAuth, EphemeralKubeconfigExec, EphemeralKubeconfigGuard,
    EphemeralKubeconfigSpec, LocalPtyConfig, LocalPtyTransport, default_shell, hydrate_login_path,
    merge_env_for_pty, render_single_context_kubeconfig,
    render_single_context_kubeconfig_with_auth, sweep_stale_ephemeral_kubeconfigs,
};
pub use remote::RemoteStreamTransport;
pub use transport::{TerminalOutputSignal, TerminalTransport};

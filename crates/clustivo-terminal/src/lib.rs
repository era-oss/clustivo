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
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_LOG_LINES, LogEngine, LogExportFormat, LogFilter,
    LogFilterMode, LogViewOptions, POD_COLOR_PALETTE, color_index_for_pod, color_rgb,
    detect_severity, looks_like_json, parse_ansi_spans,
};
pub use manager::TerminalManager;
pub use pty::{LocalPtyConfig, LocalPtyTransport, default_shell};
pub use remote::RemoteStreamTransport;
pub use transport::TerminalTransport;

//! Layer 1 embedded terminal (`alacritty_terminal` + `portable-pty` + remote stream bridge)
//! and Stern-style multi-pod `LogEngine`.
//!
//! Track C fills in the full implementations behind these public API boundaries.

use clustivo_types::{
    AppError, LogLine, LogStreamId, TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot,
};

/// Active embedded terminal session coordinator.
#[derive(Debug, Default)]
pub struct TerminalManager;

impl TerminalManager {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub async fn open(
        &self,
        session_id: TerminalSessionId,
        _target: TerminalTarget,
        _size: TerminalSize,
    ) -> Result<VtGridSnapshot, AppError> {
        Err(AppError::unsupported(format!(
            "TerminalManager::open({}) pending Track C implementation",
            session_id.0
        )))
    }

    pub async fn write_input(
        &self,
        session_id: &TerminalSessionId,
        _data: &[u8],
    ) -> Result<(), AppError> {
        Err(AppError::not_found(format!(
            "terminal session `{}` not active",
            session_id.0
        )))
    }

    pub async fn resize(
        &self,
        session_id: &TerminalSessionId,
        _size: TerminalSize,
    ) -> Result<(), AppError> {
        Err(AppError::not_found(format!(
            "terminal session `{}` not active",
            session_id.0
        )))
    }

    pub async fn close(&self, _session_id: &TerminalSessionId) -> Result<(), AppError> {
        Ok(())
    }
}

/// Bounded multi-pod log ring buffer and SIMD/regex/fuzzy search engine.
#[derive(Debug, Default)]
pub struct LogEngine;

impl LogEngine {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    pub fn push_line(&self, _stream_id: &LogStreamId, _line: LogLine) {}

    #[must_use]
    pub fn search(&self, _stream_id: &LogStreamId, _query: &str) -> Vec<LogLine> {
        Vec::new()
    }
}

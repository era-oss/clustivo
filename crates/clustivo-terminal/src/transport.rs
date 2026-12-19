//! Unified transport trait connecting local PTYs or remote K8s exec/attach streams
//! to a [`crate::emulator::TerminalSession`].

use clustivo_types::{AppError, TerminalSize};

/// Bidirectional terminal I/O backend abstraction shared by local PTY and remote streams.
pub trait TerminalTransport: Send + Sync {
    /// Writes raw input bytes to the remote process or PTY master.
    fn write_bytes(&self, data: &[u8]) -> Result<(), AppError>;

    /// Propagates a viewport resize event to the underlying PTY or remote stream.
    fn resize(&self, size: TerminalSize) -> Result<(), AppError>;

    /// Terminates the transport cleanly without leaking child processes or background tasks.
    fn close(&self) -> Result<(), AppError>;

    /// Returns `true` once the transport has closed or exited.
    fn is_closed(&self) -> bool;
}

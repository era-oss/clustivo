//! Unified transport trait connecting local PTYs or remote K8s exec/attach streams
//! to a [`crate::emulator::TerminalSession`], plus a coalescing output notification signal.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clustivo_types::{AppError, TerminalSize};
use tokio::sync::Notify;

/// Coalescing output-ready notification shared between a terminal transport reader and its
/// frame consumer (`CONC-19`).
///
/// Unlike a bounded `mpsc::Sender<Vec<u8>>` with `try_send`, this primitive never drops the
/// final frame of a heavy output burst under backpressure and avoids per-chunk heap copies.
#[derive(Debug, Default)]
pub struct TerminalOutputSignal {
    dirty: AtomicBool,
    closed: AtomicBool,
    notify: Notify,
}

impl TerminalOutputSignal {
    /// Creates a new shared coalescing output signal.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Marks the terminal grid dirty and wakes a waiting consumer.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    /// Marks the underlying transport closed (EOF/exit) and wakes all waiting consumers.
    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Atomically consumes and returns the dirty flag.
    #[must_use]
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Returns `true` once the transport has reached EOF or closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Waits until either new output is available (`true`) or the transport has closed
    /// with no remaining unconsumed output (`false`).
    ///
    /// Registers the waiter before re-checking `dirty` and `closed` so wakeups are never lost.
    pub async fn wait_dirty(&self) -> bool {
        loop {
            if self.dirty.swap(false, Ordering::AcqRel) {
                return true;
            }
            if self.closed.load(Ordering::Acquire) {
                return self.dirty.swap(false, Ordering::AcqRel);
            }
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();
            if self.dirty.swap(false, Ordering::AcqRel) {
                return true;
            }
            if self.closed.load(Ordering::Acquire) {
                return self.dirty.swap(false, Ordering::AcqRel);
            }
            notified.await;
        }
    }
}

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

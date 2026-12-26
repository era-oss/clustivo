//! Remote async stream transport adapter bridging Kubernetes pod `exec`/`attach` or
//! node debug shell byte streams + resize channel into a [`TerminalSession`].

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::emulator::TerminalSession;
use crate::transport::{TerminalOutputSignal, TerminalTransport};

const REMOTE_CHANNEL_CAPACITY: usize = 256;
const REMOTE_MAX_COALESCED_WRITES: usize = 16;

/// Small-buffer write payload avoiding heap allocation for interactive keystrokes and DSR replies.
enum RemoteWriteChunk {
    Inline { len: u8, buf: [u8; 32] },
    Heap(Vec<u8>),
}

impl RemoteWriteChunk {
    fn from_slice(data: &[u8]) -> Self {
        if data.len() <= 32 {
            let mut buf = [0u8; 32];
            buf[..data.len()].copy_from_slice(data);
            Self::Inline {
                len: data.len() as u8,
                buf,
            }
        } else {
            Self::Heap(data.to_vec())
        }
    }

    fn from_vec(data: Vec<u8>) -> Self {
        Self::Heap(data)
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

type CleanupCallback = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

fn run_cleanup_once(slot: &CleanupCallback) {
    let cb = slot.lock().ok().and_then(|mut guard| guard.take());
    if let Some(callback) = cb {
        callback();
    }
}

/// Races a future against a [`CancellationToken`] without requiring `tokio/macros`.
async fn race_cancel<F: Future>(cancel: &CancellationToken, fut: F) -> Option<F::Output> {
    let mut cancelled = pin!(cancel.cancelled());
    let mut fut = pin!(fut);
    poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Adapter bridging arbitrary async byte streams (`AsyncRead` + `AsyncWrite`) and a resize
/// channel into a thread-safe [`TerminalSession`].
pub struct RemoteStreamTransport {
    input_tx: Arc<Mutex<Option<mpsc::Sender<RemoteWriteChunk>>>>,
    resize_tx: Mutex<Option<mpsc::Sender<TerminalSize>>>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
    output_signal: Option<Arc<TerminalOutputSignal>>,
    on_close: CleanupCallback,
}

impl std::fmt::Debug for RemoteStreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteStreamTransport")
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl RemoteStreamTransport {
    /// Spawns background pump tasks bridging `reader`/`writer`/`resize_tx` with `session`.
    ///
    /// Any bytes received on `reader` are parsed immediately by `session` and optionally
    /// forwarded to `output_tx` so UI layers can schedule coalesced repaints.
    #[must_use]
    pub fn spawn<R, W>(
        reader: R,
        writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        cancel: CancellationToken,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_internal(
            reader, writer, resize_tx, session, output_tx, None, cancel, None,
        )
    }

    /// Spawns background pump tasks with an optional `on_close` cleanup callback (e.g., to
    /// abort an underlying `AttachedProcess` and resize task on close/EOF) (`CONC-05`).
    #[must_use]
    pub fn spawn_with_cleanup<R, W>(
        reader: R,
        writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        cancel: CancellationToken,
        on_close: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_internal(
            reader, writer, resize_tx, session, output_tx, None, cancel, on_close,
        )
    }

    /// Spawns background pump tasks notifying a coalescing [`TerminalOutputSignal`] (`CONC-19`)
    /// and running an optional `on_close` cleanup callback on close/EOF (`CONC-05`).
    #[must_use]
    pub fn spawn_with_notify<R, W>(
        reader: R,
        writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        session: TerminalSession,
        output_signal: Arc<TerminalOutputSignal>,
        cancel: CancellationToken,
        on_close: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_internal(
            reader,
            writer,
            resize_tx,
            session,
            None,
            Some(output_signal),
            cancel,
            on_close,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_internal<R, W>(
        mut reader: R,
        mut writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        output_signal: Option<Arc<TerminalOutputSignal>>,
        cancel: CancellationToken,
        on_close: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (input_tx, mut input_rx) = mpsc::channel::<RemoteWriteChunk>(REMOTE_CHANNEL_CAPACITY);
        let input_tx_slot = Arc::new(Mutex::new(Some(input_tx)));
        let closed = Arc::new(AtomicBool::new(false));
        let on_close_arc: CleanupCallback = Arc::new(Mutex::new(on_close));

        let read_closed = Arc::clone(&closed);
        let read_cancel = cancel.clone();
        let read_signal = output_signal.clone();
        let read_cleanup = Arc::clone(&on_close_arc);
        let read_input_tx = Arc::clone(&input_tx_slot);
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let mut missed_tx_notify = false;
            while let Some(res) = race_cancel(&read_cancel, reader.read(&mut buf)).await {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        session.process_bytes(chunk);
                        forward_remote_pty_writes(&session, &read_input_tx);
                        if let Some(sig) = &read_signal {
                            sig.mark_dirty();
                        }
                        if let Some(tx) = &output_tx {
                            if tx.capacity() == 0 {
                                missed_tx_notify = true;
                                tracing::trace!(
                                    "remote output channel full; skipping allocation and coalescing notification"
                                );
                            } else {
                                match tx.try_send(chunk.to_vec()) {
                                    Ok(()) => missed_tx_notify = false,
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        missed_tx_notify = true;
                                        tracing::trace!(
                                            "remote output channel full; coalescing notification"
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        missed_tx_notify = false;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "remote terminal reader closed");
                        break;
                    }
                }
            }
            if missed_tx_notify
                && !read_cancel.is_cancelled()
                && let Some(tx) = &output_tx
            {
                drop(race_cancel(&read_cancel, tx.send(Vec::new())).await);
            }
            read_closed.store(true, Ordering::Release);
            read_cancel.cancel();
            if let Some(sig) = &read_signal {
                sig.mark_closed();
            }
            run_cleanup_once(&read_cleanup);
        });

        let write_closed = Arc::clone(&closed);
        let write_cancel = cancel.clone();
        let write_signal = output_signal.clone();
        let write_cleanup = Arc::clone(&on_close_arc);
        tokio::spawn(async move {
            while let Some(Some(data)) = race_cancel(&write_cancel, input_rx.recv()).await {
                match race_cancel(&write_cancel, writer.write_all(data.as_bytes())).await {
                    Some(Ok(())) => {}
                    Some(Err(err)) => {
                        tracing::debug!(error = %err, "remote terminal writer error");
                        write_cancel.cancel();
                        break;
                    }
                    None => break,
                }
                let mut batched = 1usize;
                let mut failed = false;
                while batched < REMOTE_MAX_COALESCED_WRITES
                    && !write_cancel.is_cancelled()
                    && let Ok(next) = input_rx.try_recv()
                {
                    match race_cancel(&write_cancel, writer.write_all(next.as_bytes())).await {
                        Some(Ok(())) => batched += 1,
                        Some(Err(err)) => {
                            tracing::debug!(error = %err, "remote terminal writer error");
                            write_cancel.cancel();
                            failed = true;
                            break;
                        }
                        None => {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    break;
                }
                match race_cancel(&write_cancel, writer.flush()).await {
                    Some(Ok(())) => {}
                    Some(Err(err)) => {
                        tracing::debug!(error = %err, "remote terminal flush error");
                        write_cancel.cancel();
                        break;
                    }
                    None => break,
                }
            }
            if !write_cancel.is_cancelled()
                && let Some(Err(err)) = race_cancel(&write_cancel, writer.shutdown()).await
            {
                tracing::debug!(error = %err, "remote terminal writer shutdown failed");
            }
            write_closed.store(true, Ordering::Release);
            write_cancel.cancel();
            if let Some(sig) = &write_signal {
                sig.mark_closed();
            }
            run_cleanup_once(&write_cleanup);
        });

        Self {
            input_tx: input_tx_slot,
            resize_tx: Mutex::new(Some(resize_tx)),
            cancel,
            closed,
            output_signal,
            on_close: on_close_arc,
        }
    }
}

impl TerminalTransport for RemoteStreamTransport {
    fn write_bytes(&self, data: &[u8]) -> Result<(), AppError> {
        if self.is_closed() {
            return Err(AppError::new(
                ErrorKind::Terminal,
                "remote terminal stream is closed",
            ));
        }
        let sender = {
            let guard = self.input_tx.lock().map_err(|_| {
                AppError::new(ErrorKind::Terminal, "remote terminal input mutex poisoned")
            })?;
            guard.clone().ok_or_else(|| {
                AppError::new(ErrorKind::Terminal, "remote terminal stream is closed")
            })?
        };
        sender
            .try_send(RemoteWriteChunk::from_slice(data))
            .map_err(|err| {
                AppError::new(
                    ErrorKind::Terminal,
                    format!("remote terminal input channel failed: {err}"),
                )
            })
    }

    fn resize(&self, size: TerminalSize) -> Result<(), AppError> {
        if self.is_closed() {
            return Ok(());
        }
        let sender = self.resize_tx.lock().ok().and_then(|guard| guard.clone());
        if let Some(tx) = sender
            && let Err(err) = tx.try_send(size)
        {
            tracing::trace!(error = %err, "remote terminal resize notification dropped");
        }
        Ok(())
    }

    fn close(&self) -> Result<(), AppError> {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        if let Ok(mut guard) = self.input_tx.lock() {
            drop(guard.take());
        }
        if let Ok(mut guard) = self.resize_tx.lock() {
            drop(guard.take());
        }
        if let Some(sig) = &self.output_signal {
            sig.mark_closed();
        }
        run_cleanup_once(&self.on_close);
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }
}

impl Drop for RemoteStreamTransport {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::debug!(error = %err, "RemoteStreamTransport drop close failed");
        }
    }
}

fn forward_remote_pty_writes(
    session: &TerminalSession,
    input_tx: &Mutex<Option<mpsc::Sender<RemoteWriteChunk>>>,
) {
    let replies = session.drain_pty_writes();
    if replies.is_empty() {
        return;
    }
    let sender = input_tx.lock().ok().and_then(|guard| guard.clone());
    let Some(tx) = sender else {
        return;
    };
    for reply in replies {
        match tx.try_send(RemoteWriteChunk::from_vec(reply)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::trace!("remote terminal input channel full; dropping emulator reply");
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
}

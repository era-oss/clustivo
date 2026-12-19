//! Remote async stream transport adapter bridging Kubernetes pod `exec`/`attach` or
//! node debug shell byte streams + resize channel into a [`TerminalSession`].

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::emulator::TerminalSession;
use crate::transport::TerminalTransport;

const REMOTE_CHANNEL_CAPACITY: usize = 256;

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
    input_tx: mpsc::Sender<Vec<u8>>,
    resize_tx: mpsc::Sender<TerminalSize>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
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
        mut reader: R,
        mut writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        cancel: CancellationToken,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(REMOTE_CHANNEL_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));

        let read_closed = Arc::clone(&closed);
        let read_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            while let Some(res) = race_cancel(&read_cancel, reader.read(&mut buf)).await {
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        session.process_bytes(chunk);
                        if let Some(tx) = &output_tx
                            && let Err(err) = tx.try_send(chunk.to_vec())
                        {
                            tracing::trace!(error = %err, "remote output notification dropped");
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "remote terminal reader closed");
                        break;
                    }
                }
            }
            read_closed.store(true, Ordering::Release);
            read_cancel.cancel();
        });

        let write_closed = Arc::clone(&closed);
        let write_cancel = cancel.clone();
        tokio::spawn(async move {
            while let Some(Some(data)) = race_cancel(&write_cancel, input_rx.recv()).await {
                if let Err(err) = writer.write_all(&data).await {
                    tracing::debug!(error = %err, "remote terminal writer error");
                    break;
                }
                if let Err(err) = writer.flush().await {
                    tracing::debug!(error = %err, "remote terminal flush error");
                    break;
                }
            }
            if let Err(err) = writer.shutdown().await {
                tracing::debug!(error = %err, "remote terminal writer shutdown failed");
            }
            write_closed.store(true, Ordering::Release);
        });

        Self {
            input_tx,
            resize_tx,
            cancel,
            closed,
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
        self.input_tx.try_send(data.to_vec()).map_err(|err| {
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
        if let Err(err) = self.resize_tx.try_send(size) {
            tracing::trace!(error = %err, "remote terminal resize notification dropped");
        }
        Ok(())
    }

    fn close(&self) -> Result<(), AppError> {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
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

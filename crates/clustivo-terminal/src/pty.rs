//! Local OS PTY backend via `portable-pty 0.9.0`.
//!
//! Spawns a context-scoped user shell with injected `KUBECONFIG` / `CLUSTIVO_CONTEXT` /
//! `CLUSTIVO_NAMESPACE` environment variables, handles cross-platform resize, and performs
//! clean termination to avoid orphaned ConPTY / `conhost.exe` processes on Windows.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::emulator::TerminalSession;
use crate::transport::TerminalTransport;

/// Launch configuration for a local context-scoped PTY shell.
#[derive(Clone, Debug, Default)]
pub struct LocalPtyConfig {
    pub shell: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub size: TerminalSize,
    pub kubeconfig_path: Option<PathBuf>,
    pub context_name: Option<String>,
    pub namespace: Option<String>,
    pub env: BTreeMap<String, String>,
}

/// Resolves the default interactive shell executable for the current host OS.
#[must_use]
pub fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_owned())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned())
    }
}

/// Local PTY transport backed by `portable-pty`.
pub struct LocalPtyTransport {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Option<Box<dyn Child + Send + Sync>>>>,
    closed: Arc<AtomicBool>,
    /// Optional ephemeral kubeconfig file cleaned up automatically on close/drop.
    ephemeral_kubeconfig: Option<PathBuf>,
}

impl std::fmt::Debug for LocalPtyTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPtyTransport")
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl LocalPtyTransport {
    /// Spawns a local PTY process and pipes its output into `session` and an optional `output_tx`
    /// notification channel (carrying raw output chunks as they arrive).
    pub fn spawn(
        config: &LocalPtyConfig,
        session: TerminalSession,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<Self, AppError> {
        let pty_system = native_pty_system();
        let pty_size = to_pty_size(config.size);
        let pair = pty_system.openpty(pty_size).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("failed to open PTY: {err}"))
        })?;

        let shell_bin = config.shell.clone().unwrap_or_else(default_shell);
        let mut cmd = CommandBuilder::new(&shell_bin);
        for arg in &config.args {
            cmd.arg(arg);
        }
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }

        // Standard terminal environment.
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");

        if let Some(kubeconfig) = &config.kubeconfig_path {
            cmd.env("KUBECONFIG", kubeconfig);
        }
        if let Some(ctx) = &config.context_name {
            cmd.env("CLUSTIVO_CONTEXT", ctx);
        }
        if let Some(ns) = &config.namespace {
            cmd.env("CLUSTIVO_NAMESPACE", ns);
        }
        for (k, v) in &config.env {
            cmd.env(k, v);
        }

        let child = pair.slave.spawn_command(cmd).map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to spawn shell `{shell_bin}` in PTY: {err}"),
            )
        })?;
        // Drop slave end in parent so EOF propagates cleanly on child exit.
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to clone PTY reader: {err}"),
            )
        })?;
        let writer = pair.master.take_writer().map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("failed to acquire PTY writer: {err}"),
            )
        })?;

        let closed = Arc::new(AtomicBool::new(false));
        let closed_reader = Arc::clone(&closed);
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let child_reader = Arc::clone(&child_arc);

        std::thread::Builder::new()
            .name("clustivo-pty-reader".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            session.process_bytes(chunk);
                            if let Some(tx) = &output_tx
                                && let Err(err) = tx.try_send(chunk.to_vec())
                            {
                                tracing::trace!(error = %err, "PTY output notification dropped");
                            }
                        }
                        Err(err) => {
                            // Windows ConPTY raises ERROR_BROKEN_PIPE / EIO on normal child exit.
                            if err.kind() != std::io::ErrorKind::Interrupted {
                                tracing::debug!(error = %err, "PTY reader ended");
                                break;
                            }
                        }
                    }
                }
                closed_reader.store(true, Ordering::Release);
                if let Ok(mut guard) = child_reader.lock()
                    && let Some(mut c) = guard.take()
                    && let Err(err) = c.wait()
                {
                    tracing::debug!(error = %err, "PTY child wait failed");
                }
            })
            .map_err(|err| {
                AppError::new(
                    ErrorKind::Terminal,
                    format!("failed to spawn PTY reader thread: {err}"),
                )
            })?;

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            master: Arc::new(Mutex::new(pair.master)),
            child: child_arc,
            closed,
            ephemeral_kubeconfig: None,
        })
    }

    /// Registers an isolated temporary kubeconfig file to be deleted when the session closes.
    pub fn set_ephemeral_kubeconfig(&mut self, path: PathBuf) {
        self.ephemeral_kubeconfig = Some(path);
    }

    /// Attempts to wait cleanly for the child process to exit (returns exit code if exited).
    pub fn try_wait(&self) -> Option<u32> {
        let mut guard = self.child.lock().ok()?;
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.closed.store(true, Ordering::Release);
                Some(status.exit_code())
            }
            _ => None,
        }
    }
}

impl TerminalTransport for LocalPtyTransport {
    fn write_bytes(&self, data: &[u8]) -> Result<(), AppError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(AppError::new(ErrorKind::Terminal, "PTY session is closed"));
        }
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY writer mutex poisoned"))?;
        writer.write_all(data).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY write failed: {err}"))
        })?;
        writer.flush().map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY flush failed: {err}"))
        })?;
        Ok(())
    }

    fn resize(&self, size: TerminalSize) -> Result<(), AppError> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let master = self
            .master
            .lock()
            .map_err(|_| AppError::new(ErrorKind::Terminal, "PTY master mutex poisoned"))?;
        master.resize(to_pty_size(size)).map_err(|err| {
            AppError::new(ErrorKind::Terminal, format!("PTY resize failed: {err}"))
        })?;
        Ok(())
    }

    fn close(&self) -> Result<(), AppError> {
        let already_closed = self.closed.swap(true, Ordering::AcqRel);
        if !already_closed
            && let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            if let Err(err) = child.kill() {
                tracing::debug!(error = %err, "PTY child kill failed during close");
            }
            if let Err(err) = child.wait() {
                tracing::debug!(error = %err, "PTY child wait failed during close");
            }
        }
        if let Some(path) = &self.ephemeral_kubeconfig
            && let Err(err) = std::fs::remove_file(path)
        {
            tracing::debug!(error = %err, path = %path.display(), "ephemeral kubeconfig cleanup failed");
        }
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for LocalPtyTransport {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::debug!(error = %err, "LocalPtyTransport drop close failed");
        }
    }
}

fn to_pty_size(size: TerminalSize) -> PtySize {
    PtySize {
        rows: size.rows.max(1),
        cols: size.cols.max(1),
        pixel_width: 0,
        pixel_height: 0,
    }
}

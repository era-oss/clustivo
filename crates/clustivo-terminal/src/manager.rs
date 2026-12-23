//! Coordinator managing active local PTY and remote stream terminal sessions.

use std::sync::Arc;

use clustivo_types::{
    AppError, ErrorKind, TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot,
};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::emulator::{KeyModifiers, TerminalGridSnapshot, TerminalKey, TerminalSession};
use crate::pty::{
    EphemeralKubeconfigAuth, EphemeralKubeconfigGuard, EphemeralKubeconfigSpec, LocalPtyConfig,
    LocalPtyTransport,
};
use crate::remote::RemoteStreamTransport;
use crate::transport::{TerminalOutputSignal, TerminalTransport};

/// Options for opening a remote stream terminal session with coalescing output signaling
/// and teardown cleanup hooks (`CONC-05`, `CONC-19`).
pub struct RemoteTerminalOptions {
    pub resize_tx: mpsc::Sender<TerminalSize>,
    pub output_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub output_signal: Option<Arc<TerminalOutputSignal>>,
    pub cancel: CancellationToken,
    pub on_close: Option<Box<dyn FnOnce() + Send>>,
}

impl std::fmt::Debug for RemoteTerminalOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteTerminalOptions")
            .field("has_output_tx", &self.output_tx.is_some())
            .field("has_output_signal", &self.output_signal.is_some())
            .field("has_on_close", &self.on_close.is_some())
            .finish()
    }
}

struct ManagedSession {
    emulator: TerminalSession,
    transport: Arc<dyn TerminalTransport>,
}

fn close_replaced_session(prev: Option<ManagedSession>) {
    let Some(session) = prev else {
        return;
    };
    let transport = session.transport;
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(move || {
            if let Err(err) = transport.close() {
                tracing::debug!(error = %err, "closing replaced terminal session failed");
            }
        }));
    } else {
        drop(
            std::thread::Builder::new()
                .name("clustivo-pty-close".to_owned())
                .spawn(move || {
                    if let Err(err) = transport.close() {
                        tracing::debug!(error = %err, "closing replaced terminal session failed");
                    }
                }),
        );
    }
}

/// Active embedded terminal session coordinator.
#[derive(Default)]
pub struct TerminalManager {
    sessions: DashMap<TerminalSessionId, ManagedSession>,
}

impl std::fmt::Debug for TerminalManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalManager")
            .field("active_count", &self.sessions.len())
            .finish()
    }
}

impl TerminalManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
        }
    }

    /// Opens a terminal session for the requested target.
    ///
    /// - `LocalContextShell` spawns a local OS PTY via `spawn_blocking` (`CONC-01`).
    /// - Remote targets (`PodExec`, `PodAttach`, `NodeDebugShell`) require byte streams
    ///   from `clustivo-k8s` via [`Self::open_remote`] or [`Self::open_remote_with_options`].
    pub async fn open(
        &self,
        session_id: TerminalSessionId,
        target: TerminalTarget,
        size: TerminalSize,
    ) -> Result<VtGridSnapshot, AppError> {
        match target {
            TerminalTarget::LocalContextShell {
                cluster_id,
                namespace,
                shell,
            } => {
                let config = LocalPtyConfig {
                    shell,
                    size,
                    context_name: Some(cluster_id.0),
                    namespace,
                    ..LocalPtyConfig::default()
                };
                self.open_local_async(session_id, config, None).await
            }
            TerminalTarget::AiAgentShell {
                cluster_id,
                namespace,
                agent_id,
                ..
            } => {
                let mut env = std::collections::BTreeMap::new();
                env.insert("CLUSTIVO_AI_READ_ONLY".to_owned(), "1".to_owned());
                env.insert("CLUSTIVO_AI_AGENT".to_owned(), agent_id);
                let config = LocalPtyConfig {
                    size,
                    context_name: Some(cluster_id.0),
                    namespace,
                    env,
                    ..LocalPtyConfig::default()
                };
                self.open_local_async(session_id, config, None).await
            }
            TerminalTarget::PodExec { .. }
            | TerminalTarget::PodAttach { .. }
            | TerminalTarget::NodeDebugShell { .. } => Err(AppError::unsupported(format!(
                "terminal session `{}` requires a remote stream via TerminalManager::open_remote",
                session_id.0
            ))),
        }
    }

    /// Opens a local PTY session with explicit configuration and optional output notification channel.
    ///
    /// Any displaced session with the same `session_id` is closed asynchronously off the caller's
    /// thread rather than dropped inline (`CONC-01`).
    pub fn open_local(
        &self,
        session_id: TerminalSessionId,
        config: LocalPtyConfig,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        let emulator = TerminalSession::new(config.size);
        let transport = LocalPtyTransport::spawn(&config, emulator.clone(), output_tx)?;
        let snapshot = emulator.vt_snapshot();
        let prev = self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        close_replaced_session(prev);
        Ok(snapshot)
    }

    /// Asynchronously opens a local PTY session via `tokio::task::spawn_blocking` so `openpty`
    /// and shell process spawn never block Tokio worker threads (`CONC-01`).
    pub async fn open_local_async(
        &self,
        session_id: TerminalSessionId,
        config: LocalPtyConfig,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        let emulator = TerminalSession::new(config.size);
        let emu_clone = emulator.clone();
        let transport = tokio::task::spawn_blocking(move || {
            LocalPtyTransport::spawn(&config, emu_clone, output_tx)
        })
        .await
        .map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("local PTY spawn task failed: {err}"),
            )
        })??;
        let snapshot = emulator.vt_snapshot();
        let prev = self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        close_replaced_session(prev);
        Ok(snapshot)
    }

    /// Asynchronously opens a local PTY session via `spawn_blocking` using a coalescing
    /// [`TerminalOutputSignal`] so heavy output bursts never drop the final frame (`CONC-01`, `CONC-19`).
    pub async fn open_local_with_notify(
        &self,
        session_id: TerminalSessionId,
        config: LocalPtyConfig,
        output_signal: Arc<TerminalOutputSignal>,
    ) -> Result<VtGridSnapshot, AppError> {
        let emulator = TerminalSession::new(config.size);
        let emu_clone = emulator.clone();
        let transport = tokio::task::spawn_blocking(move || {
            LocalPtyTransport::spawn_with_signal(&config, emu_clone, output_signal)
        })
        .await
        .map_err(|err| {
            AppError::new(
                ErrorKind::Terminal,
                format!("local PTY spawn task failed: {err}"),
            )
        })??;
        let snapshot = emulator.vt_snapshot();
        let prev = self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        close_replaced_session(prev);
        Ok(snapshot)
    }

    /// Opens a local PTY session backed by a freshly generated RAII [`EphemeralKubeconfigGuard`]
    /// locked to the specified single cluster context (`F-08.3`).
    pub fn open_local_scoped(
        &self,
        session_id: TerminalSessionId,
        config: LocalPtyConfig,
        kubeconfig_spec: &EphemeralKubeconfigSpec,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        self.open_local_scoped_with_auth(
            session_id,
            config,
            kubeconfig_spec,
            &EphemeralKubeconfigAuth::default(),
            output_tx,
        )
    }

    /// Opens a local PTY session backed by a freshly generated RAII [`EphemeralKubeconfigGuard`]
    /// with full authentication metadata (`exec` plugin, certs, token, TLS flags) (`F-08.3`, T1-07).
    pub fn open_local_scoped_with_auth(
        &self,
        session_id: TerminalSessionId,
        mut config: LocalPtyConfig,
        kubeconfig_spec: &EphemeralKubeconfigSpec,
        auth: &EphemeralKubeconfigAuth,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        let guard = Arc::new(EphemeralKubeconfigGuard::for_context_with_auth(
            kubeconfig_spec,
            auth,
        )?);
        config.ephemeral_kubeconfig = Some(guard);
        if config.context_name.is_none() {
            config.context_name = Some(kubeconfig_spec.context_name.clone());
        }
        if config.namespace.is_none() {
            config.namespace = kubeconfig_spec.namespace.clone();
        }
        self.open_local(session_id, config, output_tx)
    }

    /// Opens a remote stream session (for K8s pod `exec`, `attach`, or node debug shell).
    pub fn open_remote<R, W>(
        &self,
        session_id: TerminalSessionId,
        size: TerminalSize,
        reader: R,
        writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
        cancel: CancellationToken,
    ) -> VtGridSnapshot
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        self.open_remote_with_options(
            session_id,
            size,
            reader,
            writer,
            RemoteTerminalOptions {
                resize_tx,
                output_tx,
                output_signal: None,
                cancel,
                on_close: None,
            },
        )
    }

    /// Opens a remote stream session with a coalescing [`TerminalOutputSignal`] (`CONC-19`).
    pub fn open_remote_with_notify<R, W>(
        &self,
        session_id: TerminalSessionId,
        size: TerminalSize,
        reader: R,
        writer: W,
        resize_tx: mpsc::Sender<TerminalSize>,
        output_signal: Arc<TerminalOutputSignal>,
        cancel: CancellationToken,
    ) -> VtGridSnapshot
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        self.open_remote_with_options(
            session_id,
            size,
            reader,
            writer,
            RemoteTerminalOptions {
                resize_tx,
                output_tx: None,
                output_signal: Some(output_signal),
                cancel,
                on_close: None,
            },
        )
    }

    /// Opens a remote stream session with full [`RemoteTerminalOptions`] (coalescing signal +
    /// teardown cleanup callback) (`CONC-05`, `CONC-19`).
    pub fn open_remote_with_options<R, W>(
        &self,
        session_id: TerminalSessionId,
        size: TerminalSize,
        reader: R,
        writer: W,
        options: RemoteTerminalOptions,
    ) -> VtGridSnapshot
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let emulator = TerminalSession::new(size);
        let transport = RemoteStreamTransport::spawn_internal(
            reader,
            writer,
            options.resize_tx,
            emulator.clone(),
            options.output_tx,
            options.output_signal,
            options.cancel,
            options.on_close,
        );
        let snapshot = emulator.vt_snapshot();
        let prev = self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        close_replaced_session(prev);
        snapshot
    }

    /// Writes raw bytes to an active session's transport.
    ///
    /// Drops the `DashMap` shard read lock BEFORE invoking the transport (`CONC-01`).
    pub async fn write_input(
        &self,
        session_id: &TerminalSessionId,
        data: &[u8],
    ) -> Result<(), AppError> {
        let transport = {
            let entry = self.sessions.get(session_id).ok_or_else(|| {
                AppError::not_found(format!("terminal session `{}` not active", session_id.0))
            })?;
            Arc::clone(&entry.transport)
        };
        transport.write_bytes(data)
    }

    /// Encodes a logical key chord according to the session's VT mode and sends it.
    ///
    /// Drops the `DashMap` shard read lock BEFORE invoking the transport (`CONC-01`).
    pub fn write_key(
        &self,
        session_id: &TerminalSessionId,
        key: TerminalKey,
        mods: KeyModifiers,
    ) -> Result<(), AppError> {
        let (encoded, transport) = {
            let entry = self.sessions.get(session_id).ok_or_else(|| {
                AppError::not_found(format!("terminal session `{}` not active", session_id.0))
            })?;
            (
                entry.emulator.encode_key(key, mods),
                Arc::clone(&entry.transport),
            )
        };
        transport.write_bytes(&encoded)
    }

    /// Encodes pasted text (honoring bracketed-paste mode) and sends it.
    ///
    /// Drops the `DashMap` shard read lock BEFORE invoking the transport (`CONC-01`).
    pub fn write_paste(&self, session_id: &TerminalSessionId, text: &str) -> Result<(), AppError> {
        let (encoded, transport) = {
            let entry = self.sessions.get(session_id).ok_or_else(|| {
                AppError::not_found(format!("terminal session `{}` not active", session_id.0))
            })?;
            (
                entry.emulator.encode_paste(text),
                Arc::clone(&entry.transport),
            )
        };
        transport.write_bytes(&encoded)
    }

    /// Resizes both the emulator grid and the underlying transport via `spawn_blocking` (`CONC-01`).
    pub async fn resize(
        &self,
        session_id: &TerminalSessionId,
        size: TerminalSize,
    ) -> Result<(), AppError> {
        let transport = {
            let entry = self.sessions.get(session_id).ok_or_else(|| {
                AppError::not_found(format!("terminal session `{}` not active", session_id.0))
            })?;
            entry.emulator.resize(size);
            Arc::clone(&entry.transport)
        };
        tokio::task::spawn_blocking(move || transport.resize(size))
            .await
            .map_err(|err| {
                AppError::new(
                    ErrorKind::Terminal,
                    format!("terminal resize task failed: {err}"),
                )
            })?
    }

    /// Returns the compact [`VtGridSnapshot`] for an active session.
    #[must_use]
    pub fn snapshot(&self, session_id: &TerminalSessionId) -> Option<VtGridSnapshot> {
        self.sessions
            .get(session_id)
            .map(|entry| entry.emulator.vt_snapshot())
    }

    /// Returns the rich [`TerminalGridSnapshot`] for an active session.
    #[must_use]
    pub fn rich_snapshot(&self, session_id: &TerminalSessionId) -> Option<TerminalGridSnapshot> {
        self.sessions
            .get(session_id)
            .map(|entry| entry.emulator.snapshot())
    }

    /// Returns the list of currently registered session IDs.
    #[must_use]
    pub fn active_sessions(&self) -> Vec<TerminalSessionId> {
        self.sessions.iter().map(|e| e.key().clone()).collect()
    }

    /// Closes and removes a terminal session via `spawn_blocking` (`CONC-01`).
    pub async fn close(&self, session_id: &TerminalSessionId) -> Result<(), AppError> {
        if let Some((_, session)) = self.sessions.remove(session_id) {
            let transport = session.transport;
            tokio::task::spawn_blocking(move || transport.close())
                .await
                .map_err(|err| {
                    AppError::new(
                        ErrorKind::Terminal,
                        format!("terminal close task failed: {err}"),
                    )
                })??;
        }
        Ok(())
    }

    /// Closes and removes all active terminal sessions via `spawn_blocking` for graceful shutdown
    /// (`CONC-01`, `CONC-06`).
    pub async fn close_all(&self) -> Result<(), AppError> {
        let ids = self.active_sessions();
        let mut handles = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some((_, session)) = self.sessions.remove(&id) {
                let transport = session.transport;
                handles.push(tokio::task::spawn_blocking(move || transport.close()));
            }
        }
        let mut first_err: Option<AppError> = None;
        for handle in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(AppError::new(
                            ErrorKind::Terminal,
                            format!("terminal close_all task failed: {err}"),
                        ));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

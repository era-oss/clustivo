//! Coordinator managing active local PTY and remote stream terminal sessions.

use std::sync::Arc;

use clustivo_types::{AppError, TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot};
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::emulator::{KeyModifiers, TerminalGridSnapshot, TerminalKey, TerminalSession};
use crate::pty::{
    EphemeralKubeconfigGuard, EphemeralKubeconfigSpec, LocalPtyConfig, LocalPtyTransport,
};
use crate::remote::RemoteStreamTransport;
use crate::transport::TerminalTransport;

struct ManagedSession {
    emulator: TerminalSession,
    transport: Arc<dyn TerminalTransport>,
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
    /// - `LocalContextShell` spawns a local OS PTY immediately via `portable-pty`.
    /// - Remote targets (`PodExec`, `PodAttach`, `NodeDebugShell`) require byte streams
    ///   from `clustivo-k8s` via [`Self::open_remote`].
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
                self.open_local(session_id, config, None)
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
    pub fn open_local(
        &self,
        session_id: TerminalSessionId,
        config: LocalPtyConfig,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        let emulator = TerminalSession::new(config.size);
        let transport = LocalPtyTransport::spawn(&config, emulator.clone(), output_tx)?;
        let snapshot = emulator.vt_snapshot();
        self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        Ok(snapshot)
    }

    /// Opens a local PTY session backed by a freshly generated RAII [`EphemeralKubeconfigGuard`]
    /// locked to the specified single cluster context (`F-08.3`).
    pub fn open_local_scoped(
        &self,
        session_id: TerminalSessionId,
        mut config: LocalPtyConfig,
        kubeconfig_spec: &EphemeralKubeconfigSpec,
        output_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Result<VtGridSnapshot, AppError> {
        let guard = Arc::new(EphemeralKubeconfigGuard::for_context(kubeconfig_spec)?);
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
        let emulator = TerminalSession::new(size);
        let transport = RemoteStreamTransport::spawn(
            reader,
            writer,
            resize_tx,
            emulator.clone(),
            output_tx,
            cancel,
        );
        let snapshot = emulator.vt_snapshot();
        self.sessions.insert(
            session_id,
            ManagedSession {
                emulator,
                transport: Arc::new(transport),
            },
        );
        snapshot
    }

    /// Writes raw bytes to an active session's transport.
    pub async fn write_input(
        &self,
        session_id: &TerminalSessionId,
        data: &[u8],
    ) -> Result<(), AppError> {
        let entry = self.sessions.get(session_id).ok_or_else(|| {
            AppError::not_found(format!("terminal session `{}` not active", session_id.0))
        })?;
        entry.transport.write_bytes(data)
    }

    /// Encodes a logical key chord according to the session's VT mode and sends it.
    pub fn write_key(
        &self,
        session_id: &TerminalSessionId,
        key: TerminalKey,
        mods: KeyModifiers,
    ) -> Result<(), AppError> {
        let entry = self.sessions.get(session_id).ok_or_else(|| {
            AppError::not_found(format!("terminal session `{}` not active", session_id.0))
        })?;
        let encoded = entry.emulator.encode_key(key, mods);
        entry.transport.write_bytes(&encoded)
    }

    /// Encodes pasted text (honoring bracketed-paste mode) and sends it.
    pub fn write_paste(&self, session_id: &TerminalSessionId, text: &str) -> Result<(), AppError> {
        let entry = self.sessions.get(session_id).ok_or_else(|| {
            AppError::not_found(format!("terminal session `{}` not active", session_id.0))
        })?;
        let encoded = entry.emulator.encode_paste(text);
        entry.transport.write_bytes(&encoded)
    }

    /// Resizes both the emulator grid and the underlying transport.
    pub async fn resize(
        &self,
        session_id: &TerminalSessionId,
        size: TerminalSize,
    ) -> Result<(), AppError> {
        let entry = self.sessions.get(session_id).ok_or_else(|| {
            AppError::not_found(format!("terminal session `{}` not active", session_id.0))
        })?;
        entry.emulator.resize(size);
        entry.transport.resize(size)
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

    /// Closes and removes a terminal session.
    pub async fn close(&self, session_id: &TerminalSessionId) -> Result<(), AppError> {
        if let Some((_, session)) = self.sessions.remove(session_id) {
            session.transport.close()?;
        }
        Ok(())
    }
}

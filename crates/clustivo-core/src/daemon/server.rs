//! Concurrent, panic-isolated multi-client IPC [`DaemonServer`] wrapping `Arc<RealCoreBackend>`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use clustivo_platform::LATEST_SCHEMA_VERSION;
use clustivo_platform::daemon_transport::{
    DaemonEndpoint, DaemonListener, DaemonStream, PidFileGuard,
};
use clustivo_types::{AppError, CoreCommand, CoreEvent, DaemonStatusInfo, ErrorKind};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::CoreBackend;
use crate::daemon::build_id;
use crate::daemon::protocol::{
    ClientFrame, DAEMON_PROTOCOL_VERSION, DaemonPushPayload, FrameWriteError, ServerFrame,
    read_frame, write_frame, write_frame_typed_with_buf,
};
use crate::daemon::pubsub::{ConnectionSubscription, DaemonEventBus};
use crate::real::RealCoreBackend;

/// Maximum number of simultaneously connected IPC clients served by [`DaemonServer`].
pub const MAX_CONCURRENT_CLIENTS: usize = 64;

/// Maximum number of concurrently in-flight `Execute` / `WatchCatalog` requests per client.
pub const MAX_IN_FLIGHT_PER_CLIENT: usize = 128;

/// Maximum duration allowed for a newly accepted client to complete its `Hello` handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const PER_CLIENT_OUT_QUEUE_CAPACITY: usize = 256;
const PER_CLIENT_PUSH_QUEUE_CAPACITY: usize = 64;
const CLIENT_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

/// Configuration for [`DaemonServer`].
#[derive(Clone, Debug)]
pub struct DaemonServerConfig {
    /// Resolved cross-platform IPC endpoint (Unix domain socket or Windows named pipe).
    pub endpoint: DaemonEndpoint,
    /// Optional PID file path written atomically while the daemon is listening.
    pub pid_path: Option<PathBuf>,
    /// Optional idle-exit timeout in seconds (`None` = Always Keep-Alive default).
    pub idle_timeout_secs: Option<u64>,
}

impl DaemonServerConfig {
    /// Creates a Keep-Alive server configuration bound to `endpoint` with no idle auto-exit.
    #[must_use]
    pub fn new(endpoint: DaemonEndpoint) -> Self {
        Self {
            endpoint,
            pid_path: None,
            idle_timeout_secs: None,
        }
    }

    /// Configures an atomic `daemon.pid` file written on bind and removed on drop.
    #[must_use]
    pub fn with_pid_path(mut self, pid_path: PathBuf) -> Self {
        self.pid_path = Some(pid_path);
        self
    }

    /// Configures an optional idle-exit timeout (`None` disables idle auto-exit).
    #[must_use]
    pub fn with_idle_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.idle_timeout_secs = secs;
        self
    }
}

struct ServerState {
    backend: Arc<RealCoreBackend>,
    config: DaemonServerConfig,
    idle_duration: Option<Duration>,
    started_at: Instant,
    connected_clients: AtomicUsize,
    active_commands: AtomicUsize,
    active_mutating_tasks: AtomicUsize,
    client_semaphore: Arc<Semaphore>,
    max_clients: usize,
    max_in_flight_per_client: usize,
    event_bus: Arc<DaemonEventBus>,
    state_notify: Arc<Notify>,
    shutdown: CancellationToken,
    /// Optional test-only panic trigger (`0` = disabled); triggers a panic inside the inner
    /// command execution task for the matching `req_id` to prove two-tier panic isolation.
    test_panic_req_id: AtomicU64,
}

impl ServerState {
    fn is_idle(&self) -> bool {
        let (_clusters, active_pfs, active_ssh, mcp_running) =
            self.backend.daemon_runtime_metrics();
        self.connected_clients.load(Ordering::SeqCst) == 0
            && self.active_commands.load(Ordering::SeqCst) == 0
            && active_pfs == 0
            && active_ssh == 0
            && !mcp_running
            && !self.backend.is_web_server_running()
            && !self.backend.is_falco_webhook_running()
            && self.backend.active_terminal_count() == 0
    }

    fn status_info(&self) -> DaemonStatusInfo {
        let (connected_clusters, active_port_forwards, _backend_ssh, mcp_running) =
            self.backend.daemon_runtime_metrics();
        let active_ssh_tunnels = self.backend.pool().active_ssh_tunnel_count();
        let cfg = self.backend.config();
        DaemonStatusInfo {
            running: true,
            pid: Some(std::process::id()),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            build_id: build_id().to_owned(),
            endpoint: self.config.endpoint.to_string(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            connected_clients: self.connected_clients.load(Ordering::SeqCst),
            connected_clusters,
            active_port_forwards,
            active_ssh_tunnels,
            mcp_running,
            keep_alive_on_gui_close: cfg.daemon_keep_alive_on_close,
            active_commands: self.active_commands.load(Ordering::SeqCst),
            active_terminals: self.backend.active_terminal_count(),
        }
    }

    fn publish_daemon_status(&self) {
        self.event_bus
            .publish(DaemonPushPayload::DaemonStatus(self.status_info()));
    }

    fn log_runtime_diagnostics(&self, reason: &str, warn_if_dropped: bool) {
        let info = self.status_info();
        let total_dropped = self.event_bus.total_dropped();
        let receivers = self.event_bus.receiver_count();
        let topic_subs = self.event_bus.active_topic_subscriber_total();
        let retained_clusters = self.event_bus.retained_cluster_count();
        let retained_pfs = self.event_bus.retained_port_forward_count();
        if warn_if_dropped && total_dropped > 0 {
            tracing::warn!(
                reason,
                total_dropped,
                receivers,
                topic_subs,
                retained_clusters,
                retained_pfs,
                connected_clients = info.connected_clients,
                connected_clusters = info.connected_clusters,
                active_port_forwards = info.active_port_forwards,
                active_ssh_tunnels = info.active_ssh_tunnels,
                active_terminals = info.active_terminals,
                active_commands = info.active_commands,
                "daemon runtime diagnostics (dropped Pub/Sub events observed)"
            );
        } else {
            tracing::debug!(
                reason,
                total_dropped,
                receivers,
                topic_subs,
                retained_clusters,
                retained_pfs,
                connected_clients = info.connected_clients,
                connected_clusters = info.connected_clusters,
                active_port_forwards = info.active_port_forwards,
                active_ssh_tunnels = info.active_ssh_tunnels,
                active_terminals = info.active_terminals,
                active_commands = info.active_commands,
                "daemon runtime diagnostics"
            );
        }
    }
}

struct ActiveCommandDropGuard {
    state: Arc<ServerState>,
    mutating: bool,
    permit: Option<OwnedSemaphorePermit>,
}

impl ActiveCommandDropGuard {
    fn acquire(state: Arc<ServerState>, mutating: bool, permit: OwnedSemaphorePermit) -> Self {
        state.active_commands.fetch_add(1, Ordering::SeqCst);
        if mutating {
            state.active_mutating_tasks.fetch_add(1, Ordering::SeqCst);
        }
        state.state_notify.notify_waiters();
        Self {
            state,
            mutating,
            permit: Some(permit),
        }
    }
}

impl Drop for ActiveCommandDropGuard {
    fn drop(&mut self) {
        if self.mutating {
            self.state
                .active_mutating_tasks
                .fetch_sub(1, Ordering::SeqCst);
        }
        self.state.active_commands.fetch_sub(1, Ordering::SeqCst);
        self.state.state_notify.notify_waiters();
        // Release per-client concurrency permit AFTER counters are decremented so subsequent
        // status or shutdown observers always see consistent active counts.
        drop(self.permit.take());
    }
}

struct AbortHandleOnDrop(Option<tokio::task::AbortHandle>);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Multi-client IPC daemon server hosting a single shared `Arc<RealCoreBackend>`.
pub struct DaemonServer {
    listener: DaemonListener,
    pid_guard: Option<PidFileGuard>,
    state: Arc<ServerState>,
}

impl DaemonServer {
    /// Binds the IPC listener and activates daemon ownership hooks on `backend`.
    pub async fn bind(
        config: DaemonServerConfig,
        backend: Arc<RealCoreBackend>,
    ) -> Result<Self, AppError> {
        Self::bind_with_options(config, backend, None, CancellationToken::new()).await
    }

    /// Binds the IPC listener with an optional sub-second idle duration override and external
    /// shutdown cancellation token (useful for deterministic tests and CLI supervision).
    pub async fn bind_with_options(
        config: DaemonServerConfig,
        backend: Arc<RealCoreBackend>,
        idle_override: Option<Duration>,
        shutdown: CancellationToken,
    ) -> Result<Self, AppError> {
        backend.set_daemon_mode(true);
        let listener = DaemonListener::bind(&config.endpoint).await?;
        let pid_guard = match &config.pid_path {
            Some(path) => Some(PidFileGuard::write(path)?),
            None => None,
        };

        let event_bus = Arc::new(DaemonEventBus::default());
        let observer_bus = Arc::clone(&event_bus);
        backend.set_event_observer(Some(Arc::new(move |ev| {
            observer_bus.observe_core_event(ev);
        })));

        let idle_duration =
            idle_override.or_else(|| config.idle_timeout_secs.map(Duration::from_secs));
        let state = Arc::new(ServerState {
            backend,
            config,
            idle_duration,
            started_at: Instant::now(),
            connected_clients: AtomicUsize::new(0),
            active_commands: AtomicUsize::new(0),
            active_mutating_tasks: AtomicUsize::new(0),
            client_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS)),
            max_clients: MAX_CONCURRENT_CLIENTS,
            max_in_flight_per_client: MAX_IN_FLIGHT_PER_CLIENT,
            event_bus,
            state_notify: Arc::new(Notify::new()),
            shutdown,
            test_panic_req_id: AtomicU64::new(0),
        });
        state.publish_daemon_status();

        Ok(Self {
            listener,
            pid_guard,
            state,
        })
    }

    /// Returns the bound IPC endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &DaemonEndpoint {
        self.listener.endpoint()
    }

    /// Returns the shared [`DaemonEventBus`].
    #[must_use]
    pub fn event_bus(&self) -> Arc<DaemonEventBus> {
        Arc::clone(&self.state.event_bus)
    }

    /// Returns a clone of the server's graceful shutdown [`CancellationToken`].
    #[must_use]
    pub fn shutdown_token(&self) -> CancellationToken {
        self.state.shutdown.clone()
    }

    /// Overrides concurrent client and per-client in-flight limits for deterministic tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_limits_for_test(
        mut self,
        max_clients: usize,
        max_in_flight_per_client: usize,
    ) -> Self {
        let max_clients = max_clients.max(1);
        let max_in_flight_per_client = max_in_flight_per_client.max(1);
        if let Some(state_mut) = Arc::get_mut(&mut self.state) {
            state_mut.client_semaphore = Arc::new(Semaphore::new(max_clients));
            state_mut.max_clients = max_clients;
            state_mut.max_in_flight_per_client = max_in_flight_per_client;
        }
        self
    }

    /// Overrides the Pub/Sub broadcast ring capacity for deterministic backpressure tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_event_bus_capacity_for_test(mut self, capacity: usize) -> Self {
        if let Some(state_mut) = Arc::get_mut(&mut self.state) {
            let bus = Arc::new(DaemonEventBus::new(capacity));
            let observer_bus = Arc::clone(&bus);
            state_mut
                .backend
                .set_event_observer(Some(Arc::new(move |ev| {
                    observer_bus.observe_core_event(ev);
                })));
            state_mut.event_bus = bus;
            state_mut.publish_daemon_status();
        }
        self
    }

    /// Arms a deterministic panic inside the inner command execution task for `req_id` to test
    /// two-tier panic isolation end-to-end (`0` disables the hook).
    #[doc(hidden)]
    pub fn set_test_panic_req_id(&self, req_id: u64) {
        self.state.test_panic_req_id.store(req_id, Ordering::SeqCst);
    }

    /// Convenience entrypoint constructing a daemon-mode [`RealCoreBackend`] and serving until exit.
    pub async fn run(config: DaemonServerConfig) -> Result<(), AppError> {
        let backend = Arc::new(
            tokio::task::spawn_blocking(RealCoreBackend::new_for_daemon)
                .await
                .map_err(|err| {
                    AppError::internal(format!("daemon backend init join error: {err}"))
                })??,
        );
        let server = Self::bind(config, backend).await?;
        server.serve().await
    }

    /// Serves incoming IPC clients until graceful shutdown (`Ctrl+C`, `SIGTERM`, `DaemonShutdown`,
    /// external token cancel, or optional idle timeout).
    pub async fn serve(self) -> Result<(), AppError> {
        let Self {
            mut listener,
            pid_guard,
            state,
        } = self;

        let mut clients: JoinSet<()> = JoinSet::new();
        let reject_sem = Arc::new(Semaphore::new(8));
        let signal_task = spawn_signal_handlers(state.shutdown.clone());

        let mut idle_deadline = compute_idle_deadline(&state, state.idle_duration);

        loop {
            while let Some(res) = clients.try_join_next() {
                log_unexpected_task_join_error("client_session", res);
            }

            let idle_fut = async {
                match idle_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                () = state.shutdown.cancelled() => {
                    state.log_runtime_diagnostics("shutdown_signal", true);
                    tracing::info!("daemon shutting down on cancellation/signal");
                    break;
                }

                () = idle_fut => {
                    if state.is_idle() {
                        state.log_runtime_diagnostics("idle_timeout", true);
                        tracing::info!("daemon idle timeout reached; exiting cleanly");
                        state.shutdown.cancel();
                        break;
                    }
                    idle_deadline = compute_idle_deadline(&state, state.idle_duration);
                }

                () = state.state_notify.notified() => {
                    idle_deadline = compute_idle_deadline(&state, state.idle_duration);
                }

                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            let Ok(client_permit) = state.client_semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    max_clients = state.max_clients,
                                    "rejecting daemon IPC client: concurrent client limit reached"
                                );
                                if let Ok(rej_permit) = reject_sem.clone().try_acquire_owned() {
                                    let max_clients = state.max_clients;
                                    tokio::spawn(async move {
                                        let _rej = rej_permit;
                                        let (_r, mut w) = tokio::io::split(stream);
                                        let msg = format!(
                                            "daemon concurrent client limit reached ({max_clients})"
                                        );
                                        drop(
                                            tokio::time::timeout(
                                                Duration::from_millis(100),
                                                write_frame(
                                                    &mut w,
                                                    &ServerFrame::Error {
                                                        req_id: None,
                                                        message: msg.clone(),
                                                        error: Some(AppError::new(
                                                            ErrorKind::Conflict,
                                                            msg,
                                                        )),
                                                    },
                                                ),
                                            )
                                            .await,
                                        );
                                        drop(
                                            tokio::time::timeout(
                                                Duration::from_millis(50),
                                                w.shutdown(),
                                            )
                                            .await,
                                        );
                                    });
                                } else {
                                    drop(stream);
                                }
                                continue;
                            };

                            state.connected_clients.fetch_add(1, Ordering::SeqCst);
                            idle_deadline = None;
                            state.state_notify.notify_waiters();
                            state.publish_daemon_status();

                            let client_state = Arc::clone(&state);
                            clients.spawn(async move {
                                struct ClientConnectionGuard {
                                    state: Arc<ServerState>,
                                    permit: Option<OwnedSemaphorePermit>,
                                }
                                impl Drop for ClientConnectionGuard {
                                    fn drop(&mut self) {
                                        self.state.connected_clients.fetch_sub(1, Ordering::SeqCst);
                                        self.state.state_notify.notify_waiters();
                                        self.state.publish_daemon_status();
                                        drop(self.permit.take());
                                    }
                                }
                                let _conn_guard = ClientConnectionGuard {
                                    state: Arc::clone(&client_state),
                                    permit: Some(client_permit),
                                };
                                if let Err(err) =
                                    handle_client_connection(stream, client_state).await
                                {
                                    tracing::debug!(%err, "daemon client session ended");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%err, "daemon listener accept error");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }

        state.shutdown.cancel();
        // Immediately unlink/close the listener so upgrading clients do not hit `AddrInUse` or
        // queue into a dying listen backlog while active sessions drain.
        listener.cleanup();
        drop(listener);

        // Drain live client sessions up to 5 s so final frames (`ShutdownAck`) flush cleanly.
        if tokio::time::timeout(CLIENT_DRAIN_DEADLINE, async {
            while let Some(res) = clients.join_next().await {
                log_unexpected_task_join_error("client_session", res);
            }
        })
        .await
        .is_err()
        {
            clients.abort_all();
            while let Some(res) = clients.join_next().await {
                log_unexpected_task_join_error("client_session", res);
            }
        }

        signal_task.abort();
        state.backend.set_event_observer(None);
        state.backend.shutdown().await;
        drop(pid_guard);
        Ok(())
    }
}

fn compute_idle_deadline(
    state: &ServerState,
    idle_duration: Option<Duration>,
) -> Option<tokio::time::Instant> {
    let dur = idle_duration?;
    if state.is_idle() {
        Some(tokio::time::Instant::now() + dur)
    } else {
        None
    }
}

fn spawn_signal_handlers(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sighup = signal(SignalKind::hangup()).ok();
            let mut sigterm = signal(SignalKind::terminate()).ok();

            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    res = tokio::signal::ctrl_c() => {
                        if res.is_ok() {
                            shutdown.cancel();
                            break;
                        }
                    }
                    () = async {
                        match sigterm.as_mut() {
                            Some(sig) => {
                                let _ = sig.recv().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        shutdown.cancel();
                        break;
                    }
                    () = async {
                        match sighup.as_mut() {
                            Some(sig) => {
                                let _ = sig.recv().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        // Explicitly ignore SIGHUP so closing a launching terminal never kills the daemon.
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            tokio::select! {
                () = shutdown.cancelled() => {}
                res = tokio::signal::ctrl_c() => {
                    if res.is_ok() {
                        shutdown.cancel();
                    } else {
                        shutdown.cancelled().await;
                    }
                }
            }
        }
    })
}

fn log_unexpected_task_join_error(kind: &'static str, res: Result<(), tokio::task::JoinError>) {
    if let Err(join_err) = res
        && !join_err.is_cancelled()
    {
        tracing::error!(
            task_kind = kind,
            %join_err,
            error_code = "DAEMON_TASK_PANIC",
            "daemon task exited with unexpected join error"
        );
    }
}

async fn handle_client_connection(
    stream: DaemonStream,
    state: Arc<ServerState>,
) -> Result<(), AppError> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let first_frame = tokio::select! {
        biased;
        () = state.shutdown.cancelled() => return Ok(()),
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame::<_, ClientFrame>(&mut reader)) => {
            match res {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(err)) => {
                    drop(
                        write_frame(
                            &mut write_half,
                            &ServerFrame::Error {
                                req_id: None,
                                message: err.message.clone(),
                                error: Some(err.clone()),
                            },
                        )
                        .await,
                    );
                    return Err(err);
                }
                Err(_) => {
                    let msg = "daemon client handshake timed out".to_owned();
                    drop(
                        write_frame(
                            &mut write_half,
                            &ServerFrame::Error {
                                req_id: None,
                                message: msg.clone(),
                                error: Some(AppError::new(ErrorKind::Network, msg.clone())),
                            },
                        )
                        .await,
                    );
                    return Err(AppError::new(ErrorKind::Network, msg));
                }
            }
        }
    };

    let ClientFrame::Hello {
        protocol_version,
        client_kind,
        app_version: client_version,
        build_id: client_build_id,
        schema_version: client_schema_version,
        allow_build_mismatch,
    } = first_frame
    else {
        let msg = "first frame must be Hello".to_owned();
        drop(
            write_frame(
                &mut write_half,
                &ServerFrame::Error {
                    req_id: None,
                    message: msg.clone(),
                    error: Some(AppError::validation(msg.clone())),
                },
            )
            .await,
        );
        return Err(AppError::validation(msg));
    };

    if protocol_version != DAEMON_PROTOCOL_VERSION {
        let reason = format!(
            "unsupported daemon protocol version {protocol_version}; expected {DAEMON_PROTOCOL_VERSION}"
        );
        let reject = ServerFrame::HelloReject {
            reason: reason.clone(),
            build_mismatch: false,
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            daemon_build_id: build_id().to_owned(),
            daemon_schema_version: LATEST_SCHEMA_VERSION,
            pid: std::process::id(),
            active_commands: state.active_commands.load(Ordering::SeqCst),
            active_port_forwards: state.backend.active_port_forward_count(),
        };
        drop(write_frame(&mut write_half, &reject).await);
        return Err(AppError::unsupported(reason));
    }

    let build_differs = !client_build_id.is_empty() && client_build_id != build_id();
    let schema_differs = client_schema_version != LATEST_SCHEMA_VERSION;
    if !allow_build_mismatch && (build_differs || schema_differs) {
        let reason = format!(
            "daemon build/schema mismatch (client build={client_build_id}, schema={client_schema_version}; daemon build={}, schema={LATEST_SCHEMA_VERSION})",
            build_id()
        );
        let reject = ServerFrame::HelloReject {
            reason: reason.clone(),
            build_mismatch: true,
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            daemon_build_id: build_id().to_owned(),
            daemon_schema_version: LATEST_SCHEMA_VERSION,
            pid: std::process::id(),
            active_commands: state.active_commands.load(Ordering::SeqCst),
            active_port_forwards: state.backend.active_port_forward_count(),
        };
        drop(write_frame(&mut write_half, &reject).await);
        return Err(crate::daemon::protocol::daemon_build_mismatch_error(reason));
    }

    tracing::debug!(
        ?client_kind,
        %client_version,
        %client_build_id,
        client_schema_version,
        server_schema = LATEST_SCHEMA_VERSION,
        "accepted daemon client handshake"
    );

    let status = state.status_info();
    let ack = ServerFrame::HelloAck {
        protocol_version: DAEMON_PROTOCOL_VERSION,
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        build_id: build_id().to_owned(),
        schema_version: LATEST_SCHEMA_VERSION,
        pid: std::process::id(),
        endpoint: state.config.endpoint.to_string(),
        status,
        profile: Box::new(state.backend.profile()),
        config: Box::new(state.backend.config()),
        paths: Box::new(state.backend.paths()),
    };
    write_frame(&mut write_half, &ack).await?;

    let in_flight: Arc<Mutex<HashMap<u64, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let req_sem = Arc::new(Semaphore::new(state.max_in_flight_per_client));
    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(PER_CLIENT_OUT_QUEUE_CAPACITY);
    let (push_tx, mut push_rx) = mpsc::channel::<ServerFrame>(PER_CLIENT_PUSH_QUEUE_CAPACITY);
    let conn_shutdown = state.shutdown.child_token();

    let writer_shutdown = conn_shutdown.clone();
    let writer_in_flight = Arc::clone(&in_flight);
    let writer_handle = tokio::spawn(async move {
        let mut failed_reqs = FailedReqTracker::new();
        let mut scratch: Vec<u8> = Vec::with_capacity(4096);
        let mut out_closed = false;
        let mut push_closed = false;
        loop {
            if out_closed && push_closed {
                break;
            }
            let frame = tokio::select! {
                biased;
                maybe_frame = out_rx.recv(), if !out_closed => match maybe_frame {
                    Some(frame) => frame,
                    None => {
                        out_closed = true;
                        continue;
                    }
                },
                maybe_push = push_rx.recv(), if !push_closed => match maybe_push {
                    Some(frame) => frame,
                    None => {
                        push_closed = true;
                        continue;
                    }
                },
                () = writer_shutdown.cancelled() => {
                    while let Ok(frame) = out_rx.try_recv() {
                        if write_server_frame_isolated(
                            &mut write_half,
                            &frame,
                            &mut failed_reqs,
                            &writer_in_flight,
                            &mut scratch,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    break;
                }
            };
            if write_server_frame_isolated(
                &mut write_half,
                &frame,
                &mut failed_reqs,
                &writer_in_flight,
                &mut scratch,
            )
            .await
            .is_err()
            {
                writer_shutdown.cancel();
                break;
            }
        }
        drop(write_half.shutdown().await);
    });

    let mut subscription =
        ConnectionSubscription::new(Arc::clone(&state.event_bus), &conn_shutdown);
    let mut foreground_tasks: JoinSet<()> = JoinSet::new();
    let mut loop_err: Option<AppError> = None;

    loop {
        while let Some(res) = foreground_tasks.try_join_next() {
            log_unexpected_task_join_error("foreground_request", res);
        }
        let next = tokio::select! {
            biased;
            () = conn_shutdown.cancelled() => break,
            res = read_frame::<_, ClientFrame>(&mut reader) => match res {
                Ok(opt) => opt,
                Err(err) => {
                    tracing::warn!(
                        error_code = "IPC_READ",
                        %err,
                        "daemon client read error; closing session"
                    );
                    loop_err = Some(err);
                    break;
                }
            },
        };
        let Some(frame) = next else {
            break;
        };

        match frame {
            ClientFrame::Hello { .. } => {
                let msg = "duplicate Hello frame".to_owned();
                if out_tx
                    .send(ServerFrame::Error {
                        req_id: None,
                        message: msg.clone(),
                        error: Some(AppError::validation(msg)),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::Ping { req_id } => {
                if out_tx.send(ServerFrame::Pong { req_id }).await.is_err() {
                    break;
                }
            }
            ClientFrame::GetStatus { req_id } => {
                state.log_runtime_diagnostics("get_status", false);
                let status = state.status_info();
                if out_tx
                    .send(ServerFrame::Status { req_id, status })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::DaemonShutdown { req_id, force } => {
                let active_mutating = state.active_mutating_tasks.load(Ordering::SeqCst);
                let pid = std::process::id();
                if !force && active_mutating > 0 {
                    let ack = ServerFrame::ShutdownAck {
                        req_id,
                        pid,
                        accepted: false,
                        reason: format!(
                            "daemon has {active_mutating} active mutating command(s); pass force=true to override"
                        ),
                    };
                    if out_tx.send(ack).await.is_err() {
                        break;
                    }
                    continue;
                }
                let ack = ServerFrame::ShutdownAck {
                    req_id,
                    pid,
                    accepted: true,
                    reason: if force {
                        "forced shutdown accepted".to_owned()
                    } else {
                        "graceful shutdown accepted".to_owned()
                    },
                };
                drop(out_tx.send(ack).await);
                state.shutdown.cancel();
                break;
            }
            ClientFrame::SubscribeEvents { req_id, topics } => {
                let retained = subscription.subscribe(topics, &push_tx);
                if out_tx
                    .send(ServerFrame::SubscriptionAck {
                        req_id,
                        topics: subscription.topics(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                for (seq, payload) in retained {
                    if out_tx
                        .send(ServerFrame::PushEvent {
                            seq,
                            dropped: 0,
                            payload: Arc::clone(&payload),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            ClientFrame::UnsubscribeEvents { req_id, topics } => {
                subscription.unsubscribe(topics, &push_tx);
                if out_tx
                    .send(ServerFrame::SubscriptionAck {
                        req_id,
                        topics: subscription.topics(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ClientFrame::Cancel { req_id } => {
                if let Some(tok) = in_flight.lock().await.get(&req_id) {
                    tok.cancel();
                }
            }
            ClientFrame::WatchCatalog { req_id } => {
                let (req_permit, req_cancel) = match try_acquire_in_flight(
                    req_id,
                    &in_flight,
                    &req_sem,
                    &conn_shutdown,
                    &out_tx,
                    state.max_in_flight_per_client,
                )
                .await
                {
                    Ok(Some(pair)) => pair,
                    Ok(None) => continue,
                    Err(()) => break,
                };

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);
                let req_span = tracing::info_span!("daemon_watch_catalog", req_id);
                foreground_tasks.spawn(
                    async move {
                        let active_guard = ActiveCommandDropGuard::acquire(
                            Arc::clone(&req_state),
                            false,
                            req_permit,
                        );
                        let cancel_check = req_cancel.clone();
                        let inner_state = Arc::clone(&req_state);
                        let inner_out = req_out.clone();
                        let inner_cancel = req_cancel.clone();
                        let inner_span = tracing::Span::current();
                        let inner_handle = tokio::spawn(
                            async move {
                                execute_watch_catalog_on_server(
                                    &inner_state,
                                    req_id,
                                    inner_out,
                                    inner_cancel,
                                )
                                .await
                            }
                            .instrument(inner_span),
                        );
                        let mut abort_guard = AbortHandleOnDrop(Some(inner_handle.abort_handle()));
                        let join_res = inner_handle.await;
                        abort_guard.0 = None;

                        req_map.lock().await.remove(&req_id);
                        drop(active_guard);

                        let done = finish_command_done(req_id, join_res, &cancel_check);
                        drop(req_out.send(done).await);
                    }
                    .instrument(req_span),
                );
            }
            ClientFrame::Execute { req_id, command } => {
                if matches!(*command, CoreCommand::GetDaemonStatus) {
                    let status = state.status_info();
                    if out_tx
                        .send(ServerFrame::CommandEvent {
                            req_id,
                            event: Box::new(CoreEvent::DaemonStatusUpdated(status)),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if out_tx
                        .send(ServerFrame::CommandDone {
                            req_id,
                            ok: true,
                            error: None,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }

                let (req_permit, req_cancel) = match try_acquire_in_flight(
                    req_id,
                    &in_flight,
                    &req_sem,
                    &conn_shutdown,
                    &out_tx,
                    state.max_in_flight_per_client,
                )
                .await
                {
                    Ok(Some(pair)) => pair,
                    Ok(None) => continue,
                    Err(()) => break,
                };

                let req_state = Arc::clone(&state);
                let req_out = out_tx.clone();
                let req_map = Arc::clone(&in_flight);
                let req_span = tracing::info_span!("daemon_req", req_id);

                foreground_tasks.spawn(
                    async move {
                        let mutating = command.is_cluster_mutation();
                        let refreshes_status = matches!(
                            *command,
                            CoreCommand::ConnectCluster { .. }
                                | CoreCommand::DisconnectCluster { .. }
                                | CoreCommand::StartPortForward(_)
                                | CoreCommand::StopPortForward { .. }
                                | CoreCommand::StartMcpServer
                                | CoreCommand::StopMcpServer
                                | CoreCommand::StartWebServer(_)
                                | CoreCommand::StopWebServer
                                | CoreCommand::StartFalcoWebhookReceiver { .. }
                                | CoreCommand::StopFalcoWebhookReceiver
                                | CoreCommand::StartOtlpReceiver { .. }
                                | CoreCommand::StopOtlpReceiver
                                | CoreCommand::SaveConfig(_)
                        );
                        let active_guard = ActiveCommandDropGuard::acquire(
                            Arc::clone(&req_state),
                            mutating,
                            req_permit,
                        );

                        let cancel_check = req_cancel.clone();
                        let inner_state = Arc::clone(&req_state);
                        let inner_out = req_out.clone();
                        let inner_cancel = req_cancel.clone();
                        let inner_span = tracing::Span::current();
                        let inner_handle = tokio::spawn(
                            async move {
                                execute_command_on_server(
                                    &inner_state,
                                    req_id,
                                    *command,
                                    inner_out,
                                    inner_cancel,
                                )
                                .await
                            }
                            .instrument(inner_span),
                        );
                        let mut abort_guard = AbortHandleOnDrop(Some(inner_handle.abort_handle()));
                        let join_res = inner_handle.await;
                        abort_guard.0 = None;

                        req_map.lock().await.remove(&req_id);
                        drop(active_guard);

                        if refreshes_status {
                            req_state.publish_daemon_status();
                        }

                        let done = finish_command_done(req_id, join_res, &cancel_check);
                        drop(req_out.send(done).await);
                    }
                    .instrument(req_span),
                );
            }
        }
    }

    // Cancel all client-scoped requests (`WatchResourceKind`, `StartLogStream`, `OpenTerminal`, etc.)
    // without touching daemon-owned resources (connected clusters, detached PortForwards, MCP).
    {
        let mut guard = in_flight.lock().await;
        for (_, tok) in guard.drain() {
            tok.cancel();
        }
    }
    drop(subscription);

    if tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(res) = foreground_tasks.join_next().await {
            log_unexpected_task_join_error("foreground_request", res);
        }
    })
    .await
    .is_err()
    {
        foreground_tasks.abort_all();
        while let Some(res) = foreground_tasks.join_next().await {
            log_unexpected_task_join_error("foreground_request", res);
        }
    }

    drop(out_tx);
    drop(push_tx);
    drop(tokio::time::timeout(Duration::from_secs(2), writer_handle).await);

    match loop_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn finish_command_done(
    req_id: u64,
    join_res: Result<Result<(), AppError>, tokio::task::JoinError>,
    cancel_check: &CancellationToken,
) -> ServerFrame {
    match join_res {
        Ok(Ok(())) => ServerFrame::CommandDone {
            req_id,
            ok: true,
            error: None,
        },
        Ok(Err(err)) if err.kind == ErrorKind::Cancelled || cancel_check.is_cancelled() => {
            ServerFrame::CommandDone {
                req_id,
                ok: false,
                error: Some(AppError::cancelled()),
            }
        }
        Ok(Err(err)) => ServerFrame::CommandDone {
            req_id,
            ok: false,
            error: Some(err),
        },
        Err(join_err) => {
            tracing::error!(
                req_id,
                %join_err,
                error_code = "DAEMON_CMD_PANIC",
                "daemon command task panicked"
            );
            ServerFrame::CommandDone {
                req_id,
                ok: false,
                error: Some(AppError::internal(format!(
                    "daemon command panicked: {join_err}"
                ))),
            }
        }
    }
}

async fn try_acquire_in_flight(
    req_id: u64,
    in_flight: &Arc<Mutex<HashMap<u64, CancellationToken>>>,
    req_sem: &Arc<Semaphore>,
    conn_shutdown: &CancellationToken,
    out_tx: &mpsc::Sender<ServerFrame>,
    max_in_flight: usize,
) -> Result<Option<(OwnedSemaphorePermit, CancellationToken)>, ()> {
    let Ok(permit) = Arc::clone(req_sem).try_acquire_owned() else {
        let err = AppError::new(
            ErrorKind::Conflict,
            format!("per-client in-flight request limit reached ({max_in_flight})"),
        );
        if out_tx
            .send(ServerFrame::CommandDone {
                req_id,
                ok: false,
                error: Some(err),
            })
            .await
            .is_err()
        {
            return Err(());
        }
        return Ok(None);
    };

    let req_cancel = conn_shutdown.child_token();
    let mut map = in_flight.lock().await;
    if map.contains_key(&req_id) {
        drop(map);
        drop(permit);
        let err = AppError::validation(format!("duplicate in-flight req_id {req_id}"));
        if out_tx
            .send(ServerFrame::CommandDone {
                req_id,
                ok: false,
                error: Some(err),
            })
            .await
            .is_err()
        {
            return Err(());
        }
        return Ok(None);
    }
    map.insert(req_id, req_cancel.clone());
    Ok(Some((permit, req_cancel)))
}

async fn execute_command_on_server(
    state: &Arc<ServerState>,
    req_id: u64,
    cmd: CoreCommand,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    if req_id != 0
        && state
            .test_panic_req_id
            .compare_exchange(req_id, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        panic!("injected daemon command panic for test req_id={req_id}");
    }

    let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(128);
    let forward_out = out_tx.clone();
    let forward_bus = Arc::clone(&state.event_bus);
    let forward_cancel = cancel.clone();
    let mut forwarder = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            forward_bus.observe_core_event(&ev);
            let sent = tokio::select! {
                biased;
                () = forward_cancel.cancelled() => false,
                res = forward_out.send(ServerFrame::CommandEvent {
                    req_id,
                    event: Box::new(ev),
                }) => res.is_ok(),
            };
            if !sent {
                break;
            }
        }
    });

    let exec_res = state.backend.execute(cmd, ev_tx, cancel).await;
    // Wait briefly for buffered events to drain onto `out_tx` before sending `CommandDone`.
    if tokio::time::timeout(Duration::from_secs(2), &mut forwarder)
        .await
        .is_err()
    {
        forwarder.abort();
    }
    exec_res
}

async fn execute_watch_catalog_on_server(
    state: &Arc<ServerState>,
    req_id: u64,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(32);
    let forward_out = out_tx.clone();
    let forward_bus = Arc::clone(&state.event_bus);
    let forward_cancel = cancel.clone();
    let mut forwarder = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            forward_bus.observe_core_event(&ev);
            let sent = tokio::select! {
                biased;
                () = forward_cancel.cancelled() => false,
                res = forward_out.send(ServerFrame::CommandEvent {
                    req_id,
                    event: Box::new(ev),
                }) => res.is_ok(),
            };
            if !sent {
                break;
            }
        }
    });

    let watch_res = state.backend.watch_kubeconfig_catalog(ev_tx, cancel).await;
    if tokio::time::timeout(Duration::from_secs(2), &mut forwarder)
        .await
        .is_err()
    {
        forwarder.abort();
    }
    watch_res
}

fn is_terminal_server_frame(frame: &ServerFrame) -> bool {
    matches!(
        frame,
        ServerFrame::CommandDone { .. }
            | ServerFrame::Status { .. }
            | ServerFrame::ShutdownAck { .. }
            | ServerFrame::SubscriptionAck { .. }
            | ServerFrame::Pong { .. }
            | ServerFrame::Error { .. }
    )
}

/// Writes one `ServerFrame`, isolating pre-write framing rejections (`RejectedBeforeWrite`) strictly
/// to the originating `req_id` without tearing down sibling watches or requests on the same socket.
fn is_expected_client_disconnect(io_err: &std::io::Error) -> bool {
    matches!(
        io_err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    ) || matches!(io_err.raw_os_error(), Some(32 | 54 | 104))
}

const MAX_FAILED_REQS: usize = 256;

/// FIFO-bounded set tracking request IDs whose `CommandDone { ok: false }` was already sent
/// after a pre-write frame rejection, preventing stale trailing events without wiping active IDs.
pub(crate) struct FailedReqTracker {
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl FailedReqTracker {
    pub(crate) fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn contains(&self, req_id: &u64) -> bool {
        self.set.contains(req_id)
    }

    pub(crate) fn insert(&mut self, req_id: u64) {
        if self.set.contains(&req_id) {
            return;
        }
        while self.set.len() >= MAX_FAILED_REQS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.set.insert(req_id);
        self.order.push_back(req_id);
    }

    pub(crate) fn remove(&mut self, req_id: &u64) {
        if self.set.remove(req_id)
            && let Some(pos) = self.order.iter().position(|id| id == req_id)
        {
            self.order.remove(pos);
        }
    }
}

pub(crate) async fn write_server_frame_isolated<W>(
    write_half: &mut W,
    frame: &ServerFrame,
    failed_reqs: &mut FailedReqTracker,
    in_flight: &Mutex<HashMap<u64, CancellationToken>>,
    scratch: &mut Vec<u8>,
) -> Result<(), ()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let req_id_opt = frame.req_id();
    if let Some(req_id) = req_id_opt
        && failed_reqs.contains(&req_id)
    {
        if is_terminal_server_frame(frame) {
            failed_reqs.remove(&req_id);
        }
        return Ok(());
    }

    match write_frame_typed_with_buf(write_half, frame, scratch).await {
        Ok(()) => Ok(()),
        Err(FrameWriteError::Transport(io_err)) => {
            if is_expected_client_disconnect(&io_err) {
                tracing::debug!(
                    req_id = ?req_id_opt,
                    %io_err,
                    "daemon IPC client disconnected; closing session"
                );
            } else {
                tracing::warn!(
                    req_id = ?req_id_opt,
                    %io_err,
                    "daemon IPC transport write error; closing client session"
                );
            }
            Err(())
        }
        Err(FrameWriteError::RejectedBeforeWrite(reason)) => {
            tracing::warn!(
                req_id = ?req_id_opt,
                %reason,
                "daemon outgoing frame rejected before write; failing only originating request"
            );
            let Some(req_id) = req_id_opt else {
                return Ok(());
            };
            if let Some(tok) = in_flight.lock().await.get(&req_id) {
                tok.cancel();
            }
            let err = AppError::validation(reason.clone());
            let fallback = match frame {
                ServerFrame::CommandEvent { .. } => {
                    failed_reqs.insert(req_id);
                    ServerFrame::CommandDone {
                        req_id,
                        ok: false,
                        error: Some(err),
                    }
                }
                ServerFrame::CommandDone { .. } => ServerFrame::CommandDone {
                    req_id,
                    ok: false,
                    error: Some(err),
                },
                _ => ServerFrame::Error {
                    req_id: Some(req_id),
                    message: reason,
                    error: Some(err),
                },
            };
            match write_frame_typed_with_buf(write_half, &fallback, scratch).await {
                Ok(()) => Ok(()),
                Err(FrameWriteError::Transport(io_err)) => {
                    if is_expected_client_disconnect(&io_err) {
                        tracing::debug!(
                            req_id,
                            %io_err,
                            "daemon IPC client disconnected; closing session"
                        );
                    } else {
                        tracing::warn!(
                            req_id,
                            %io_err,
                            "daemon IPC transport write error sending frame rejection; closing session"
                        );
                    }
                    Err(())
                }
                Err(FrameWriteError::RejectedBeforeWrite(inner_reason)) => {
                    tracing::warn!(
                        req_id,
                        reason = %inner_reason,
                        "unexpected rejection writing minimal error frame"
                    );
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::BufReader;

    use super::*;
    use crate::daemon::protocol::MAX_DAEMON_FRAME_BYTES;

    #[tokio::test]
    async fn write_server_frame_isolated_fails_only_oversized_request_keeping_siblings_alive() {
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let mut failed_reqs = FailedReqTracker::new();
        let in_flight: Mutex<HashMap<u64, CancellationToken>> = Mutex::new(HashMap::new());
        let req1_cancel = CancellationToken::new();
        let req2_cancel = CancellationToken::new();
        {
            let mut guard = in_flight.lock().await;
            guard.insert(1, req1_cancel.clone());
            guard.insert(2, req2_cancel.clone());
        }

        let mut scratch = Vec::new();
        // Oversized event for req_id=1 must be rejected BEFORE any byte hits the stream.
        let huge_payload = "A".repeat(MAX_DAEMON_FRAME_BYTES + 128);
        let oversized = ServerFrame::CommandEvent {
            req_id: 1,
            event: Box::new(CoreEvent::WarningToast(huge_payload)),
        };
        write_server_frame_isolated(
            &mut writer,
            &oversized,
            &mut failed_reqs,
            &in_flight,
            &mut scratch,
        )
        .await
        .expect("oversized frame should be isolated, not break transport");
        assert!(req1_cancel.is_cancelled(), "originating req_id=1 cancelled");
        assert!(
            !req2_cancel.is_cancelled(),
            "sibling req_id=2 must remain untouched"
        );

        // Subsequent stale CommandDone for req_id=1 is suppressed so client doesn't see duplicate done.
        let stale_done = ServerFrame::CommandDone {
            req_id: 1,
            ok: true,
            error: None,
        };
        write_server_frame_isolated(
            &mut writer,
            &stale_done,
            &mut failed_reqs,
            &in_flight,
            &mut scratch,
        )
        .await
        .expect("suppressed stale done succeeds");

        // Sibling req_id=2 writes cleanly on the exact same healthy stream!
        let sibling_done = ServerFrame::CommandDone {
            req_id: 2,
            ok: true,
            error: None,
        };
        write_server_frame_isolated(
            &mut writer,
            &sibling_done,
            &mut failed_reqs,
            &in_flight,
            &mut scratch,
        )
        .await
        .expect("sibling req_id=2 writes cleanly");
        drop(writer);

        let mut buf_reader = BufReader::new(reader);
        let first = read_frame::<_, ServerFrame>(&mut buf_reader)
            .await
            .expect("read first frame")
            .expect("expected error CommandDone for req 1");
        assert!(matches!(
            first,
            ServerFrame::CommandDone {
                req_id: 1,
                ok: false,
                error: Some(_),
            }
        ));

        let second = read_frame::<_, ServerFrame>(&mut buf_reader)
            .await
            .expect("read second frame")
            .expect("expected ok CommandDone for req 2");
        assert!(matches!(
            second,
            ServerFrame::CommandDone {
                req_id: 2,
                ok: true,
                error: None,
            }
        ));

        assert!(
            read_frame::<_, ServerFrame>(&mut buf_reader)
                .await
                .expect("read EOF")
                .is_none()
        );
    }

    #[tokio::test]
    async fn write_server_frame_isolated_closes_cleanly_on_broken_pipe() {
        struct BrokenPipeWriter;
        impl tokio::io::AsyncWrite for BrokenPipeWriter {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                )))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let mut writer = BrokenPipeWriter;
        let mut failed_reqs = FailedReqTracker::new();
        let in_flight: Mutex<HashMap<u64, CancellationToken>> = Mutex::new(HashMap::new());
        let frame = ServerFrame::CommandDone {
            req_id: 42,
            ok: true,
            error: None,
        };
        let mut scratch = Vec::new();
        let res = write_server_frame_isolated(
            &mut writer,
            &frame,
            &mut failed_reqs,
            &in_flight,
            &mut scratch,
        )
        .await;
        assert!(res.is_err());
    }

    #[test]
    fn is_expected_client_disconnect_matches_kinds_and_raw_errnos() {
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let err = std::io::Error::new(kind, "client gone");
            assert!(
                is_expected_client_disconnect(&err),
                "expected disconnect for {kind:?}"
            );
        }
        for errno in [32, 54, 104] {
            let err = std::io::Error::from_raw_os_error(errno);
            assert!(
                is_expected_client_disconnect(&err),
                "expected disconnect for raw errno {errno}"
            );
        }
        for unexpected in [
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
            std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt"),
        ] {
            assert!(
                !is_expected_client_disconnect(&unexpected),
                "must NOT treat {unexpected:?} as expected disconnect"
            );
        }
    }

    #[test]
    fn failed_req_tracker_evicts_fifo_instead_of_clearing_active_ids() {
        let mut tracker = FailedReqTracker::new();
        for id in 1..=(MAX_FAILED_REQS as u64) {
            tracker.insert(id);
        }
        assert!(tracker.contains(&1));
        assert!(tracker.contains(&(MAX_FAILED_REQS as u64)));
        tracker.insert(MAX_FAILED_REQS as u64 + 1);
        assert!(
            !tracker.contains(&1),
            "oldest req_id must be evicted FIFO when full"
        );
        assert!(tracker.contains(&2));
        assert!(tracker.contains(&(MAX_FAILED_REQS as u64 + 1)));
    }
}

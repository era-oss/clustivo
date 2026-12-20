//! Cross-platform OS-agnostic User-Space Daemon engine (`F-19`).
//!
//! All platform-specific IPC transport, file-lock, detached process launch, and PID liveness FFI
//! lives in Layer 0.5 [`clustivo_platform::daemon_transport`]; this module implements the
//! versioned 16 MiB NDJSON wire protocol, drop-oldest Pub/Sub push bus, concurrent panic-isolated
//! [`DaemonServer`], and transparent multiplexed [`DaemonCoreBackend`] client with single-flight
//! recovery, self-update teardown, and Always Keep-Alive quit policy.

pub mod client;
pub mod protocol;
pub mod pubsub;
pub mod server;

pub use clustivo_platform::daemon_transport::{
    CLUSTIVO_DAEMON_CHILD_ENV, CLUSTIVO_DAEMON_SOCKET_ENV, CLUSTIVO_NO_DAEMON_ENV, DaemonEndpoint,
    init_startup_exe, is_daemon_child_env_set, is_no_daemon_env_set, resolve_daemon_endpoint,
    startup_exe,
};

pub(crate) use client::prepare_daemon_for_self_update_with_session_counts;
pub use client::{
    DaemonClientConfig, DaemonCoreBackend, DaemonUpdatePrepOutcome, GuiDaemonQuitAction,
    POST_CANCEL_DONE_GRACE, RecoveryTimings, connect_cli_or_fallback,
    connect_cli_or_fallback_with_paths, connect_existing, connect_gui_or_fallback,
    connect_gui_or_fallback_with_paths, connect_or_spawn, ensure_daemon_pid_stopped,
    evaluate_gui_daemon_teardown_policy, is_idempotent_retryable_command,
    prepare_daemon_for_self_update, prepare_daemon_for_self_update_endpoint,
    shutdown_daemon_if_idle_on_gui_quit,
};
pub use protocol::{
    ClientFrame, ClientKind, DAEMON_BUILD_MISMATCH_TAG, DAEMON_BUSY_TAG, DAEMON_PROTOCOL_VERSION,
    DaemonClientKind, DaemonPushEvent, DaemonPushPayload, DaemonTopic, DaemonTopicSet,
    FrameWriteError, MAX_DAEMON_FRAME_BYTES, SafeNdjsonEnvelope, ServerFrame,
    daemon_build_mismatch_error, daemon_busy_error, extract_safe_ndjson_envelope,
    is_daemon_build_mismatch_error, is_daemon_busy_error, read_bounded_line, read_frame,
    sanitize_serde_json_error, write_frame, write_frame_typed,
};
pub use pubsub::{
    ConnectionSubscription, DAEMON_EVENT_BUS_CAPACITY, DaemonEventBus, DaemonEventEnvelope,
    is_retained_topic, run_push_forwarder,
};
pub use server::{
    DaemonServer, DaemonServerConfig, HANDSHAKE_TIMEOUT, MAX_CONCURRENT_CLIENTS,
    MAX_IN_FLIGHT_PER_CLIENT,
};

/// Deterministic compile-time build fingerprint shared between GUI and CLI invocations of the
/// same `clustivo` binary.
pub const CORE_BUILD_FINGERPRINT: &str = env!("CLUSTIVO_CORE_BUILD_FINGERPRINT");

/// Default optional idle-exit timeout (seconds) when `--idle-timeout` is explicitly opted into.
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 300;

/// Returns the deterministic core build fingerprint used during daemon handshake validation.
#[must_use]
pub const fn build_id() -> &'static str {
    CORE_BUILD_FINGERPRINT
}

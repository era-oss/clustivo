//! Live Runtime Security Alert Ring & Hardened Loopback Falco Webhook Receiver (`F-23.8`).
//!
//! Provides:
//! - [`RuntimeAlertRing`]: thread-safe per-cluster bounded ring retaining at most
//!   [`MAX_RUNTIME_ALERTS`] (2,000) deduplicated, secret-redacted [`RuntimeSecurityAlert`]s.
//! - [`build_runtime_security_report`]: combines Tetragon `TracingPolicy` CRDs, ring alerts,
//!   discovered Falco/Tetragon workloads, and webhook receiver status into a
//!   [`RuntimeSecurityReport`].
//! - [`FalcoWebhookReceiver`]: hardened HTTP/1.1 webhook listener strictly bound to `127.0.0.1`
//!   with mandatory constant-time Bearer token auth (auto-generated 256-bit OS-CSPRNG token if
//!   not explicitly provided), 256 KiB (`262_144` byte) body cap (`413 Payload Too Large`),
//!   32-connection semaphore (`503 Service Unavailable`), 5-second I/O timeout (`408 Request
//!   Timeout`), secret redaction, and clean [`CancellationToken`] shutdown.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clustivo_analysis::runtime_security::{
    MAX_RUNTIME_ALERTS, dedup_runtime_alerts, parse_falco_event_json,
    parse_tetragon_tracing_policies,
};
use clustivo_platform::fill_os_random;
use clustivo_platform::sync_crypto::constant_time_eq;
use clustivo_platform::updater::crypto::Sha256Hasher;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, ErrorKind, FalcoWebhookReceiverState, RedactedSecret,
    RuntimeSecurityAlert, RuntimeSecurityReport, RuntimeSecuritySource,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::safety::SafetyGuard;

/// Strict loopback bind address enforced by [`FalcoWebhookReceiver`] (`F-23.8`).
pub const FALCO_WEBHOOK_BIND_ADDR: &str = "127.0.0.1";

/// Maximum request body accepted by [`FalcoWebhookReceiver`] (256 KiB = 262,144 bytes).
pub const MAX_FALCO_WEBHOOK_BODY_BYTES: usize = 262_144;

/// Maximum concurrent HTTP connections served by [`FalcoWebhookReceiver`].
pub const MAX_FALCO_WEBHOOK_CONNECTIONS: usize = 32;

/// Default per-connection read/write timeout for [`FalcoWebhookReceiver`].
pub const DEFAULT_FALCO_WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_FALCO_WEBHOOK_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_RUNTIME_DEDUP_WINDOW_MS: i64 = 60_000;
const WEBHOOK_REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const WEBHOOK_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum distinct cluster keys retained in [`RuntimeAlertRing`] (`DR-34`).
pub const MAX_RUNTIME_ALERT_CLUSTERS: usize = 64;

/// Minimum length required for caller-supplied Falco webhook Bearer tokens (`DR-41`).
pub const MIN_FALCO_WEBHOOK_TOKEN_LEN: usize = 16;

const MAX_WEBHOOK_CLUSTER_ID_LEN: usize = 128;

const WEBHOOK_NOTIFY_SEND_TIMEOUT: Duration = Duration::from_millis(250);

static WEBHOOK_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn redact_runtime_alert_in_place(alert: &mut RuntimeSecurityAlert, cluster_id: &ClusterId) {
    alert.cluster_id = cluster_id.clone();
    alert.message = SafetyGuard::redact_text_secrets(&alert.message);
    alert.rule_name = SafetyGuard::redact_text_secrets(&alert.rule_name);
    alert.process_binary = alert
        .process_binary
        .take()
        .map(|s| SafetyGuard::redact_text_secrets(&s));
    alert.action_taken = alert
        .action_taken
        .take()
        .map(|s| SafetyGuard::redact_text_secrets(&s));
}

fn validate_webhook_cluster_id(raw: &str) -> Option<ClusterId> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_WEBHOOK_CLUSTER_ID_LEN
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(ClusterId::from(trimmed))
}

// ============================================================================
// Bounded Per-Cluster Runtime Security Alert Ring
// ============================================================================

/// Thread-safe per-cluster bounded ring holding at most [`MAX_RUNTIME_ALERTS`] (2,000)
/// deduplicated, secret-redacted [`RuntimeSecurityAlert`] entries across at most
/// [`MAX_RUNTIME_ALERT_CLUSTERS`] (64) distinct clusters (`F-23.8`, `DR-34`).
#[derive(Debug, Default)]
pub struct RuntimeAlertRing {
    alerts_by_cluster: RwLock<BTreeMap<ClusterId, VecDeque<RuntimeSecurityAlert>>>,
}

impl RuntimeAlertRing {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Scrubs secrets from incoming alerts via [`SafetyGuard::redact_text_secrets`], merges them
    /// into `cluster_id`'s ring via [`dedup_runtime_alerts`], and enforces both the
    /// [`MAX_RUNTIME_ALERT_CLUSTERS`] (64) cluster cap and [`MAX_RUNTIME_ALERTS`] (2,000)
    /// per-cluster cap.
    pub fn push_alerts(&self, cluster_id: &ClusterId, alerts: Vec<RuntimeSecurityAlert>) {
        if alerts.is_empty() {
            return;
        }
        let scrubbed: Vec<RuntimeSecurityAlert> = alerts
            .into_iter()
            .map(|mut alert| {
                redact_runtime_alert_in_place(&mut alert, cluster_id);
                alert
            })
            .collect();

        if let Ok(mut guard) = self.alerts_by_cluster.write() {
            if !guard.contains_key(cluster_id) && guard.len() >= MAX_RUNTIME_ALERT_CLUSTERS {
                // Evict the cluster with the oldest most-recent alert timestamp (`DR-34`).
                let oldest_cid = guard
                    .iter()
                    .min_by_key(|(_, dq)| {
                        dq.iter()
                            .map(|a| a.timestamp_epoch_ms)
                            .max()
                            .unwrap_or(i64::MIN)
                    })
                    .map(|(cid, _)| cid.clone());
                if let Some(evict) = oldest_cid {
                    guard.remove(&evict);
                }
            }
            let deque = guard.entry(cluster_id.clone()).or_default();
            let mut combined = Vec::with_capacity(deque.len().saturating_add(scrubbed.len()));
            combined.extend(deque.drain(..));
            combined.extend(scrubbed);

            let mut deduped = dedup_runtime_alerts(combined, DEFAULT_RUNTIME_DEDUP_WINDOW_MS);
            if deduped.len() > MAX_RUNTIME_ALERTS {
                deduped.truncate(MAX_RUNTIME_ALERTS);
            }
            deque.extend(deduped);
        }
    }

    /// Returns a snapshot of buffered runtime alerts for `cluster_id`, optionally filtered by
    /// Kubernetes `namespace`.
    #[must_use]
    pub fn list_alerts(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Vec<RuntimeSecurityAlert> {
        let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
        let Ok(guard) = self.alerts_by_cluster.read() else {
            return Vec::new();
        };
        let Some(deque) = guard.get(cluster_id) else {
            return Vec::new();
        };
        deque
            .iter()
            .filter(|alert| ns_filter.is_none_or(|ns| alert.namespace.as_deref() == Some(ns)))
            .cloned()
            .collect()
    }

    /// Removes all buffered runtime alerts for `cluster_id`.
    pub fn clear_cluster(&self, cluster_id: &ClusterId) {
        if let Ok(mut guard) = self.alerts_by_cluster.write() {
            drop(guard.remove(cluster_id));
        }
    }

    /// Returns the number of alerts currently stored for `cluster_id`.
    #[must_use]
    pub fn len_for_cluster(&self, cluster_id: &ClusterId) -> usize {
        self.alerts_by_cluster
            .read()
            .ok()
            .and_then(|guard| guard.get(cluster_id).map(VecDeque::len))
            .unwrap_or(0)
    }
}

/// Builds a [`RuntimeSecurityReport`] combining Tetragon `TracingPolicy` CRDs from `snapshot`,
/// buffered runtime alerts from `ring`, detected runtime security telemetry sources, and
/// `webhook_state` (`F-23.8`).
#[must_use]
pub fn build_runtime_security_report(
    cluster_id: &ClusterId,
    snapshot: Option<&ClusterSnapshot>,
    ring: &RuntimeAlertRing,
    webhook_state: FalcoWebhookReceiverState,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> RuntimeSecurityReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());

    let mut tracing_policies = snapshot
        .map(parse_tetragon_tracing_policies)
        .unwrap_or_default();
    if let Some(ns) = ns_filter {
        tracing_policies.retain(|pol| !pol.namespaced || pol.key.namespace.as_deref() == Some(ns));
    }

    let alerts = ring.list_alerts(cluster_id, ns_filter);

    let mut has_falco_pods = false;
    let mut has_tetragon_pods = false;
    if let Some(snap) = snapshot {
        for rec in snap.resources_by_kind.values().flat_map(|v| v.iter()) {
            if !rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
                continue;
            }
            if is_runtime_agent_pod(rec, "falco") {
                has_falco_pods = true;
            }
            if is_runtime_agent_pod(rec, "tetragon") {
                has_tetragon_pods = true;
            }
        }
    }

    let has_alert_source = |src: RuntimeSecuritySource| alerts.iter().any(|a| a.source == src);

    let mut detected_sources = Vec::new();
    if has_falco_pods || has_alert_source(RuntimeSecuritySource::FalcoPodLogs) {
        detected_sources.push(RuntimeSecuritySource::FalcoPodLogs);
    }
    if webhook_state.running
        || webhook_state.received_events > 0
        || has_alert_source(RuntimeSecuritySource::FalcosidekickWebhook)
    {
        detected_sources.push(RuntimeSecuritySource::FalcosidekickWebhook);
    }
    if has_tetragon_pods || has_alert_source(RuntimeSecuritySource::TetragonPodLogs) {
        detected_sources.push(RuntimeSecuritySource::TetragonPodLogs);
    }
    if !tracing_policies.is_empty() || has_alert_source(RuntimeSecuritySource::TetragonCrd) {
        detected_sources.push(RuntimeSecuritySource::TetragonCrd);
    }

    RuntimeSecurityReport {
        cluster_id: cluster_id.clone(),
        detected_sources,
        tracing_policies,
        alerts,
        webhook_state,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Aggregated runtime alert group keyed by `(rule, severity, workload/pod)` with optional
/// resolved [`clustivo_types::ObjectKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeAlertGroupSummary {
    pub rule: String,
    pub severity: clustivo_types::SecuritySeverity,
    pub workload: String,
    pub count: usize,
    pub latest_epoch_ms: i64,
    pub object_key: Option<clustivo_types::ObjectKey>,
}

/// Detected Falco or Tetragon agent Pod readiness & image tag summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeAgentPodStatus {
    pub agent: String,
    pub namespace: Option<String>,
    pub name: String,
    pub ready: bool,
    pub image_tag: Option<String>,
}

/// Groups runtime security alerts by `(rule, severity, workload/pod)` and attaches matching
/// [`clustivo_types::ObjectKey`] references from `snapshot` when available.
#[must_use]
pub fn aggregate_runtime_alerts(
    alerts: &[RuntimeSecurityAlert],
    snapshot: Option<&ClusterSnapshot>,
) -> Vec<RuntimeAlertGroupSummary> {
    let mut pod_keys: std::collections::BTreeMap<
        (Option<String>, String),
        clustivo_types::ObjectKey,
    > = std::collections::BTreeMap::new();
    if let Some(snap) = snapshot {
        for rec in snap.resources_by_kind.values().flat_map(|v| v.iter()) {
            if rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
                pod_keys.insert(
                    (rec.key.namespace.clone(), rec.key.name.clone()),
                    rec.key.clone(),
                );
            }
        }
    }

    let mut groups: std::collections::BTreeMap<(String, String, String), RuntimeAlertGroupSummary> =
        std::collections::BTreeMap::new();
    for alert in alerts {
        let workload = alert
            .pod_name
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| alert.namespace.clone())
            .unwrap_or_else(|| "cluster".to_owned());
        let key = (
            alert.rule_name.clone(),
            format!("{:?}", alert.severity),
            workload.clone(),
        );
        let resolved_obj = alert.pod_name.as_ref().and_then(|pod| {
            pod_keys
                .get(&(alert.namespace.clone(), pod.clone()))
                .cloned()
        });
        groups
            .entry(key)
            .and_modify(|g| {
                g.count = g.count.saturating_add(1);
                g.latest_epoch_ms = g.latest_epoch_ms.max(alert.timestamp_epoch_ms);
                if g.object_key.is_none() {
                    g.object_key = resolved_obj.clone();
                }
            })
            .or_insert_with(|| RuntimeAlertGroupSummary {
                rule: alert.rule_name.clone(),
                severity: alert.severity,
                workload,
                count: 1,
                latest_epoch_ms: alert.timestamp_epoch_ms,
                object_key: resolved_obj,
            });
    }

    let mut out: Vec<RuntimeAlertGroupSummary> = groups.into_values().collect();
    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.latest_epoch_ms.cmp(&a.latest_epoch_ms))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    out
}

/// Detects Falco and Tetragon agent Pods from `snapshot`, reporting readiness and container
/// image tag (best-effort version extraction).
#[must_use]
pub fn detect_runtime_agent_pods(snapshot: &ClusterSnapshot) -> Vec<RuntimeAgentPodStatus> {
    let mut out = Vec::new();
    for rec in snapshot.resources_by_kind.values().flat_map(|v| v.iter()) {
        if !rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
            continue;
        }
        let agent = if is_runtime_agent_pod(rec, "falco") {
            "falco"
        } else if is_runtime_agent_pod(rec, "tetragon") {
            "tetragon"
        } else {
            continue;
        };
        let ready = rec
            .summary_json
            .as_deref()
            .and_then(|v| v.pointer("/status/conditions"))
            .and_then(Value::as_array)
            .map_or_else(
                || rec.status_phase.eq_ignore_ascii_case("Running"),
                |conds| {
                    conds.iter().any(|c| {
                        c.get("type").and_then(Value::as_str) == Some("Ready")
                            && c.get("status").and_then(Value::as_str) == Some("True")
                    })
                },
            );
        let image_tag = rec
            .summary_json
            .as_deref()
            .and_then(|v| v.pointer("/spec/containers/0/image"))
            .and_then(Value::as_str)
            .and_then(|img| img.rsplit_once(':').map(|(_, tag)| tag.to_owned()));
        out.push(RuntimeAgentPodStatus {
            agent: agent.to_owned(),
            namespace: rec.key.namespace.clone(),
            name: rec.key.name.clone(),
            ready,
            image_tag,
        });
    }
    out
}

fn is_runtime_agent_pod(rec: &clustivo_types::ResourceRecord, keyword: &str) -> bool {
    if rec.key.name.to_ascii_lowercase().contains(keyword) {
        return true;
    }
    for key in ["app.kubernetes.io/name", "app", "k8s-app"] {
        if rec
            .labels
            .get(key)
            .is_some_and(|v| v.to_ascii_lowercase().contains(keyword))
        {
            return true;
        }
    }
    false
}

// ============================================================================
// Hardened Loopback-Only Falco / Falcosidekick Webhook Receiver
// ============================================================================

struct WebhookRunningHandle {
    cancel: CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
}

struct ListenerCountGuard(Arc<AtomicUsize>);

impl Drop for ListenerCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Hardened HTTP/1.1 Falcosidekick webhook receiver strictly bound to `127.0.0.1` (`F-23.8`).
pub struct FalcoWebhookReceiver {
    ring: Arc<RuntimeAlertRing>,
    running: AtomicBool,
    bind_address: RwLock<String>,
    bound_port: AtomicU32,
    received_events: Arc<AtomicU64>,
    last_error: RwLock<Option<String>>,
    auth_token: RwLock<Option<RedactedSecret>>,
    cancel: RwLock<Option<CancellationToken>>,
    active_listeners: Arc<AtomicUsize>,
    lifecycle: tokio::sync::Mutex<Option<WebhookRunningHandle>>,
}

impl Drop for FalcoWebhookReceiver {
    fn drop(&mut self) {
        drop(self.stop());
    }
}

impl std::fmt::Debug for FalcoWebhookReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FalcoWebhookReceiver")
            .field("running", &self.running.load(Ordering::Relaxed))
            .field("port", &self.bound_port.load(Ordering::Relaxed))
            .field(
                "received_events",
                &self.received_events.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl FalcoWebhookReceiver {
    #[must_use]
    pub fn new(ring: Arc<RuntimeAlertRing>) -> Self {
        Self {
            ring,
            running: AtomicBool::new(false),
            bind_address: RwLock::new(FALCO_WEBHOOK_BIND_ADDR.to_owned()),
            bound_port: AtomicU32::new(0),
            received_events: Arc::new(AtomicU64::new(0)),
            last_error: RwLock::new(None),
            auth_token: RwLock::new(None),
            cancel: RwLock::new(None),
            active_listeners: Arc::new(AtomicUsize::new(0)),
            lifecycle: tokio::sync::Mutex::new(None),
        }
    }

    /// Returns the shared [`RuntimeAlertRing`] populated by this receiver.
    #[must_use]
    pub fn ring(&self) -> Arc<RuntimeAlertRing> {
        Arc::clone(&self.ring)
    }

    /// Returns the active Bearer token required on incoming webhook HTTP requests.
    #[must_use]
    pub fn active_auth_token(&self) -> Option<String> {
        self.auth_token
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.expose_secret().to_owned()))
    }

    /// Returns the count of active accept-loop listeners (for deterministic shutdown assertions).
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        self.active_listeners.load(Ordering::Acquire)
    }

    /// Returns the current [`FalcoWebhookReceiverState`].
    #[must_use]
    pub fn status(&self) -> FalcoWebhookReceiverState {
        FalcoWebhookReceiverState {
            running: self.running.load(Ordering::SeqCst),
            bind_address: self
                .bind_address
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| FALCO_WEBHOOK_BIND_ADDR.to_owned()),
            port: u16::try_from(self.bound_port.load(Ordering::SeqCst)).unwrap_or(0),
            received_events: self.received_events.load(Ordering::SeqCst),
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }

    /// Starts the hardened Falcosidekick webhook listener strictly on `127.0.0.1` (`bind_address`
    /// must equal `"127.0.0.1"`; any non-loopback address is rejected).
    pub async fn start(
        &self,
        bind_address: &str,
        port: u16,
        auth_token: Option<RedactedSecret>,
        default_cluster_id: ClusterId,
        notify_tx: Option<mpsc::Sender<(ClusterId, Vec<RuntimeSecurityAlert>)>>,
    ) -> Result<FalcoWebhookReceiverState, AppError> {
        self.start_with_io_timeout(
            bind_address,
            port,
            auth_token,
            default_cluster_id,
            notify_tx,
            DEFAULT_FALCO_WEBHOOK_IO_TIMEOUT,
        )
        .await
    }

    /// Starts the webhook listener with a custom per-connection I/O timeout (useful for
    /// deterministic timeout regression tests).
    pub async fn start_with_io_timeout(
        &self,
        bind_address: &str,
        port: u16,
        auth_token: Option<RedactedSecret>,
        default_cluster_id: ClusterId,
        notify_tx: Option<mpsc::Sender<(ClusterId, Vec<RuntimeSecurityAlert>)>>,
        io_timeout: Duration,
    ) -> Result<FalcoWebhookReceiverState, AppError> {
        let bind = bind_address.trim();
        if bind != FALCO_WEBHOOK_BIND_ADDR {
            let err = AppError::validation(format!(
                "Falco webhook receiver refuses non-loopback bind_address `{bind}`; only `{FALCO_WEBHOOK_BIND_ADDR}` is permitted"
            ));
            if let Ok(mut g) = self.last_error.write() {
                *g = Some(err.message.clone());
            }
            return Err(err);
        }

        // Serialize start/stop transitions so any prior TcpListener is cleanly dropped first.
        let mut life = self.lifecycle.lock().await;
        let was_restarting = if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(WEBHOOK_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
            true
        } else {
            false
        };
        self.clear_runtime_state();

        let mut bind_attempts = 0_u8;
        let listener = loop {
            match TcpListener::bind((FALCO_WEBHOOK_BIND_ADDR, port)).await {
                Ok(l) => break l,
                Err(err)
                    if was_restarting
                        && port != 0
                        && err.kind() == std::io::ErrorKind::AddrInUse
                        && bind_attempts < 8 =>
                {
                    bind_attempts += 1;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(err) => {
                    let msg = format!(
                        "failed binding Falco webhook receiver on {FALCO_WEBHOOK_BIND_ADDR}:{port}: {err}"
                    );
                    if let Ok(mut g) = self.last_error.write() {
                        *g = Some(msg.clone());
                    }
                    return Err(AppError::new(ErrorKind::Network, msg));
                }
            }
        };

        let local_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);

        let effective_token = match auth_token
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            Some(configured) => {
                if configured.len() < MIN_FALCO_WEBHOOK_TOKEN_LEN {
                    return Err(AppError::validation(format!(
                        "Falco webhook auth_token must be at least {MIN_FALCO_WEBHOOK_TOKEN_LEN} characters"
                    )));
                }
                configured
            }
            None => generate_webhook_bearer_token()?,
        };
        let auth_secret = Arc::new(RedactedSecret::new(effective_token));

        let token = CancellationToken::new();
        if let Ok(mut g) = self.cancel.write() {
            *g = Some(token.clone());
        }
        if let Ok(mut g) = self.bind_address.write() {
            *g = FALCO_WEBHOOK_BIND_ADDR.to_owned();
        }
        if let Ok(mut g) = self.last_error.write() {
            *g = None;
        }
        if let Ok(mut g) = self.auth_token.write() {
            *g = Some((*auth_secret).clone());
        }
        self.bound_port
            .store(u32::from(local_port), Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);

        let ring = Arc::clone(&self.ring);
        let received_events = Arc::clone(&self.received_events);
        let conn_semaphore = Arc::new(Semaphore::new(MAX_FALCO_WEBHOOK_CONNECTIONS));
        let loop_token = token.clone();
        self.active_listeners.fetch_add(1, Ordering::AcqRel);
        let listener_guard = ListenerCountGuard(Arc::clone(&self.active_listeners));

        let accept_task = tokio::spawn(async move {
            let _listener_guard = listener_guard;
            loop {
                tokio::select! {
                    biased;
                    () = loop_token.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            tokio::select! {
                                biased;
                                () = loop_token.cancelled() => break,
                                _ = tokio::time::timeout(
                                    WEBHOOK_REJECT_WRITE_TIMEOUT,
                                    write_http_json_response(
                                        &mut stream,
                                        "503 Service Unavailable",
                                        "{\"error\":\"too many concurrent Falco webhook connections\"}",
                                    ),
                                ) => {}
                            }
                            continue;
                        };

                        let auth = Arc::clone(&auth_secret);
                        let ring_conn = Arc::clone(&ring);
                        let counter_conn = Arc::clone(&received_events);
                        let cluster_conn = default_cluster_id.clone();
                        let notify_conn = notify_tx.clone();
                        let conn_cancel = loop_token.child_token();

                        tokio::spawn(async move {
                            let _permit = permit;
                            drop(
                                handle_webhook_connection(
                                    stream,
                                    local_port,
                                    auth,
                                    ring_conn,
                                    counter_conn,
                                    cluster_conn,
                                    notify_conn,
                                    conn_cancel,
                                    io_timeout,
                                )
                                .await,
                            );
                        });
                    }
                }
            }
            drop(listener);
        });

        *life = Some(WebhookRunningHandle {
            cancel: token,
            accept_task,
        });
        drop(life);

        Ok(self.status())
    }

    fn clear_runtime_state(&self) {
        if let Ok(mut g) = self.cancel.write()
            && let Some(tok) = g.take()
        {
            tok.cancel();
        }
        if let Ok(mut g) = self.auth_token.write() {
            *g = None;
        }
        self.running.store(false, Ordering::SeqCst);
        self.bound_port.store(0, Ordering::SeqCst);
    }

    /// Stops the Falco webhook receiver asynchronously and awaits accept-loop shutdown so the
    /// bound loopback TCP port is released before returning.
    pub async fn stop_async(&self) -> FalcoWebhookReceiverState {
        let mut life = self.lifecycle.lock().await;
        if let Some(mut prev) = life.take() {
            prev.cancel.cancel();
            if tokio::time::timeout(WEBHOOK_SHUTDOWN_WAIT_TIMEOUT, &mut prev.accept_task)
                .await
                .is_err()
            {
                prev.accept_task.abort();
            }
        }
        self.clear_runtime_state();
        self.status()
    }

    /// Stops the Falco webhook receiver synchronously by cancelling its token.
    pub fn stop(&self) -> FalcoWebhookReceiverState {
        self.clear_runtime_state();
        self.status()
    }
}

fn generate_webhook_bearer_token() -> Result<String, AppError> {
    let mut entropy = [0_u8; 32];
    fill_os_random(&mut entropy)?;
    let mut hasher = Sha256Hasher::new();
    hasher.update(&entropy);
    let seq = WEBHOOK_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    Ok(hasher.finalize_hex())
}

enum WebhookHttpReadStatus {
    Incomplete,
    Complete(usize),
    TooLarge,
    Malformed,
}

enum ChunkedDecodeStatus {
    Incomplete,
    Complete { decoded: Vec<u8>, consumed: usize },
    TooLarge,
    Malformed,
}

fn has_chunked_transfer_encoding(headers: &str) -> bool {
    headers.lines().skip(1).any(|line| {
        let Some((k, v)) = line.split_once(':') else {
            return false;
        };
        k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    })
}

/// Incrementally decodes an HTTP/1.1 `Transfer-Encoding: chunked` body with a strict decoded byte
/// ceiling (`MAX_FALCO_WEBHOOK_BODY_BYTES`, `BUG-P5-25`).
fn decode_http_chunked_body(raw: &[u8], max_decoded_bytes: usize) -> ChunkedDecodeStatus {
    let mut decoded = Vec::new();
    let mut pos = 0_usize;

    loop {
        let rest = &raw[pos..];
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            // Bound chunk-size header line against slowloris abuse.
            return if rest.len() > 4096 {
                ChunkedDecodeStatus::TooLarge
            } else {
                ChunkedDecodeStatus::Incomplete
            };
        };

        let Ok(size_line) = std::str::from_utf8(&rest[..crlf]) else {
            return ChunkedDecodeStatus::Malformed;
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return ChunkedDecodeStatus::Malformed;
        }
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return ChunkedDecodeStatus::TooLarge;
        };
        pos = pos.saturating_add(crlf + 2);

        if chunk_len == 0 {
            // Terminating chunk: consume optional trailers until `\r\n` (or immediate `\r\n`).
            let trailer_rest = &raw[pos..];
            if trailer_rest.starts_with(b"\r\n") {
                return ChunkedDecodeStatus::Complete {
                    decoded,
                    consumed: pos + 2,
                };
            }
            if let Some(end_trailers) = trailer_rest.windows(4).position(|w| w == b"\r\n\r\n") {
                return ChunkedDecodeStatus::Complete {
                    decoded,
                    consumed: pos + end_trailers + 4,
                };
            }
            return if trailer_rest.len() > MAX_FALCO_WEBHOOK_HEADER_BYTES {
                ChunkedDecodeStatus::TooLarge
            } else {
                ChunkedDecodeStatus::Incomplete
            };
        }

        if decoded.len().saturating_add(chunk_len) > max_decoded_bytes {
            return ChunkedDecodeStatus::TooLarge;
        }

        let needed = chunk_len.saturating_add(2);
        if raw.len().saturating_sub(pos) < needed {
            return ChunkedDecodeStatus::Incomplete;
        }
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return ChunkedDecodeStatus::Malformed;
        }

        decoded.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos = pos.saturating_add(needed);
    }
}

fn inspect_webhook_http_buffer(buf: &[u8]) -> WebhookHttpReadStatus {
    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_FALCO_WEBHOOK_HEADER_BYTES {
            return WebhookHttpReadStatus::TooLarge;
        }
        return WebhookHttpReadStatus::Incomplete;
    };

    if header_end > MAX_FALCO_WEBHOOK_HEADER_BYTES {
        return WebhookHttpReadStatus::TooLarge;
    }

    let Ok(headers) = std::str::from_utf8(&buf[..header_end]) else {
        return WebhookHttpReadStatus::Complete(header_end);
    };

    let body_start = header_end + 4;
    if has_chunked_transfer_encoding(headers) {
        return match decode_http_chunked_body(&buf[body_start..], MAX_FALCO_WEBHOOK_BODY_BYTES) {
            ChunkedDecodeStatus::Complete { consumed, .. } => {
                WebhookHttpReadStatus::Complete(body_start + consumed)
            }
            ChunkedDecodeStatus::Incomplete => WebhookHttpReadStatus::Incomplete,
            ChunkedDecodeStatus::TooLarge => WebhookHttpReadStatus::TooLarge,
            ChunkedDecodeStatus::Malformed => WebhookHttpReadStatus::Malformed,
        };
    }

    let content_len = headers.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
        } else {
            None
        }
    });

    if let Some(len) = content_len {
        if len > MAX_FALCO_WEBHOOK_BODY_BYTES {
            return WebhookHttpReadStatus::TooLarge;
        }
        let received_body = buf.len().saturating_sub(body_start);
        if received_body > MAX_FALCO_WEBHOOK_BODY_BYTES {
            return WebhookHttpReadStatus::TooLarge;
        }
        if received_body >= len {
            return WebhookHttpReadStatus::Complete(body_start + len);
        }
        return WebhookHttpReadStatus::Incomplete;
    }

    let received_body = buf.len().saturating_sub(body_start);
    if received_body > MAX_FALCO_WEBHOOK_BODY_BYTES {
        return WebhookHttpReadStatus::TooLarge;
    }
    WebhookHttpReadStatus::Incomplete
}

fn is_allowed_loopback_host(host: &str, bound_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1"
        || h == "localhost"
        || h == "[::1]"
        || h == format!("127.0.0.1:{bound_port}")
        || h == format!("localhost:{bound_port}")
        || h == format!("[::1]:{bound_port}")
}

async fn write_http_json_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
) -> Result<(), std::io::Error> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    // Half-close write side with TCP FIN so clients reliably read error responses before close.
    drop(stream.shutdown().await);
    Ok(())
}

/// Briefly drains remaining unread request bytes (bounded in time and size) after sending an
/// early 4xx response so closing the socket on Windows Winsock does not emit a TCP RST that
/// discards the unread response from the client's loopback receive buffer.
async fn drain_unread_request_bounded(stream: &mut TcpStream, cancel: &CancellationToken) {
    const MAX_DRAIN_BYTES: usize = 512 * 1024;
    const DRAIN_TIMEOUT: Duration = Duration::from_millis(150);

    let mut discard = [0_u8; 8192];
    let mut drained = 0_usize;
    drop(tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        res = tokio::time::timeout(DRAIN_TIMEOUT, async {
            while drained < MAX_DRAIN_BYTES {
                match stream.read(&mut discard).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained = drained.saturating_add(n),
                }
            }
        }) => res,
    });
}

async fn write_http_json_cancellable(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    io_timeout: Duration,
    cancel: &CancellationToken,
) {
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        _ = tokio::time::timeout(
            io_timeout,
            write_http_json_response(stream, status, body),
        ) => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_webhook_connection(
    mut stream: TcpStream,
    bound_port: u16,
    expected_token: Arc<RedactedSecret>,
    ring: Arc<RuntimeAlertRing>,
    received_events: Arc<AtomicU64>,
    default_cluster_id: ClusterId,
    notify_tx: Option<mpsc::Sender<(ClusterId, Vec<RuntimeSecurityAlert>)>>,
    cancel: CancellationToken,
    io_timeout: Duration,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let mut too_large = false;
    let mut malformed = false;
    let mut exact_end: Option<usize> = None;

    let read_outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(io_timeout, async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                match inspect_webhook_http_buffer(&buf) {
                    WebhookHttpReadStatus::Complete(end_idx) => {
                        exact_end = Some(end_idx);
                        break;
                    }
                    WebhookHttpReadStatus::TooLarge => {
                        too_large = true;
                        break;
                    }
                    WebhookHttpReadStatus::Malformed => {
                        malformed = true;
                        break;
                    }
                    WebhookHttpReadStatus::Incomplete => {}
                }
            }
            Ok::<(), std::io::Error>(())
        }) => res,
    };

    match read_outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            write_http_json_cancellable(
                &mut stream,
                "408 Request Timeout",
                "{\"error\":\"Falco webhook request timed out\"}",
                io_timeout,
                &cancel,
            )
            .await;
            return Ok(());
        }
    }

    if too_large {
        write_http_json_cancellable(
            &mut stream,
            "413 Payload Too Large",
            "{\"error\":\"Falco webhook payload exceeds 256 KiB limit\"}",
            io_timeout,
            &cancel,
        )
        .await;
        drain_unread_request_bounded(&mut stream, &cancel).await;
        return Ok(());
    }

    if malformed {
        write_http_json_cancellable(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"malformed chunked HTTP body\"}",
            io_timeout,
            &cancel,
        )
        .await;
        drain_unread_request_bounded(&mut stream, &cancel).await;
        return Ok(());
    }

    if buf.is_empty() {
        return Ok(());
    }

    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        write_http_json_cancellable(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"malformed HTTP request\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("");
    if !method.eq_ignore_ascii_case("POST") {
        write_http_json_cancellable(
            &mut stream,
            "405 Method Not Allowed",
            "{\"error\":\"only POST is permitted on Falco webhook endpoint\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    let mut host_header: Option<&str> = None;
    let mut auth_header: Option<&str> = None;
    let mut cluster_header: Option<&str> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("host") {
                host_header = Some(v_trim);
            } else if k_trim.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v_trim);
            } else if k_trim.eq_ignore_ascii_case("x-clustivo-cluster") && !v_trim.is_empty() {
                cluster_header = Some(v_trim);
            }
        }
    }

    let Some(host) = host_header else {
        write_http_json_cancellable(
            &mut stream,
            "403 Forbidden",
            "{\"error\":\"missing Host header on loopback Falco webhook\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    };
    if !is_allowed_loopback_host(host, bound_port) {
        write_http_json_cancellable(
            &mut stream,
            "403 Forbidden",
            "{\"error\":\"disallowed Host header on loopback Falco webhook\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    // Constant-time Bearer token check.
    let provided_token = auth_header.and_then(|val| {
        let (scheme, tok) = val.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim())
    });
    let expected_bytes = expected_token.expose_secret().as_bytes();
    let authorized =
        provided_token.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected_bytes));
    if !authorized {
        write_http_json_cancellable(
            &mut stream,
            "401 Unauthorized",
            "{\"error\":\"missing or invalid Bearer token\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    let body_start = header_end + 4;
    let body_end = exact_end.unwrap_or(buf.len()).min(buf.len());
    let decoded_chunked: Option<Vec<u8>> = if has_chunked_transfer_encoding(&header_text) {
        match decode_http_chunked_body(&buf[body_start..body_end], MAX_FALCO_WEBHOOK_BODY_BYTES) {
            ChunkedDecodeStatus::Complete { decoded, .. } => Some(decoded),
            ChunkedDecodeStatus::TooLarge => {
                write_http_json_cancellable(
                    &mut stream,
                    "413 Payload Too Large",
                    "{\"error\":\"Falco webhook payload exceeds 256 KiB limit\"}",
                    io_timeout,
                    &cancel,
                )
                .await;
                return Ok(());
            }
            ChunkedDecodeStatus::Malformed | ChunkedDecodeStatus::Incomplete => {
                write_http_json_cancellable(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"malformed or incomplete chunked HTTP body\"}",
                    io_timeout,
                    &cancel,
                )
                .await;
                return Ok(());
            }
        }
    } else {
        None
    };
    let body_bytes: &[u8] = decoded_chunked
        .as_deref()
        .unwrap_or(&buf[body_start..body_end]);
    if body_bytes.len() > MAX_FALCO_WEBHOOK_BODY_BYTES {
        write_http_json_cancellable(
            &mut stream,
            "413 Payload Too Large",
            "{\"error\":\"Falco webhook payload exceeds 256 KiB limit\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    let body_str = String::from_utf8_lossy(body_bytes);
    let target_cluster = match cluster_header {
        Some(raw) => {
            let Some(valid_cid) = validate_webhook_cluster_id(raw) else {
                write_http_json_cancellable(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"invalid X-Clustivo-Cluster header (must be 1..=128 non-control chars)\"}",
                    io_timeout,
                    &cancel,
                )
                .await;
                return Ok(());
            };
            valid_cid
        }
        None => resolve_cluster_from_json(&body_str).unwrap_or(default_cluster_id),
    };

    let parsed_alerts = parse_webhook_payload_alerts(&target_cluster, &body_str);
    if parsed_alerts.is_empty() {
        write_http_json_cancellable(
            &mut stream,
            "400 Bad Request",
            "{\"error\":\"payload did not contain a valid Falco JSON alert\"}",
            io_timeout,
            &cancel,
        )
        .await;
        return Ok(());
    }

    let ingested = parsed_alerts.len();
    ring.push_alerts(&target_cluster, parsed_alerts.clone());
    received_events.fetch_add(ingested as u64, Ordering::SeqCst);

    if let Some(tx) = notify_tx {
        drop(
            tokio::time::timeout(
                WEBHOOK_NOTIFY_SEND_TIMEOUT,
                tx.send((target_cluster, parsed_alerts)),
            )
            .await,
        );
    }

    let resp_body = format!("{{\"status\":\"accepted\",\"ingested\":{ingested}}}");
    write_http_json_cancellable(&mut stream, "200 OK", &resp_body, io_timeout, &cancel).await;
    Ok(())
}

fn resolve_cluster_from_json(body_str: &str) -> Option<ClusterId> {
    let val: Value = serde_json::from_str(body_str.trim()).ok()?;
    let cluster = val
        .get("output_fields")
        .and_then(|f| f.get("k8s.cluster.name"))
        .and_then(Value::as_str)
        .or_else(|| val.get("cluster").and_then(Value::as_str))?;
    validate_webhook_cluster_id(cluster)
}

fn parse_webhook_payload_alerts(
    cluster_id: &ClusterId,
    body_str: &str,
) -> Vec<RuntimeSecurityAlert> {
    let trimmed = body_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut alerts = Vec::new();
    if let Some(single) = parse_falco_event_json(
        cluster_id,
        RuntimeSecuritySource::FalcosidekickWebhook,
        trimmed,
    ) {
        alerts.push(single);
    } else if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) {
        for item in items {
            let item_str = item.to_string();
            if let Some(parsed) = parse_falco_event_json(
                cluster_id,
                RuntimeSecuritySource::FalcosidekickWebhook,
                &item_str,
            ) {
                alerts.push(parsed);
            }
        }
    }

    for alert in &mut alerts {
        let cid = alert.cluster_id.clone();
        redact_runtime_alert_in_place(alert, &cid);
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
        RuntimeAlertCategory, SecuritySeverity,
    };
    use serde_json::json;

    fn sample_alert(
        cluster: &str,
        rule: &str,
        ns: &str,
        msg: &str,
        ts: i64,
    ) -> RuntimeSecurityAlert {
        RuntimeSecurityAlert {
            id: format!("alert-{rule}-{ts}"),
            cluster_id: ClusterId::from(cluster),
            source: RuntimeSecuritySource::FalcosidekickWebhook,
            category: RuntimeAlertCategory::UnexpectedShell,
            severity: SecuritySeverity::High,
            rule_name: rule.to_owned(),
            message: msg.to_owned(),
            namespace: Some(ns.to_owned()),
            pod_name: Some("api-0".to_owned()),
            container_name: Some("api".to_owned()),
            process_binary: Some("/bin/sh".to_owned()),
            action_taken: Some("Alert".to_owned()),
            timestamp_epoch_ms: ts,
            occurrence_count: 1,
        }
    }

    async fn send_raw_http_request(port: u16, raw_request: &[u8]) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // Ignore early write errors when server closes connection early (e.g. 413 Payload Too Large).
        drop(stream.write_all(raw_request).await);
        drop(stream.flush().await);
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp))
            .await
            .expect("HTTP response should arrive promptly")
            .unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[test]
    fn runtime_alert_ring_enforces_2000_cap_and_redacts_secrets() {
        let ring = RuntimeAlertRing::new();
        let cid = ClusterId::from("prod-1");

        let mut batch = Vec::with_capacity(MAX_RUNTIME_ALERTS + 250);
        for i in 0..(MAX_RUNTIME_ALERTS + 250) {
            batch.push(sample_alert(
                "prod-1",
                &format!("rule-{i}"),
                if i % 2 == 0 { "payments" } else { "default" },
                &format!("Shell spawned with Bearer super-secret-jwt-{i} password=hunter2"),
                1_750_000_000_000 + i as i64,
            ));
        }

        ring.push_alerts(&cid, batch);
        assert_eq!(ring.len_for_cluster(&cid), MAX_RUNTIME_ALERTS);

        let all = ring.list_alerts(&cid, None);
        assert_eq!(all.len(), MAX_RUNTIME_ALERTS);
        assert!(
            all.iter()
                .all(|a| !a.message.contains("super-secret-jwt-") && !a.message.contains("hunter2")),
            "all stored runtime alert messages must be secret-redacted"
        );
        assert!(all.iter().all(|a| a.message.contains("[REDACTED]")));

        let payments_only = ring.list_alerts(&cid, Some("payments"));
        assert!(!payments_only.is_empty());
        assert!(
            payments_only
                .iter()
                .all(|a| a.namespace.as_deref() == Some("payments"))
        );

        ring.clear_cluster(&cid);
        assert_eq!(ring.len_for_cluster(&cid), 0);
    }

    #[test]
    fn build_runtime_security_report_combines_tetragon_crds_alerts_and_sources() {
        let cid = ClusterId::from("prod-eu");
        let ring = RuntimeAlertRing::new();
        ring.push_alerts(
            &cid,
            vec![sample_alert(
                "prod-eu",
                "Terminal shell in container",
                "payments",
                "Shell spawned",
                1_750_000_001_000,
            )],
        );

        let tp_kind = ResourceKindRef {
            group: "cilium.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "TracingPolicy".to_owned(),
            plural: "tracingpolicies".to_owned(),
            namespaced: false,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        let tp_rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: tp_kind.clone(),
                namespace: None,
                name: "block-shadow-read".to_owned(),
                uid: ResourceUid::from("uid-tp-1"),
            },
            summary_json: Some(Arc::new(json!({
                "spec": {
                    "kprobes": [{
                        "call": "security_file_open",
                        "selectors": [{
                            "matchActions": [{ "action": "Sigkill" }]
                        }]
                    }]
                }
            }))),
            ..ResourceRecord::default()
        };

        let mut resources_by_kind = BTreeMap::new();
        resources_by_kind.insert(tp_kind.canonical_key(), Arc::new(vec![tp_rec]));

        let snapshot = ClusterSnapshot {
            cluster_id: cid.clone(),
            cluster_name: "prod-eu".to_owned(),
            resources_by_kind,
            ..ClusterSnapshot::default()
        };

        let webhook_state = FalcoWebhookReceiverState {
            running: true,
            bind_address: FALCO_WEBHOOK_BIND_ADDR.to_owned(),
            port: 8790,
            received_events: 1,
            last_error: None,
        };

        let report = build_runtime_security_report(
            &cid,
            Some(&snapshot),
            &ring,
            webhook_state,
            Some("payments"),
            1_750_000_002_000,
        );
        assert_eq!(report.tracing_policies.len(), 1);
        assert!(report.tracing_policies[0].enforces_sigkill);
        assert_eq!(report.alerts.len(), 1);
        assert!(
            report
                .detected_sources
                .contains(&RuntimeSecuritySource::TetragonCrd)
        );
        assert!(
            report
                .detected_sources
                .contains(&RuntimeSecuritySource::FalcosidekickWebhook)
        );
    }

    #[tokio::test]
    async fn falco_webhook_receiver_enforces_loopback_auth_size_cap_and_clean_shutdown() {
        let ring = Arc::new(RuntimeAlertRing::new());
        let receiver = FalcoWebhookReceiver::new(Arc::clone(&ring));
        let cid = ClusterId::from("staging-1");

        // 1. Refuse any non-loopback bind address.
        for bad_bind in ["0.0.0.0", "192.168.1.5", "::"] {
            let err = receiver
                .start(bad_bind, 0, None, cid.clone(), None)
                .await
                .unwrap_err();
            assert_eq!(err.kind, ErrorKind::Validation);
        }

        // 2. Start on loopback with auto-generated OS-CSPRNG Bearer token.
        let (notify_tx, mut notify_rx) = mpsc::channel(8);
        let state = receiver
            .start(
                FALCO_WEBHOOK_BIND_ADDR,
                0,
                None,
                cid.clone(),
                Some(notify_tx),
            )
            .await
            .unwrap();
        assert!(state.running);
        assert_eq!(state.bind_address, FALCO_WEBHOOK_BIND_ADDR);
        assert_ne!(state.port, 0);
        assert_eq!(receiver.active_listener_count(), 1);

        let token = receiver
            .active_auth_token()
            .expect("auto-generated Bearer token must be available");
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

        let payload = serde_json::to_string(&json!({
            "rule": "Terminal shell in container",
            "priority": "Warning",
            "time": "2026-01-01T00:00:10Z",
            "output": "Shell spawned in pod with Bearer my-leaked-token-99999",
            "output_fields": {
                "k8s.ns.name": "payments",
                "k8s.pod.name": "checkout-0",
                "container.name": "api",
                "proc.exepath": "/bin/sh"
            }
        }))
        .unwrap();

        // 3. Missing Bearer token -> 401 Unauthorized.
        let req_no_auth = format!(
            "POST /falco HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{}",
            state.port,
            payload.len(),
            payload
        );
        let resp_no_auth = send_raw_http_request(state.port, req_no_auth.as_bytes()).await;
        assert!(
            resp_no_auth.starts_with("HTTP/1.1 401 Unauthorized"),
            "expected 401 on missing token, got: {resp_no_auth}"
        );

        // 4. Wrong Bearer token -> 401 Unauthorized.
        let req_wrong_auth = format!(
            "POST /falco HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer wrong-token\r\nContent-Length: {}\r\n\r\n{}",
            state.port,
            payload.len(),
            payload
        );
        let resp_wrong = send_raw_http_request(state.port, req_wrong_auth.as_bytes()).await;
        assert!(
            resp_wrong.starts_with("HTTP/1.1 401 Unauthorized"),
            "expected 401 on wrong token, got: {resp_wrong}"
        );

        // 5. Valid Bearer token -> 200 OK, alert stored (redacted), counter incremented, notified.
        let req_ok = format!(
            "POST /falco HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{}",
            state.port,
            payload.len(),
            payload
        );
        let resp_ok = send_raw_http_request(state.port, req_ok.as_bytes()).await;
        assert!(
            resp_ok.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK on valid token, got: {resp_ok}"
        );
        assert_eq!(receiver.status().received_events, 1);

        let (notified_cid, notified_alerts) =
            tokio::time::timeout(Duration::from_secs(2), notify_rx.recv())
                .await
                .expect("expected webhook notification")
                .expect("notification channel open");
        assert_eq!(notified_cid, cid);
        assert_eq!(notified_alerts.len(), 1);
        assert!(!notified_alerts[0].message.contains("my-leaked-token-99999"));

        let stored = ring.list_alerts(&cid, Some("payments"));
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].pod_name.as_deref(), Some("checkout-0"));
        assert!(!stored[0].message.contains("my-leaked-token-99999"));

        // 6. Oversized payload (> 256 KiB) -> 413 Payload Too Large.
        let oversized_len = MAX_FALCO_WEBHOOK_BODY_BYTES + 1;
        let req_huge_headers = format!(
            "POST /falco HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Length: {oversized_len}\r\n\r\n",
            state.port
        );
        let resp_413 = send_raw_http_request(state.port, req_huge_headers.as_bytes()).await;
        assert!(
            resp_413.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 on >256 KiB payload, got: {resp_413}"
        );

        // 7. Clean shutdown releases listener and clears running state.
        let stopped = receiver.stop_async().await;
        assert!(!stopped.running);
        assert_eq!(stopped.port, 0);
        assert_eq!(receiver.active_listener_count(), 0);
        assert!(receiver.active_auth_token().is_none());
    }

    #[tokio::test]
    async fn dr34_and_dr41_cluster_cap_missing_host_short_token_and_extra_field_redaction() {
        let ring = Arc::new(RuntimeAlertRing::new());
        // DR-34: Cap distinct clusters at MAX_RUNTIME_ALERT_CLUSTERS (64).
        for i in 0..(MAX_RUNTIME_ALERT_CLUSTERS + 12) {
            let cid = ClusterId::from(format!("cluster-{i:03}"));
            let mut alert = sample_alert(
                &format!("cluster-{i:03}"),
                "rule Bearer secret-rule-tok-123",
                "default",
                "msg",
                1_750_000_000_000 + i as i64,
            );
            alert.process_binary = Some("/usr/bin/curl Bearer secret-proc-tok-456".to_owned());
            alert.action_taken = Some("password=secret-action-789".to_owned());
            ring.push_alerts(&cid, vec![alert]);
        }
        let distinct = ring.alerts_by_cluster.read().unwrap().len();
        assert_eq!(distinct, MAX_RUNTIME_ALERT_CLUSTERS);
        let newest = ClusterId::from(format!("cluster-{:03}", MAX_RUNTIME_ALERT_CLUSTERS + 11));
        let stored = ring.list_alerts(&newest, None);
        assert_eq!(stored.len(), 1);
        // DR-41: Extra alert fields are scrubbed.
        assert!(!stored[0].rule_name.contains("secret-rule-tok-123"));
        assert!(
            !stored[0]
                .process_binary
                .as_deref()
                .unwrap_or("")
                .contains("secret-proc-tok-456")
        );
        assert!(
            !stored[0]
                .action_taken
                .as_deref()
                .unwrap_or("")
                .contains("secret-action-789")
        );

        let receiver = FalcoWebhookReceiver::new(Arc::clone(&ring));
        let cid = ClusterId::from("default-cluster");
        // DR-41: Explicit short token (< 16 chars) rejected.
        let short_err = receiver
            .start(
                FALCO_WEBHOOK_BIND_ADDR,
                0,
                Some(RedactedSecret::new("short-tok")),
                cid.clone(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(short_err.kind, ErrorKind::Validation);

        let state = receiver
            .start(
                FALCO_WEBHOOK_BIND_ADDR,
                0,
                Some(RedactedSecret::new("strong-falco-token-123456")),
                cid,
                None,
            )
            .await
            .unwrap();
        let payload = r#"{"rule":"test","priority":"Warning","output":"shell"}"#;
        // DR-41: Missing Host header rejected with 403.
        let no_host = format!(
            "POST /falco HTTP/1.1\r\nAuthorization: Bearer strong-falco-token-123456\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        let resp_no_host = send_raw_http_request(state.port, no_host.as_bytes()).await;
        assert!(
            resp_no_host.starts_with("HTTP/1.1 403 Forbidden"),
            "missing Host header must return 403: {resp_no_host}"
        );

        // DR-34: Overlong X-Clustivo-Cluster header rejected with 400.
        let overlong_cid = "a".repeat(200);
        let bad_cid_req = format!(
            "POST /falco HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer strong-falco-token-123456\r\nX-Clustivo-Cluster: {overlong_cid}\r\nContent-Length: {}\r\n\r\n{}",
            state.port,
            payload.len(),
            payload
        );
        let resp_bad_cid = send_raw_http_request(state.port, bad_cid_req.as_bytes()).await;
        assert!(
            resp_bad_cid.starts_with("HTTP/1.1 400 Bad Request"),
            "overlong X-Clustivo-Cluster must return 400: {resp_bad_cid}"
        );

        receiver.stop_async().await;
    }

    #[test]
    fn aggregate_runtime_alerts_and_detect_agent_pods() {
        let cid = ClusterId::from("sec-1");
        let pod_key = clustivo_types::ObjectKey {
            cluster_id: cid.clone(),
            kind: clustivo_types::ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "api-0".to_owned(),
            uid: clustivo_types::ResourceUid::from("pod-uid-1"),
        };
        let mut snap = ClusterSnapshot {
            cluster_id: cid.clone(),
            ..ClusterSnapshot::default()
        };
        snap.resources_by_kind.insert(
            clustivo_types::ResourceKindRef::pod().canonical_key(),
            Arc::new(vec![
                clustivo_types::ResourceRecord {
                    key: pod_key.clone(),
                    status_phase: "Running".to_owned(),
                    ..clustivo_types::ResourceRecord::default()
                },
                clustivo_types::ResourceRecord {
                    key: clustivo_types::ObjectKey {
                        cluster_id: cid.clone(),
                        kind: clustivo_types::ResourceKindRef::pod(),
                        namespace: Some("falco".to_owned()),
                        name: "falco-abc".to_owned(),
                        uid: clustivo_types::ResourceUid::from("falco-1"),
                    },
                    status_phase: "Running".to_owned(),
                    summary_json: Some(Arc::new(serde_json::json!({
                        "spec": { "containers": [{ "image": "falcosecurity/falco:0.39.0" }] },
                        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
                    }))),
                    ..clustivo_types::ResourceRecord::default()
                },
            ]),
        );

        let agents = super::detect_runtime_agent_pods(&snap);
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].agent, "falco");
        assert!(agents[0].ready);
        assert_eq!(agents[0].image_tag.as_deref(), Some("0.39.0"));

        let mk_alert = |ts: i64| RuntimeSecurityAlert {
            id: format!("a-{ts}"),
            cluster_id: cid.clone(),
            source: RuntimeSecuritySource::FalcoPodLogs,
            severity: clustivo_types::SecuritySeverity::Critical,
            rule_name: "Shell in container".to_owned(),
            namespace: Some("payments".to_owned()),
            pod_name: Some("api-0".to_owned()),
            timestamp_epoch_ms: ts,
            ..RuntimeSecurityAlert::default()
        };
        let grouped = super::aggregate_runtime_alerts(&[mk_alert(10), mk_alert(20)], Some(&snap));
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].count, 2);
        assert_eq!(grouped[0].latest_epoch_ms, 20);
        assert_eq!(grouped[0].object_key.as_ref(), Some(&pod_key));
    }
}

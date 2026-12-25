//! Bounded drop-oldest Pub/Sub push bus (`DaemonEventBus`) for Clustivo's User-Space Daemon.
//!
//! Publishing never awaits: slow clients only lag their own `broadcast::Receiver`, skipping oldest
//! messages and reporting the lag count in [`ServerFrame::PushEvent`]'s `dropped` field. State-like
//! topics replay their retained snapshots immediately upon subscribe so reconnecting GUI windows
//! restore live clusters, port-forwards, MCP status, and Break-Glass countdowns instantaneously.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use clustivo_types::{
    ClusterConnectionState, ClusterId, CoreEvent, PortForwardId, PortForwardState,
    PortForwardStatus,
};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::daemon::protocol::{DaemonPushPayload, DaemonTopic, DaemonTopicSet, ServerFrame};

/// Bounded broadcast ring capacity shared by every subscriber of a [`DaemonEventBus`].
pub const DAEMON_EVENT_BUS_CAPACITY: usize = 256;

/// Broadcast payload: `(monotonic sequence number, push payload)`.
pub type DaemonEventEnvelope = (u64, Arc<DaemonPushPayload>);

/// Returns `true` for state-like topics whose latest snapshot is replayed on subscribe.
#[must_use]
pub const fn is_retained_topic(topic: DaemonTopic) -> bool {
    matches!(
        topic,
        DaemonTopic::DaemonStatus
            | DaemonTopic::ClusterState
            | DaemonTopic::CatalogUpdated
            | DaemonTopic::PortForwards
            | DaemonTopic::McpStatus
            | DaemonTopic::BreakGlassState
            | DaemonTopic::WebServerStatus
    )
}

/// Process-wide daemon push bus with per-topic atomic subscriber counts, `Notify` wakeups,
/// and retained snapshot replay.
pub struct DaemonEventBus {
    tx: broadcast::Sender<DaemonEventEnvelope>,
    next_seq: AtomicU64,
    topic_subscribers: [AtomicUsize; DaemonTopic::ALL.len()],
    retained: StdMutex<HashMap<DaemonTopic, DaemonEventEnvelope>>,
    retained_clusters: StdMutex<BTreeMap<ClusterId, DaemonEventEnvelope>>,
    retained_port_forwards: StdMutex<BTreeMap<PortForwardId, PortForwardStatus>>,
    retained_pf_seq: AtomicU64,
    total_dropped: AtomicU64,
    subscribers_changed: Notify,
}

impl std::fmt::Debug for DaemonEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonEventBus")
            .field("receivers", &self.tx.receiver_count())
            .field("next_seq", &self.next_seq.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for DaemonEventBus {
    fn default() -> Self {
        Self::new(DAEMON_EVENT_BUS_CAPACITY)
    }
}

impl DaemonEventBus {
    /// Creates a push bus whose broadcast ring holds at most `capacity` (`>= 1`) events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _rx) = broadcast::channel(capacity.max(1));
        Self {
            tx,
            next_seq: AtomicU64::new(1),
            topic_subscribers: std::array::from_fn(|_| AtomicUsize::new(0)),
            retained: StdMutex::new(HashMap::new()),
            retained_clusters: StdMutex::new(BTreeMap::new()),
            retained_port_forwards: StdMutex::new(BTreeMap::new()),
            retained_pf_seq: AtomicU64::new(0),
            total_dropped: AtomicU64::new(0),
            subscribers_changed: Notify::new(),
        }
    }

    /// Publishes `payload` without awaiting and returns its monotonic sequence number.
    pub fn publish(&self, payload: DaemonPushPayload) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let topic = payload.topic();

        match &payload {
            DaemonPushPayload::ClusterState {
                cluster_id, state, ..
            } => {
                let cid = cluster_id.clone();
                let is_disconnected = matches!(state, ClusterConnectionState::Disconnected);
                let envelope = (seq, Arc::new(payload));
                if let Ok(mut clusters) = self.retained_clusters.lock() {
                    if is_disconnected {
                        clusters.remove(&cid);
                    } else {
                        clusters.insert(cid, envelope.clone());
                    }
                }
                drop(self.tx.send(envelope));
                return seq;
            }
            DaemonPushPayload::PortForwardSnapshot(list) => {
                if let Ok(mut pfs) = self.retained_port_forwards.lock() {
                    pfs.clear();
                    for item in list {
                        if item.state != PortForwardState::Stopped {
                            pfs.insert(item.spec.id.clone(), item.clone());
                        }
                    }
                    self.retained_pf_seq.store(seq, Ordering::SeqCst);
                }
                let envelope = (seq, Arc::new(payload));
                drop(self.tx.send(envelope));
                return seq;
            }
            DaemonPushPayload::PortForwardUpdated(status) => {
                if let Ok(mut pfs) = self.retained_port_forwards.lock() {
                    if status.state == PortForwardState::Stopped {
                        pfs.remove(&status.spec.id);
                    } else {
                        pfs.insert(status.spec.id.clone(), status.clone());
                    }
                    self.retained_pf_seq.store(seq, Ordering::SeqCst);
                }
                let envelope = (seq, Arc::new(payload));
                drop(self.tx.send(envelope));
                return seq;
            }
            _ => {}
        }

        let envelope = (seq, Arc::new(payload));
        if is_retained_topic(topic)
            && let Ok(mut guard) = self.retained.lock()
        {
            guard.insert(topic, envelope.clone());
        }
        // `send` returns Err only when there are zero active receivers, which is normal when idle.
        drop(self.tx.send(envelope));
        seq
    }

    /// Evicts any retained cluster state snapshot for `cluster_id`.
    pub fn evict_cluster(&self, cluster_id: &ClusterId) {
        if let Ok(mut clusters) = self.retained_clusters.lock() {
            clusters.remove(cluster_id);
        }
    }

    /// Creates a raw broadcast receiver positioned after the most recently published event.
    #[must_use]
    pub fn subscribe_raw(&self) -> broadcast::Receiver<DaemonEventEnvelope> {
        self.tx.subscribe()
    }

    /// Records `count` events skipped by a lagging subscriber.
    pub fn record_dropped(&self, count: u64) {
        if count > 0 {
            self.total_dropped.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Cumulative count of push events dropped across all lagging subscribers.
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.total_dropped.load(Ordering::Relaxed)
    }

    /// Sum of active topic subscriptions across all [`DaemonTopic`] variants.
    #[must_use]
    pub fn active_topic_subscriber_total(&self) -> usize {
        DaemonTopic::ALL
            .iter()
            .map(|t| self.subscriber_count(*t))
            .sum()
    }

    /// Number of clusters currently held in the retained cluster-state cache.
    #[must_use]
    pub fn retained_cluster_count(&self) -> usize {
        self.retained_clusters.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Number of non-stopped port-forwards currently held in the retained cache.
    #[must_use]
    pub fn retained_port_forward_count(&self) -> usize {
        self.retained_port_forwards
            .lock()
            .map(|g| g.len())
            .unwrap_or(0)
    }

    /// Number of active broadcast receivers (one per subscribed connection).
    #[must_use]
    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Number of connections currently subscribed to `topic`.
    #[must_use]
    pub fn subscriber_count(&self, topic: DaemonTopic) -> usize {
        self.topic_subscribers[topic.index()].load(Ordering::SeqCst)
    }

    /// Returns `true` when at least one connection subscribes to `topic`.
    #[must_use]
    pub fn has_subscribers(&self, topic: DaemonTopic) -> bool {
        self.subscriber_count(topic) > 0
    }

    /// Returns `true` when any connection subscribes to any topic.
    #[must_use]
    pub fn has_any_subscribers(&self) -> bool {
        DaemonTopic::ALL.iter().any(|t| self.has_subscribers(*t))
    }

    /// Resolves the next time per-topic subscriber counts change.
    pub async fn subscribers_changed(&self) {
        self.subscribers_changed.notified().await;
    }

    /// Transitions one connection's topic subscription from `old` to `new`, atomically updating
    /// per-topic counters and waking any listeners awaiting [`Self::subscribers_changed`].
    pub fn update_topic_counts(&self, old: DaemonTopicSet, new: DaemonTopicSet) {
        if old == new {
            return;
        }
        for topic in DaemonTopic::ALL {
            let counter = &self.topic_subscribers[topic.index()];
            match (old.contains(topic), new.contains(topic)) {
                (false, true) => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                (true, false) => {
                    let mut cur = counter.load(Ordering::SeqCst);
                    while cur > 0 {
                        match counter.compare_exchange_weak(
                            cur,
                            cur - 1,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(next) => cur = next,
                        }
                    }
                }
                _ => {}
            }
        }
        self.subscribers_changed.notify_waiters();
    }

    /// Returns retained state snapshots for every topic in `topics`, ordered by sequence number.
    #[must_use]
    pub fn retained_for(&self, topics: DaemonTopicSet) -> Vec<DaemonEventEnvelope> {
        let mut out = Vec::new();
        if let Ok(guard) = self.retained.lock() {
            for (topic, env) in guard.iter() {
                if topics.contains(*topic) {
                    out.push(env.clone());
                }
            }
        }
        if topics.contains(DaemonTopic::ClusterState)
            && let Ok(clusters) = self.retained_clusters.lock()
        {
            for env in clusters.values() {
                out.push(env.clone());
            }
        }
        if topics.contains(DaemonTopic::PortForwards) {
            let pf_seq = self.retained_pf_seq.load(Ordering::SeqCst);
            if pf_seq > 0
                && let Ok(pfs) = self.retained_port_forwards.lock()
            {
                let snapshot: Vec<PortForwardStatus> = pfs.values().cloned().collect();
                out.push((
                    pf_seq,
                    Arc::new(DaemonPushPayload::PortForwardSnapshot(snapshot)),
                ));
            }
        }
        out.sort_by_key(|(seq, _)| *seq);
        out
    }

    /// Bridges a [`CoreEvent`] observed by the daemon onto the corresponding Pub/Sub topic(s).
    ///
    /// Returns the number of push events published.
    pub fn observe_core_event(&self, event: &CoreEvent) -> usize {
        match event {
            CoreEvent::DaemonStatusUpdated(status) => {
                self.publish(DaemonPushPayload::DaemonStatus(status.clone()));
                1
            }
            CoreEvent::ClusterStateChanged {
                cluster_id,
                state,
                version,
            } => {
                self.publish(DaemonPushPayload::ClusterState {
                    cluster_id: cluster_id.clone(),
                    state: state.clone(),
                    version: version.clone(),
                });
                1
            }
            CoreEvent::CatalogUpdated(entries) => {
                self.publish(DaemonPushPayload::CatalogUpdated(entries.clone()));
                1
            }
            CoreEvent::PortForwardUpdated(status) => {
                self.publish(DaemonPushPayload::PortForwardUpdated((**status).clone()));
                1
            }
            CoreEvent::McpServerStatus(state) => {
                self.publish(DaemonPushPayload::McpStatus(state.clone()));
                1
            }
            CoreEvent::AppErrorLogRecorded(entry) => {
                self.publish(DaemonPushPayload::ErrorLog((**entry).clone()));
                1
            }
            CoreEvent::BreakGlassStateUpdated(states) => {
                self.publish(DaemonPushPayload::BreakGlassState(states.clone()));
                1
            }
            CoreEvent::WebServerStatusUpdated(state) => {
                self.publish(DaemonPushPayload::WebServerStatus(state.clone()));
                1
            }
            CoreEvent::RuntimeSecurityAlertsBatch { cluster_id, alerts } => {
                self.publish(DaemonPushPayload::RuntimeSecurityAlerts {
                    cluster_id: cluster_id.clone(),
                    alerts: alerts.clone(),
                });
                1
            }
            _ => 0,
        }
    }
}

/// RAII per-connection push subscription managing the topic bitmask, broadcast forwarder task,
/// and per-topic subscriber accounting.
///
/// Dropping this guard cancels and aborts the forwarder task and decrements every subscribed topic
/// counter so disconnecting clients never leak bus state.
pub struct ConnectionSubscription {
    bus: Arc<DaemonEventBus>,
    topics: DaemonTopicSet,
    topics_tx: watch::Sender<DaemonTopicSet>,
    forwarder: Option<tokio::task::JoinHandle<()>>,
    cancel: CancellationToken,
}

impl ConnectionSubscription {
    /// Creates an empty subscription tied to `parent_cancel`.
    #[must_use]
    pub fn new(bus: Arc<DaemonEventBus>, parent_cancel: &CancellationToken) -> Self {
        let (topics_tx, _rx) = watch::channel(DaemonTopicSet::EMPTY);
        Self {
            bus,
            topics: DaemonTopicSet::EMPTY,
            topics_tx,
            forwarder: None,
            cancel: parent_cancel.child_token(),
        }
    }

    /// Currently active subscribed topic set.
    #[must_use]
    pub const fn topics(&self) -> DaemonTopicSet {
        self.topics
    }

    /// Subscribes to `topics` (an empty set selects [`DaemonTopicSet::all`]).
    ///
    /// Returns retained snapshots for newly added topics so the caller can replay them in order
    /// right after sending `SubscriptionAck`.
    pub fn subscribe(
        &mut self,
        topics: DaemonTopicSet,
        out_tx: &mpsc::Sender<ServerFrame>,
    ) -> Vec<DaemonEventEnvelope> {
        let requested = if topics.is_empty() {
            DaemonTopicSet::all()
        } else {
            topics
        };
        let added = requested.difference(self.topics);
        let next = self.topics.union(added);
        self.set_topics(next, out_tx);
        self.bus.retained_for(added)
    }

    /// Unsubscribes from `topics` (an empty set unsubscribes from all topics).
    pub fn unsubscribe(&mut self, topics: DaemonTopicSet, out_tx: &mpsc::Sender<ServerFrame>) {
        let removed = if topics.is_empty() {
            DaemonTopicSet::all()
        } else {
            topics
        };
        let next = self.topics.difference(removed);
        self.set_topics(next, out_tx);
    }

    fn set_topics(&mut self, next: DaemonTopicSet, out_tx: &mpsc::Sender<ServerFrame>) {
        let prev = self.topics;
        self.topics = next;
        self.topics_tx.send_replace(next);
        self.bus.update_topic_counts(prev, next);
        if next.is_empty() {
            self.stop_forwarder();
        } else if self.forwarder.is_none() {
            let rx = self.bus.subscribe_raw();
            let topics_rx = self.topics_tx.subscribe();
            let out = out_tx.clone();
            let cancel = self.cancel.child_token();
            let bus = Arc::clone(&self.bus);
            self.forwarder = Some(tokio::spawn(run_push_forwarder_with_bus(
                rx,
                topics_rx,
                out,
                cancel,
                Some(bus),
            )));
        }
    }

    fn stop_forwarder(&mut self) {
        if let Some(handle) = self.forwarder.take() {
            handle.abort();
        }
    }
}

impl Drop for ConnectionSubscription {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.stop_forwarder();
        let prev = self.topics;
        self.topics = DaemonTopicSet::EMPTY;
        self.bus.update_topic_counts(prev, DaemonTopicSet::EMPTY);
    }
}

/// Forwards published events matching `topics_rx` into the client's outbound queue using
/// drop-oldest lag accounting (`PushEvent.dropped`).
pub async fn run_push_forwarder(
    rx: broadcast::Receiver<DaemonEventEnvelope>,
    topics_rx: watch::Receiver<DaemonTopicSet>,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
) {
    run_push_forwarder_with_bus(rx, topics_rx, out_tx, cancel, None).await;
}

/// Variant of [`run_push_forwarder`] that additionally aggregates lag counts into
/// [`DaemonEventBus::total_dropped`] for daemon runtime diagnostics.
pub async fn run_push_forwarder_with_bus(
    mut rx: broadcast::Receiver<DaemonEventEnvelope>,
    topics_rx: watch::Receiver<DaemonTopicSet>,
    out_tx: mpsc::Sender<ServerFrame>,
    cancel: CancellationToken,
    bus: Option<Arc<DaemonEventBus>>,
) {
    let mut dropped: u64 = 0;
    loop {
        let recv = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            recv = rx.recv() => recv,
        };
        match recv {
            Ok((seq, payload)) => {
                if !topics_rx.borrow().contains(payload.topic()) {
                    continue;
                }
                let frame = ServerFrame::PushEvent {
                    seq,
                    dropped: std::mem::take(&mut dropped),
                    payload: Arc::clone(&payload),
                };
                let sent = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    sent = out_tx.send(frame) => sent,
                };
                if sent.is_err() {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                dropped = dropped.saturating_add(skipped);
                if let Some(ref b) = bus {
                    b.record_dropped(skipped);
                    tracing::debug!(
                        skipped,
                        total_dropped = b.total_dropped(),
                        "daemon Pub/Sub subscriber lagged; dropping oldest events"
                    );
                }
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use clustivo_types::{
        AppErrorLogEntry, AppErrorLogOrigin, AppErrorSeverity, AppErrorSource,
        ClusterConnectionState, DaemonStatusInfo, PortForwardSpec, PortForwardTarget,
    };

    use super::*;

    fn sample_pf(id: &str, state: PortForwardState) -> PortForwardStatus {
        PortForwardStatus {
            spec: PortForwardSpec {
                id: PortForwardId::new(id),
                cluster_id: ClusterId::from("dev"),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: "api-0".to_owned(),
                    remote_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 18080,
                friendly_alias: None,
                auto_reconnect: true,
                allow_non_loopback: false,
            },
            bound_local_port: 18080,
            resolved_pod_name: Some("api-0".to_owned()),
            state,
            active_connections: 1,
            bytes_in: 128,
            bytes_out: 256,
            started_at_epoch_ms: 1_766_000_000_000,
            total_connections: 1,
            failed_dials: 0,
            tx_bytes_per_sec: 0,
            rx_bytes_per_sec: 0,
            last_error: None,
        }
    }

    #[tokio::test]
    async fn topic_counters_and_drop_guard_cleanup_accurately() {
        let bus = Arc::new(DaemonEventBus::new(16));
        let cancel = CancellationToken::new();
        let (out_tx, _out_rx) = mpsc::channel(8);

        let mut sub = ConnectionSubscription::new(Arc::clone(&bus), &cancel);
        sub.subscribe(DaemonTopicSet::from(DaemonTopic::PortForwards), &out_tx);
        assert_eq!(bus.subscriber_count(DaemonTopic::PortForwards), 1);
        assert_eq!(bus.subscriber_count(DaemonTopic::ErrorLogs), 0);
        assert_eq!(bus.receiver_count(), 1);

        // Empty subscribe expands to all topics.
        sub.subscribe(DaemonTopicSet::EMPTY, &out_tx);
        assert!(
            DaemonTopic::ALL
                .iter()
                .all(|t| bus.subscriber_count(*t) == 1)
        );

        sub.unsubscribe(DaemonTopicSet::from(DaemonTopic::ErrorLogs), &out_tx);
        assert_eq!(bus.subscriber_count(DaemonTopic::ErrorLogs), 0);
        assert_eq!(bus.subscriber_count(DaemonTopic::PortForwards), 1);

        drop(sub);
        assert!(!bus.has_any_subscribers());
        tokio::time::timeout(Duration::from_secs(2), async {
            while bus.receiver_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("receiver released after guard drop");
    }

    #[test]
    fn retained_replay_includes_multi_cluster_and_port_forwards_but_not_error_logs() {
        let bus = DaemonEventBus::new(16);
        bus.publish(DaemonPushPayload::DaemonStatus(DaemonStatusInfo {
            running: true,
            pid: Some(1234),
            ..DaemonStatusInfo::default()
        }));
        bus.publish(DaemonPushPayload::ClusterState {
            cluster_id: ClusterId::from("alpha"),
            state: ClusterConnectionState::Connected,
            version: Some("v1.35.0".to_owned()),
        });
        bus.publish(DaemonPushPayload::ClusterState {
            cluster_id: ClusterId::from("beta"),
            state: ClusterConnectionState::Connected,
            version: Some("v1.34.0".to_owned()),
        });
        bus.publish(DaemonPushPayload::PortForwardUpdated(sample_pf(
            "pf-1",
            PortForwardState::Active,
        )));
        bus.publish(DaemonPushPayload::PortForwardUpdated(sample_pf(
            "pf-2",
            PortForwardState::Active,
        )));
        bus.publish(DaemonPushPayload::PortForwardUpdated(sample_pf(
            "pf-1",
            PortForwardState::Stopped,
        )));
        bus.publish(DaemonPushPayload::ErrorLog(AppErrorLogEntry {
            id: 1,
            timestamp_epoch_ms: 1_766_000_000_000,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::Core,
            target: "clustivo_core::daemon".to_owned(),
            error_kind: None,
            error_code: None,
            os_errno: None,
            cluster_id: None,
            message: "transient error".to_owned(),
            detail: None,
            callsite: None,
            thread_name: None,
            span_trace: Vec::new(),
            session_id: None,
            app_version: None,
            schema_version: None,
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: None,
            last_seen_epoch_ms: None,
        }));

        let retained = bus.retained_for(DaemonTopicSet::all());
        assert!(
            retained
                .iter()
                .all(|(_, p)| !matches!(p.as_ref(), DaemonPushPayload::ErrorLog(_))),
            "ErrorLogs must never be retained"
        );
        let cluster_states: Vec<_> = retained
            .iter()
            .filter(|(_, p)| matches!(p.as_ref(), DaemonPushPayload::ClusterState { .. }))
            .collect();
        assert_eq!(cluster_states.len(), 2);

        let pf_snap = retained
            .iter()
            .find_map(|(_, p)| match p.as_ref() {
                DaemonPushPayload::PortForwardSnapshot(list) => Some(list),
                _ => None,
            })
            .expect("expected retained PortForwardSnapshot");
        assert_eq!(pf_snap.len(), 1);
        assert_eq!(pf_snap[0].spec.id, PortForwardId::new("pf-2"));
    }

    #[tokio::test]
    async fn slow_subscriber_reports_dropped_lag_count() {
        let bus = Arc::new(DaemonEventBus::new(2));
        let cancel = CancellationToken::new();
        let (out_tx, mut out_rx) = mpsc::channel(1);

        let rx = bus.subscribe_raw();
        let (_topics_tx, topics_rx) =
            watch::channel(DaemonTopicSet::from(DaemonTopic::DaemonStatus));

        // Overflow the 2-slot broadcast ring before starting the forwarder.
        for i in 1..=6u64 {
            bus.publish(DaemonPushPayload::DaemonStatus(DaemonStatusInfo {
                uptime_secs: i,
                ..DaemonStatusInfo::default()
            }));
        }

        let fwd = tokio::spawn(run_push_forwarder_with_bus(
            rx,
            topics_rx,
            out_tx,
            cancel.clone(),
            Some(Arc::clone(&bus)),
        ));
        let first = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("recv timed out")
            .expect("expected push frame");

        match first {
            ServerFrame::PushEvent {
                seq,
                dropped,
                payload,
            } => {
                assert!(dropped >= 4, "expected >=4 dropped events, got {dropped}");
                assert_eq!(bus.total_dropped(), dropped);
                assert!(seq >= 5, "expected latest sequence, got {seq}");
                assert!(matches!(
                    *payload,
                    DaemonPushPayload::DaemonStatus(DaemonStatusInfo { uptime_secs: 5, .. })
                ));
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        cancel.cancel();
        drop(fwd.await);
    }
}

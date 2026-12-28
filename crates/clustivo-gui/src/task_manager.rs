//! Multi-slot async [`GuiTaskManager`] executing [`CoreCommand`]s against
//! `Arc<dyn CoreBackend>` with generation IDs, [`CancellationToken`]s, a 60 ms
//! coalescing event batcher committing via `AppHandle::update_if`, dedicated per-session
//! FIFO terminal input queues, and off-UI-thread OS I/O helpers (`CONC-03`, `CONC-07`, `CONC-22`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clustivo_core::CoreBackend;
use clustivo_platform::{
    copy_to_clipboard, copy_to_clipboard_with_auto_clear, open_external_url,
    write_export_file_atomic,
};
use clustivo_types::{
    ClusterConnectionState, ClusterId, CoreCommand, CoreEvent, ResourceRecord, ResourceUid,
    TerminalSessionId,
};
use rune::AppHandle;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::host::{PendingOsIo, RuneAppState};
use crate::state::{GuiToastLevel, TaskSlot};

/// Batch flush interval coalescing high-frequency watch & log event bursts.
pub const EVENT_BATCH_INTERVAL: Duration = Duration::from_millis(60);

/// Grace timeout waiting for a cancelled producer task to exit before calling `.abort()` (`CONC-03`).
const PRODUCER_CANCEL_GRACE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum workspace preset TOML file size accepted for off-UI-thread import (`GUI-18`).
pub const MAX_PRESET_FILE_BYTES: u64 = 1024 * 1024;

/// Deduplication / replacement policy for spawning into a [`TaskSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnPolicy {
    /// Skip spawning if the slot is already active in-flight.
    IgnoreIfRunning,
    /// Cancel any previous task in the same slot and replace it with a newer generation.
    ReplacePrevious,
    /// Always run immediately without cancelling unrelated mutations.
    AlwaysRun,
}

#[derive(Debug)]
struct ActiveSlot {
    gen_id: u64,
    cancel: CancellationToken,
}

#[derive(Debug)]
struct TerminalInputQueue {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

fn merge_resource_batch(
    dst_is_reset: &mut bool,
    dst_upserts: &mut Vec<ResourceRecord>,
    dst_deletes: &mut Vec<ResourceUid>,
    upsert_idx: &mut HashMap<ResourceUid, usize>,
    src_is_reset: bool,
    src_upserts: Vec<ResourceRecord>,
    src_deletes: Vec<ResourceUid>,
) {
    if src_is_reset {
        *dst_is_reset = true;
        *dst_upserts = src_upserts;
        *dst_deletes = src_deletes;
        upsert_idx.clear();
        return;
    }
    if !src_deletes.is_empty() {
        if !upsert_idx.is_empty() {
            for uid in &src_deletes {
                if let Some(pos) = upsert_idx.remove(uid) {
                    dst_upserts.swap_remove(pos);
                    if pos < dst_upserts.len() {
                        upsert_idx.insert(dst_upserts[pos].key.uid.clone(), pos);
                    }
                }
            }
        } else {
            let del_set: HashSet<&ResourceUid> = src_deletes.iter().collect();
            dst_upserts.retain(|r| !del_set.contains(&r.key.uid));
        }
        let mut existing_del: HashSet<ResourceUid> = dst_deletes.iter().cloned().collect();
        for uid in src_deletes {
            if existing_del.insert(uid.clone()) {
                dst_deletes.push(uid);
            }
        }
    }
    if !src_upserts.is_empty() {
        if upsert_idx.is_empty() && !dst_upserts.is_empty() {
            upsert_idx.reserve(dst_upserts.len() + src_upserts.len());
            for (i, r) in dst_upserts.iter().enumerate() {
                upsert_idx.insert(r.key.uid.clone(), i);
            }
        } else {
            upsert_idx.reserve(src_upserts.len());
        }
        let mut incoming_uids: HashSet<ResourceUid> = if dst_deletes.is_empty() {
            HashSet::new()
        } else {
            HashSet::with_capacity(src_upserts.len())
        };
        for rec in src_upserts {
            if !dst_deletes.is_empty() {
                incoming_uids.insert(rec.key.uid.clone());
            }
            if let Some(&idx) = upsert_idx.get(&rec.key.uid) {
                dst_upserts[idx] = rec;
            } else {
                let idx = dst_upserts.len();
                upsert_idx.insert(rec.key.uid.clone(), idx);
                dst_upserts.push(rec);
            }
        }
        if !dst_deletes.is_empty() {
            dst_deletes.retain(|u| !incoming_uids.contains(u));
        }
    }
}

/// Coalesces high-frequency duplicate frames inside a single 60 ms event batch (`CONC-22`):
/// - Keeps only the latest `TerminalFrameUpdated` per `session_id`, `MetricsUpdated` per
///   `cluster_id`, `ControlPlaneUpdated` per `cluster_id`, `OtlpTracesUpdated`, and
///   `UpdateDownloadProgress`.
/// - Merges consecutive `ResourceBatch` events sharing `(cluster_id, kind)` with exact
///   upsert/delete ordering semantics (stopping/replacing cleanly on `is_reset: true`).
#[must_use]
pub(crate) fn coalesce_event_batch(batch: Vec<CoreEvent>) -> Vec<CoreEvent> {
    if batch.len() <= 1 {
        return batch;
    }
    let mut last_term_idx: HashMap<TerminalSessionId, usize> = HashMap::new();
    let mut last_metrics_idx: HashMap<ClusterId, usize> = HashMap::new();
    let mut last_cp_idx: HashMap<ClusterId, usize> = HashMap::new();
    let mut last_otlp_idx: Option<usize> = None;
    let mut last_progress_idx: Option<usize> = None;
    for (idx, ev) in batch.iter().enumerate() {
        match ev {
            CoreEvent::TerminalFrameUpdated { session_id, .. } => {
                last_term_idx.insert(session_id.clone(), idx);
            }
            CoreEvent::MetricsUpdated { cluster_id, .. } => {
                last_metrics_idx.insert(cluster_id.clone(), idx);
            }
            CoreEvent::ControlPlaneUpdated { cluster_id, .. } => {
                last_cp_idx.insert(cluster_id.clone(), idx);
            }
            CoreEvent::OtlpTracesUpdated(_) => {
                last_otlp_idx = Some(idx);
            }
            CoreEvent::UpdateDownloadProgress(_) => {
                last_progress_idx = Some(idx);
            }
            _ => {}
        }
    }
    let mut last_rb_idx: HashMap<(ClusterId, String), usize> = HashMap::new();
    let mut rb_upsert_indices: HashMap<usize, HashMap<ResourceUid, usize>> = HashMap::new();
    let mut out = Vec::with_capacity(batch.len());
    for (idx, ev) in batch.into_iter().enumerate() {
        match &ev {
            CoreEvent::TerminalFrameUpdated { session_id, .. }
                if last_term_idx.get(session_id) != Some(&idx) =>
            {
                continue;
            }
            CoreEvent::MetricsUpdated { cluster_id, .. }
                if last_metrics_idx.get(cluster_id) != Some(&idx) =>
            {
                continue;
            }
            CoreEvent::ControlPlaneUpdated { cluster_id, .. }
                if last_cp_idx.get(cluster_id) != Some(&idx) =>
            {
                continue;
            }
            CoreEvent::OtlpTracesUpdated(_) if last_otlp_idx != Some(idx) => {
                continue;
            }
            CoreEvent::UpdateDownloadProgress(_) if last_progress_idx != Some(idx) => {
                continue;
            }
            _ => {}
        }
        if let CoreEvent::ResourceBatch {
            cluster_id,
            kind,
            is_reset,
            upserts,
            deletes,
        } = ev
        {
            let rb_key = (cluster_id.clone(), kind.canonical_key());
            if let Some(&prev_idx) = last_rb_idx.get(&rb_key)
                && let Some(CoreEvent::ResourceBatch {
                    is_reset: prev_reset,
                    upserts: prev_upserts,
                    deletes: prev_deletes,
                    ..
                }) = out.get_mut(prev_idx)
            {
                let upsert_idx = rb_upsert_indices.entry(prev_idx).or_default();
                merge_resource_batch(
                    prev_reset,
                    prev_upserts,
                    prev_deletes,
                    upsert_idx,
                    is_reset,
                    upserts,
                    deletes,
                );
                continue;
            }
            let new_idx = out.len();
            last_rb_idx.insert(rb_key, new_idx);
            out.push(CoreEvent::ResourceBatch {
                cluster_id,
                kind,
                is_reset,
                upserts,
                deletes,
            });
        } else {
            out.push(ev);
        }
    }
    out
}

fn coalesce_daemon_push_batch(
    batch: Vec<clustivo_core::daemon::DaemonPushPayload>,
) -> Vec<clustivo_core::daemon::DaemonPushPayload> {
    use clustivo_core::daemon::DaemonPushPayload;
    if batch.len() <= 1 {
        return batch;
    }
    let mut last_status: Option<usize> = None;
    let mut last_catalog: Option<usize> = None;
    let mut last_pf_snap: Option<usize> = None;
    let mut last_mcp: Option<usize> = None;
    let mut last_bg: Option<usize> = None;
    let mut last_ws: Option<usize> = None;
    let mut last_cluster_state: HashMap<ClusterId, usize> = HashMap::new();
    for (idx, p) in batch.iter().enumerate() {
        match p {
            DaemonPushPayload::DaemonStatus(_) => last_status = Some(idx),
            DaemonPushPayload::CatalogUpdated(_) => last_catalog = Some(idx),
            DaemonPushPayload::PortForwardSnapshot(_) => last_pf_snap = Some(idx),
            DaemonPushPayload::McpStatus(_) => last_mcp = Some(idx),
            DaemonPushPayload::BreakGlassState(_) => last_bg = Some(idx),
            DaemonPushPayload::WebServerStatus(_) => last_ws = Some(idx),
            DaemonPushPayload::ClusterState { cluster_id, .. } => {
                last_cluster_state.insert(cluster_id.clone(), idx);
            }
            _ => {}
        }
    }
    let mut out = Vec::with_capacity(batch.len());
    for (idx, p) in batch.into_iter().enumerate() {
        let keep = match &p {
            DaemonPushPayload::DaemonStatus(_) => last_status == Some(idx),
            DaemonPushPayload::CatalogUpdated(_) => last_catalog == Some(idx),
            DaemonPushPayload::PortForwardSnapshot(_) => last_pf_snap == Some(idx),
            DaemonPushPayload::McpStatus(_) => last_mcp == Some(idx),
            DaemonPushPayload::BreakGlassState(_) => last_bg == Some(idx),
            DaemonPushPayload::WebServerStatus(_) => last_ws == Some(idx),
            DaemonPushPayload::ClusterState { cluster_id, .. } => {
                last_cluster_state.get(cluster_id) == Some(&idx)
            }
            _ => true,
        };
        if keep {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
type TestUiUpdateFn = Box<dyn FnOnce(&mut RuneAppState) -> bool + Send + 'static>;

#[derive(Clone)]
enum TaskStateHandle {
    Rune(AppHandle<RuneAppState>),
    #[cfg(test)]
    Test(mpsc::UnboundedSender<TestUiUpdateFn>),
}

impl TaskStateHandle {
    fn update_state<F>(&self, f: F)
    where
        F: FnOnce(&mut RuneAppState) -> bool + Send + 'static,
    {
        match self {
            Self::Rune(handle) => {
                handle.update_if(move |state, _tx| f(state));
            }
            #[cfg(test)]
            Self::Test(tx) => {
                drop(tx.send(Box::new(f)));
            }
        }
    }

    fn update_state_tx<F>(&self, f: F)
    where
        F: FnOnce(&mut RuneAppState, Option<&mut rune::Tx>) -> bool + Send + 'static,
    {
        match self {
            Self::Rune(handle) => {
                handle.update_if(move |state, tx| f(state, Some(tx)));
            }
            #[cfg(test)]
            Self::Test(tx) => {
                drop(tx.send(Box::new(move |state| f(state, None))));
            }
        }
    }
}

/// Checks the live `resources-table` scroll offset when a `ResourceBatch` arrives and keeps the
/// viewport pinned at `y = 0.0` ONLY when the user is currently at the very top (`<= 4.0px`).
/// If the user actively scrolled down, unpins sticky-top and leaves their scroll untouched.
/// If the user scrolled manually back to the top, re-engages sticky-top automatically.
fn sync_table_sticky_top_on_batch(state: &mut RuneAppState, tx: &mut rune::Tx) {
    if state.gui.active_view != crate::state::ActiveView::Workloads {
        return;
    }
    tx.read_scroll_offset(
        crate::views::table::TABLE_VIEWPORT_KEY,
        |state: &mut RuneAppState, pos, tx| {
            let was_pending = state.gui.table_pending_scroll_top;
            state.gui.table_pending_scroll_top = false;
            let live_y = pos.map(|p| p.offset[1]);
            if let Some(y) = live_y {
                state.gui.update_table_scroll_offset(y);
            }
            if state.gui.table_pinned_top && (was_pending || live_y.is_some()) {
                state.gui.table_scroll_y = 0.0;
                tx.scroll_to_y(crate::views::table::TABLE_VIEWPORT_KEY, 0.0);
            }
        },
    );
}

/// Coordinates concurrent background Tokio tasks and routes batched [`CoreEvent`]s
/// back into Rune's UI thread via [`AppHandle::update_if`].
pub struct GuiTaskManager {
    rt: tokio::runtime::Handle,
    backend: Arc<dyn CoreBackend>,
    handle: TaskStateHandle,
    slots: HashMap<TaskSlot, ActiveSlot>,
    concurrent_tasks: HashMap<u64, CancellationToken>,
    terminal_input_queues: HashMap<TerminalSessionId, TerminalInputQueue>,
    observer_cancel: Mutex<Option<CancellationToken>>,
    next_gen: u64,
}

impl GuiTaskManager {
    #[must_use]
    pub fn new(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
        handle: AppHandle<RuneAppState>,
    ) -> Self {
        Self {
            rt,
            backend,
            handle: TaskStateHandle::Rune(handle),
            slots: HashMap::new(),
            concurrent_tasks: HashMap::new(),
            terminal_input_queues: HashMap::new(),
            observer_cancel: Mutex::new(None),
            next_gen: 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_test_sink(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
        ui_tx: mpsc::UnboundedSender<TestUiUpdateFn>,
    ) -> Self {
        Self {
            rt,
            backend,
            handle: TaskStateHandle::Test(ui_tx),
            slots: HashMap::new(),
            concurrent_tasks: HashMap::new(),
            terminal_input_queues: HashMap::new(),
            observer_cancel: Mutex::new(None),
            next_gen: 1,
        }
    }

    #[must_use]
    pub fn rt_handle(&self) -> &tokio::runtime::Handle {
        &self.rt
    }

    #[must_use]
    pub fn backend(&self) -> &Arc<dyn CoreBackend> {
        &self.backend
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.len() + self.concurrent_tasks.len()
    }

    #[must_use]
    pub fn is_current(&self, slot: &TaskSlot, gen_id: u64) -> bool {
        self.slots.get(slot).is_some_and(|s| s.gen_id == gen_id)
    }

    #[must_use]
    pub fn is_concurrent_active(&self, gen_id: u64) -> bool {
        self.concurrent_tasks.contains_key(&gen_id)
    }

    #[must_use]
    pub fn is_slot_active(&self, slot: &TaskSlot) -> bool {
        self.slots.contains_key(slot)
    }

    pub fn finish_slot(&mut self, slot: &TaskSlot, gen_id: u64) {
        if self.is_current(slot, gen_id) {
            self.slots.remove(slot);
        }
    }

    pub fn finish_concurrent(&mut self, gen_id: u64) {
        self.concurrent_tasks.remove(&gen_id);
    }

    pub fn cancel_slot(&mut self, slot: &TaskSlot) {
        if let Some(active) = self.slots.remove(slot) {
            active.cancel.cancel();
        }
        if let TaskSlot::Terminal(session_id) = slot
            && let Some(queue) = self.terminal_input_queues.remove(session_id)
        {
            queue.cancel.cancel();
        }
    }

    /// Cancels all in-flight slots associated with `cluster_id` (used on `DisconnectCluster`, `GUI-08`).
    pub fn cancel_cluster_slots(
        &mut self,
        cluster_id: &ClusterId,
        cancel_active_table_watches: bool,
        cancel_metrics: bool,
    ) {
        let mid_token = format!(":{}:", cluster_id.0);
        let end_token = format!(":{}", cluster_id.0);
        let to_cancel: Vec<TaskSlot> = self
            .slots
            .keys()
            .filter(|slot| match slot {
                TaskSlot::ClusterConnect(cid)
                | TaskSlot::FleetRefresh(cid)
                | TaskSlot::ResourceWatch(cid, _) => cid == cluster_id,
                TaskSlot::ActiveTableWatch(_)
                | TaskSlot::HelmLiveDrift
                | TaskSlot::RcaPlaybook
                | TaskSlot::KueueInspect
                | TaskSlot::PodCertRequestsInspect
                | TaskSlot::ImageLayersInspect
                | TaskSlot::HttpDiagnosticBench => cancel_active_table_watches,
                TaskSlot::MetricsPoll => cancel_metrics,
                TaskSlot::LogStream(sid) => {
                    sid.0.contains(&mid_token) || sid.0.ends_with(&end_token)
                }
                TaskSlot::Terminal(sid) => {
                    sid.0.contains(&mid_token) || sid.0.ends_with(&end_token)
                }
                TaskSlot::PortForward(pfid) => {
                    pfid.0.contains(&mid_token) || pfid.0.ends_with(&end_token)
                }
                _ => false,
            })
            .cloned()
            .collect();
        for slot in to_cancel {
            self.cancel_slot(&slot);
        }
        let queues_to_cancel: Vec<TerminalSessionId> = self
            .terminal_input_queues
            .keys()
            .filter(|sid| sid.0.contains(&mid_token) || sid.0.ends_with(&end_token))
            .cloned()
            .collect();
        for sid in queues_to_cancel {
            if let Some(queue) = self.terminal_input_queues.remove(&sid) {
                queue.cancel.cancel();
            }
        }
    }

    pub fn cancel_terminal_input_queue(&mut self, session_id: &TerminalSessionId) {
        if let Some(queue) = self.terminal_input_queues.remove(session_id) {
            queue.cancel.cancel();
        }
    }

    pub fn cancel_all(&mut self) {
        self.backend.set_background_event_observer(None);
        if let Ok(mut slot) = self.observer_cancel.lock()
            && let Some(tok) = slot.take()
        {
            tok.cancel();
        }
        for (_, active) in self.slots.drain() {
            active.cancel.cancel();
        }
        for (_, cancel) in self.concurrent_tasks.drain() {
            cancel.cancel();
        }
        for (_, queue) in self.terminal_input_queues.drain() {
            queue.cancel.cancel();
        }
    }

    /// Registers a live background [`clustivo_core::BackgroundEventObserver`] on standalone
    /// (non-daemon) backends, routing events through a bounded 60 ms coalescing batcher so bursty
    /// producers (e.g., Falco webhooks) never wake the UI thread per event (`BUG-P5-23`).
    pub fn register_standalone_background_observer(&self) {
        if matches!(
            self.backend.backend_mode(),
            clustivo_core::BackendMode::Daemon { .. }
        ) {
            return;
        }
        let cancel = CancellationToken::new();
        if let Ok(mut slot) = self.observer_cancel.lock()
            && let Some(prev) = slot.replace(cancel.clone())
        {
            prev.cancel();
        }
        let (tx, mut rx) = mpsc::channel::<CoreEvent>(256);
        let overflow_critical: Arc<Mutex<Vec<CoreEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let dropped_critical = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let overflow_drain = Arc::clone(&overflow_critical);
        let dropped_drain = Arc::clone(&dropped_critical);
        let handle = self.handle.clone();
        self.rt.spawn(async move {
            let mut pending: Vec<CoreEvent> = Vec::with_capacity(32);
            let mut last_flush = Instant::now();
            let mut interval = tokio::time::interval(EVENT_BATCH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let flush = |mut batch: Vec<CoreEvent>, h: &TaskStateHandle, c: &CancellationToken| {
                if let Ok(mut ov) = overflow_drain.lock()
                    && !ov.is_empty()
                {
                    batch.extend(ov.drain(..));
                }
                let dropped = dropped_drain.swap(0, std::sync::atomic::Ordering::AcqRel);
                let coalesced = coalesce_event_batch(batch);
                let cancel_ui = c.clone();
                h.update_state_tx(move |state, tx| {
                    if cancel_ui.is_cancelled() {
                        return false;
                    }
                    let mut changed = false;
                    let mut saw_resource_batch = false;
                    let mut metrics_dirty: HashSet<ClusterId> = HashSet::new();
                    for ev in coalesced {
                        if matches!(ev, CoreEvent::ResourceBatch { .. }) {
                            saw_resource_batch = true;
                        }
                        if state
                            .gui
                            .apply_core_event_deferred_metrics(ev, &mut metrics_dirty)
                        {
                            changed = true;
                        }
                    }
                    for cid in metrics_dirty {
                        if let Some(cs) = state.gui.clusters.get_mut(&cid) {
                            crate::state::GuiState::apply_metrics_to_cluster_resources(cs);
                        }
                    }
                    if dropped > 0 {
                        state.gui.push_toast(
                            GuiToastLevel::Warn,
                            "Event Burst",
                            format!(
                                "Dropped {dropped} background events under heavy load; refresh if state looks stale."
                            ),
                        );
                        changed = true;
                    }
                    if state.fulfill_pending_ephemeral_copy() {
                        changed = true;
                    }
                    state.tasks.drain_pending_gui_os_io(&mut state.gui);
                    if saw_resource_batch
                        && let Some(tx) = tx
                    {
                        sync_table_sticky_top_on_batch(state, tx);
                    }
                    if changed {
                        state.sync_tray_overlay();
                    }
                    changed
                });
            };

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    maybe_ev = rx.recv() => {
                        match maybe_ev {
                            Some(ev) => {
                                pending.push(ev);
                                if pending.len() >= 128 || last_flush.elapsed() >= EVENT_BATCH_INTERVAL {
                                    flush(std::mem::take(&mut pending), &handle, &cancel);
                                    last_flush = Instant::now();
                                }
                            }
                            None => {
                                if !pending.is_empty() {
                                    flush(std::mem::take(&mut pending), &handle, &cancel);
                                }
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        let has_overflow = overflow_drain
                            .lock()
                            .is_ok_and(|ov| !ov.is_empty());
                        if !pending.is_empty() || has_overflow {
                            flush(std::mem::take(&mut pending), &handle, &cancel);
                            last_flush = Instant::now();
                        }
                    }
                }
            }
        });

        let observer: clustivo_core::BackgroundEventObserver = Arc::new(move |ev: &CoreEvent| {
            const MAX_CRITICAL_OVERFLOW: usize = 4_096;
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) =
                tx.try_send(ev.clone())
            {
                let droppable = matches!(
                    returned,
                    CoreEvent::TerminalFrameUpdated { .. }
                        | CoreEvent::MetricsUpdated { .. }
                        | CoreEvent::ControlPlaneUpdated { .. }
                        | CoreEvent::OtlpTracesUpdated { .. }
                        | CoreEvent::UpdateDownloadProgress(_)
                );
                if !droppable {
                    let mut queued = false;
                    if let Ok(mut ov) = overflow_critical.lock()
                        && ov.len() < MAX_CRITICAL_OVERFLOW
                    {
                        ov.push(returned);
                        queued = true;
                    }
                    if !queued {
                        dropped_critical.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        eprintln!(
                            "clustivo warning: standalone background observer overflowed critical buffer; event dropped"
                        );
                    }
                }
            }
        });
        self.backend.set_background_event_observer(Some(observer));
    }

    fn alloc_gen_id(&mut self) -> u64 {
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        gen_id
    }

    /// Routes terminal keystrokes through a dedicated per-session ordered FIFO worker so rapid
    /// keypresses never reorder under Tokio work-stealing and never clobber `TaskSlot::Mutation`
    /// (`CONC-03`).
    pub fn send_terminal_input(&mut self, session_id: TerminalSessionId, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let needs_spawn = self
            .terminal_input_queues
            .get(&session_id)
            .is_none_or(|q| q.tx.is_closed() || q.cancel.is_cancelled());
        if needs_spawn {
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
            let cancel = CancellationToken::new();
            self.terminal_input_queues.insert(
                session_id.clone(),
                TerminalInputQueue {
                    tx,
                    cancel: cancel.clone(),
                },
            );
            let backend = Arc::clone(&self.backend);
            let handle = self.handle.clone();
            let sid = session_id.clone();
            self.rt.spawn(async move {
                let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(8);
                while let Some(chunk) = tokio::select! {
                    biased;
                    () = cancel.cancelled() => None,
                    item = rx.recv() => item,
                } {
                    let res = backend
                        .execute(
                            CoreCommand::TerminalInput {
                                session_id: sid.clone(),
                                data: chunk,
                            },
                            ev_tx.clone(),
                            cancel.clone(),
                        )
                        .await;
                    let mut emitted = Vec::new();
                    while let Ok(ev) = ev_rx.try_recv() {
                        emitted.push(ev);
                    }
                    if let Err(err) = res
                        && !cancel.is_cancelled()
                    {
                        emitted.push(CoreEvent::Error(err));
                    }
                    if !emitted.is_empty() && !cancel.is_cancelled() {
                        let coalesced = coalesce_event_batch(emitted);
                        let cancel_ui = cancel.clone();
                        handle.update_state(move |state| {
                            if cancel_ui.is_cancelled() {
                                return false;
                            }
                            let mut changed = false;
                            for ev in coalesced {
                                if state.gui.apply_core_event(ev) {
                                    changed = true;
                                }
                            }
                            changed
                        });
                    }
                }
            });
        }

        if let Some(queue) = self.terminal_input_queues.get(&session_id)
            && let Err(mpsc::error::TrySendError::Full(_)) = queue.tx.try_send(data)
        {
            eprintln!(
                "clustivo warning: terminal input queue full for session {}, dropping chunk",
                session_id.0
            );
        }
    }

    /// Offloads blocking OS clipboard, browser-launch, and atomic file-export I/O off the Rune
    /// main UI thread onto Tokio `spawn_blocking` workers (`CONC-07`).
    /// Drains one-shot GUI OS/store diagnostic requests (`DesktopNotify`, trampoline log tail,
    /// SQLite storage stats, and 24h error log summary) onto `spawn_blocking` workers.
    pub(crate) fn drain_pending_gui_os_io(&mut self, gui: &mut crate::state::GuiState) {
        if let Some((title, body)) = gui.pending_desktop_notification.take() {
            self.spawn_os_io(PendingOsIo::DesktopNotify { title, body });
        }
        if gui.pending_trampoline_log_refresh {
            gui.pending_trampoline_log_refresh = false;
            self.spawn_os_io(PendingOsIo::LoadTrampolineLogTail);
        }
        if gui.pending_db_storage_stats_refresh {
            gui.pending_db_storage_stats_refresh = false;
            self.spawn_os_io(PendingOsIo::LoadDbStorageStats);
        }
        if gui.pending_error_log_summary_refresh {
            gui.pending_error_log_summary_refresh = false;
            self.spawn_os_io(PendingOsIo::LoadErrorLogSummary24h);
        }
    }

    pub(crate) fn spawn_os_io(&mut self, item: PendingOsIo) {
        let rt = self.rt.clone();
        let handle = self.handle.clone();
        let backend = Arc::clone(&self.backend);
        self.rt.spawn(async move {
            match item {
                PendingOsIo::ClipboardCopy {
                    label,
                    content,
                    sensitive,
                } => {
                    let rt_for_blocking = rt.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        if sensitive {
                            let _guard = rt_for_blocking.enter();
                            copy_to_clipboard_with_auto_clear(&content, Duration::from_secs(30))
                                .map(|_| ())
                        } else {
                            copy_to_clipboard(&content)
                        }
                    })
                    .await;
                    handle.update_state(move |state| {
                        match res {
                            Ok(Ok(())) => {
                                let msg = if sensitive {
                                    format!("Copied {label} (clipboard auto-clears in 30s)")
                                } else {
                                    format!("Copied {label} to clipboard")
                                };
                                state
                                    .gui
                                    .push_toast(GuiToastLevel::Success, "Clipboard", msg);
                            }
                            Ok(Err(err)) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Warn,
                                    "Clipboard",
                                    format!("Clipboard copy fallback ({err})"),
                                );
                            }
                            Err(err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Warn,
                                    "Clipboard",
                                    format!("Clipboard task failed ({err})"),
                                );
                            }
                        }
                        true
                    });
                }
                PendingOsIo::OpenUrl { url } => {
                    let url_bg = url.clone();
                    let res = tokio::task::spawn_blocking(move || open_external_url(&url_bg)).await;
                    handle.update_state(move |state| {
                        match res {
                            Ok(Ok(())) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Info,
                                    "Browser",
                                    format!("Opened {url} in default browser"),
                                );
                            }
                            Ok(Err(err)) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Warn,
                                    "Browser",
                                    format!("Failed opening browser: {err}"),
                                );
                            }
                            Err(err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Warn,
                                    "Browser",
                                    format!("Browser launch task failed: {err}"),
                                );
                            }
                        }
                        true
                    });
                }
                PendingOsIo::ExportFile {
                    source,
                    path,
                    bytes,
                } => {
                    let path_bg = path.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        write_export_file_atomic(&path_bg, &bytes)
                    })
                    .await;
                    handle.update_state(move |state| {
                        match res {
                            Ok(Ok(())) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Success,
                                    source,
                                    format!("Exported to {}", path.display()),
                                );
                            }
                            Ok(Err(err)) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    source,
                                    format!("Export failed: {err}"),
                                );
                            }
                            Err(err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    source,
                                    format!("Export task failed: {err}"),
                                );
                            }
                        }
                        true
                    });
                }
                PendingOsIo::ImportPresetFile { path } => {
                    let path_bg = path.clone();
                    let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
                        use std::io::Read as _;
                        let meta = std::fs::metadata(&path_bg).map_err(|e| e.to_string())?;
                        if !meta.is_file() {
                            return Err("target path is not a regular file".to_owned());
                        }
                        if meta.len() > MAX_PRESET_FILE_BYTES {
                            return Err(format!(
                                "preset file exceeds {} KiB size limit",
                                MAX_PRESET_FILE_BYTES / 1024
                            ));
                        }
                        let file = std::fs::File::open(&path_bg).map_err(|e| e.to_string())?;
                        let mut buf = Vec::new();
                        file.take(MAX_PRESET_FILE_BYTES + 1)
                            .read_to_end(&mut buf)
                            .map_err(|e| e.to_string())?;
                        if buf.len() as u64 > MAX_PRESET_FILE_BYTES {
                            return Err(format!(
                                "preset file exceeds {} KiB size limit",
                                MAX_PRESET_FILE_BYTES / 1024
                            ));
                        }
                        String::from_utf8(buf)
                            .map_err(|_| "preset file is not valid UTF-8".to_owned())
                    })
                    .await;
                    handle.update_state(move |state| {
                        match res {
                            Ok(Ok(toml_content)) => {
                                state.tasks.spawn_commands(
                                    TaskSlot::Presets,
                                    SpawnPolicy::ReplacePrevious,
                                    vec![CoreCommand::ImportWorkspacePreset { toml_content }],
                                );
                                state.gui.active_task_count = state.tasks.active_count();
                            }
                            Ok(Err(err)) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    "Preset Import",
                                    format!("Failed to read `{}`: {err}", path.display()),
                                );
                            }
                            Err(err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    "Preset Import",
                                    format!("Preset import task failed: {err}"),
                                );
                            }
                        }
                        true
                    });
                }
                PendingOsIo::DesktopNotify { title, body } => {
                    drop(
                        tokio::task::spawn_blocking(move || {
                            drop(clustivo_platform::notifications::send_desktop_notification(
                                &title, &body,
                            ));
                        })
                        .await,
                    );
                }
                PendingOsIo::LoadTrampolineLogTail => {
                    let paths = backend.paths();
                    let tail = tokio::task::spawn_blocking(move || {
                        clustivo_platform::diagnostics::read_trampoline_log_tail(&paths, 12)
                    })
                    .await
                    .ok()
                    .flatten();
                    handle.update_state(move |state| {
                        if state.gui.last_trampoline_log_tail != tail {
                            state.gui.last_trampoline_log_tail = tail;
                            state.gui.bump_revision();
                            true
                        } else {
                            false
                        }
                    });
                }
                PendingOsIo::LoadDbStorageStats => {
                    let paths = backend.paths();
                    let stats = tokio::task::spawn_blocking(move || {
                        if !paths.sqlite_db_path().exists() {
                            return None;
                        }
                        clustivo_platform::store::LocalStore::open_read_only(&paths)
                            .and_then(|s| s.storage_stats())
                            .ok()
                    })
                    .await
                    .ok()
                    .flatten();
                    handle.update_state(move |state| {
                        if state.gui.db_storage_stats != stats {
                            state.gui.db_storage_stats = stats;
                            state.gui.bump_revision();
                            true
                        } else {
                            false
                        }
                    });
                }
                PendingOsIo::LoadErrorLogSummary24h => {
                    let paths = backend.paths();
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    let since_ms = now_ms.saturating_sub(86_400_000);
                    let summary = tokio::task::spawn_blocking(move || {
                        if !paths.sqlite_db_path().exists() {
                            return None;
                        }
                        clustivo_platform::store::LocalStore::open_read_only(&paths)
                            .and_then(|s| s.app_error_log_summary_since(since_ms))
                            .ok()
                    })
                    .await
                    .ok()
                    .flatten();
                    handle.update_state(move |state| {
                        if state.gui.error_log_summary_24h != summary {
                            state.gui.error_log_summary_24h = summary;
                            state.gui.bump_revision();
                            true
                        } else {
                            false
                        }
                    });
                }
                PendingOsIo::ReloadPlugins => {
                    let paths = backend.paths();
                    let res = tokio::task::spawn_blocking(move || {
                        clustivo_platform::load_plugins_or_default(&paths)
                    })
                    .await;
                    handle.update_state(move |state| {
                        match res {
                            Ok(Ok(file)) => {
                                if !file.plugins.is_empty() {
                                    state.gui.plugin_defs = file.plugins;
                                }
                                state.gui.push_toast(
                                    GuiToastLevel::Success,
                                    "Plugins",
                                    format!(
                                        "Reloaded plugins.toml ({} actions).",
                                        state.gui.plugin_defs.len()
                                    ),
                                );
                            }
                            Ok(Err(err)) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    "Plugins",
                                    format!("Failed reloading plugins.toml: {err}"),
                                );
                            }
                            Err(err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    "Plugins",
                                    format!("Plugin reload worker failed: {err}"),
                                );
                            }
                        }
                        state.gui.bump_revision();
                        true
                    });
                }
            }
        });
    }

    /// Subscribes to `DaemonTopicSet::all()` on a daemon-backed backend (`F-19`) and forwards
    /// live `DaemonPushEvent`s into [`GuiState::apply_daemon_push_payload`] until cancelled.
    pub fn spawn_daemon_pubsub_listener(&mut self) -> bool {
        let Some(ctrl) = self.backend.daemon_control() else {
            return false;
        };
        let slot = TaskSlot::DaemonControl;
        self.cancel_slot(&slot);

        let gen_id = self.alloc_gen_id();
        let cancel = CancellationToken::new();
        self.slots.insert(
            slot.clone(),
            ActiveSlot {
                gen_id,
                cancel: cancel.clone(),
            },
        );

        let handle = self.handle.clone();
        let slot_for_task = slot;
        self.rt.spawn(async move {
            let topics = clustivo_core::daemon::DaemonTopicSet::all();
            let mut rx = match ctrl.subscribe_events(topics).await {
                Ok(rx) => rx,
                Err(err) => {
                    eprintln!("clustivo warning: failed subscribing to daemon Pub/Sub: {err}");
                    let slot_done = slot_for_task.clone();
                    handle.update_state(move |state| {
                        state.tasks.finish_slot(&slot_done, gen_id);
                        state.gui.active_task_count = state.tasks.active_count();
                        false
                    });
                    return;
                }
            };

            let mut pending: Vec<clustivo_core::daemon::DaemonPushPayload> =
                Vec::with_capacity(32);
            let mut last_flush = Instant::now();
            let mut interval = tokio::time::interval(EVENT_BATCH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let flush_daemon_batch = |batch: Vec<clustivo_core::daemon::DaemonPushPayload>| {
                let coalesced = coalesce_daemon_push_batch(batch);
                let slot_check = slot_for_task.clone();
                handle.update_state(move |state| {
                    if !state.tasks.is_current(&slot_check, gen_id) {
                        return false;
                    }
                    let mut changed = false;
                    for payload in coalesced {
                        if state.gui.apply_daemon_push_payload(payload) {
                            changed = true;
                        }
                    }
                    if state.drain_warm_daemon_hydrations() {
                        changed = true;
                    }
                    if state.fulfill_pending_ephemeral_copy() {
                        changed = true;
                    }
                    state.tasks.drain_pending_gui_os_io(&mut state.gui);
                    if changed {
                        state.sync_tray_overlay();
                    }
                    changed
                });
            };

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    recv = rx.recv() => {
                        match recv {
                            Ok(push_ev) => {
                                pending.push(push_ev.payload);
                                if pending.len() >= 64 || last_flush.elapsed() >= EVENT_BATCH_INTERVAL {
                                    flush_daemon_batch(std::mem::take(&mut pending));
                                    last_flush = Instant::now();
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                // Drop-oldest backpressure: continue consuming freshest retained state.
                                continue;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                if !pending.is_empty() {
                                    flush_daemon_batch(std::mem::take(&mut pending));
                                }
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !pending.is_empty() {
                            flush_daemon_batch(std::mem::take(&mut pending));
                            last_flush = Instant::now();
                        }
                    }
                }
            }

            let slot_done = slot_for_task;
            handle.update_state(move |state| {
                state.tasks.finish_slot(&slot_done, gen_id);
                state.gui.active_task_count = state.tasks.active_count();
                false
            });
        });
        true
    }

    /// Starts the dedicated live kubeconfig catalog watcher in `TaskSlot::CatalogLiveWatch`
    /// without pinning one-shot `ReloadKubeconfigs` channels (`CONC-18`).
    pub fn spawn_catalog_watcher(&mut self) -> bool {
        let slot = TaskSlot::CatalogLiveWatch;
        self.cancel_slot(&slot);

        let gen_id = self.alloc_gen_id();
        let cancel = CancellationToken::new();
        self.slots.insert(
            slot.clone(),
            ActiveSlot {
                gen_id,
                cancel: cancel.clone(),
            },
        );

        let backend = Arc::clone(&self.backend);
        let handle = self.handle.clone();
        let rt_clone = self.rt.clone();
        let slot_for_task = slot.clone();

        self.rt.spawn(async move {
            let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);
            let exec_cancel = cancel.clone();
            let exec_backend = Arc::clone(&backend);

            let mut producer = rt_clone.spawn(async move {
                if let Err(err) = exec_backend
                    .watch_kubeconfig_catalog(tx.clone(), exec_cancel.clone())
                    .await
                    && !exec_cancel.is_cancelled()
                {
                    tokio::select! {
                        biased;
                        () = exec_cancel.cancelled() => {}
                        _ = tx.send(CoreEvent::Error(err)) => {}
                    }
                }
            });

            run_batcher_loop(&mut rx, &cancel, &handle, &slot_for_task, gen_id, false).await;

            // Drop `rx` BEFORE awaiting `producer` so blocked senders wake immediately (`CONC-03`).
            drop(rx);
            if tokio::time::timeout(PRODUCER_CANCEL_GRACE_TIMEOUT, &mut producer)
                .await
                .is_err()
            {
                producer.abort();
            }

            let slot_done = slot_for_task.clone();
            handle.update_state(move |state| {
                let was_current = state.tasks.is_current(&slot_done, gen_id);
                state.tasks.finish_slot(&slot_done, gen_id);
                state.gui.active_task_count = state.tasks.active_count();
                was_current
            });
        });

        true
    }

    /// Spawns a sequence of [`CoreCommand`]s inside `slot` honoring `policy`.
    /// Returns `true` if a new task was spawned.
    pub fn spawn_commands(
        &mut self,
        slot: TaskSlot,
        policy: SpawnPolicy,
        commands: Vec<CoreCommand>,
    ) -> bool {
        if commands.is_empty() {
            return false;
        }
        let is_concurrent = matches!(policy, SpawnPolicy::AlwaysRun);
        match policy {
            SpawnPolicy::IgnoreIfRunning if self.slots.contains_key(&slot) => return false,
            SpawnPolicy::ReplacePrevious => {
                self.cancel_slot(&slot);
            }
            SpawnPolicy::IgnoreIfRunning | SpawnPolicy::AlwaysRun => {}
        }

        let gen_id = self.alloc_gen_id();
        let cancel = CancellationToken::new();
        if is_concurrent {
            // Track AlwaysRun tasks independently by `gen_id` so they NEVER overwrite `slots`
            // or drop concurrent events/errors, and are all cancelled by `cancel_all()` (`CONC-03`).
            self.concurrent_tasks.insert(gen_id, cancel.clone());
        } else {
            self.slots.insert(
                slot.clone(),
                ActiveSlot {
                    gen_id,
                    cancel: cancel.clone(),
                },
            );
        }

        let backend = Arc::clone(&self.backend);
        let handle = self.handle.clone();
        let slot_for_task = slot.clone();
        let rt_clone = self.rt.clone();

        self.rt.spawn(async move {
            let (tx, mut rx) = mpsc::channel::<CoreEvent>(512);
            let exec_cancel = cancel.clone();
            let exec_backend = Arc::clone(&backend);

            let mut producer = rt_clone.spawn(async move {
                for cmd in commands {
                    if exec_cancel.is_cancelled() {
                        break;
                    }
                    let is_connect = matches!(cmd, CoreCommand::ConnectCluster { .. });
                    if let Err(err) = exec_backend
                        .execute(cmd, tx.clone(), exec_cancel.clone())
                        .await
                        && !exec_cancel.is_cancelled()
                    {
                        tokio::select! {
                            biased;
                            () = exec_cancel.cancelled() => break,
                            _ = tx.send(CoreEvent::Error(err)) => {}
                        }
                        if is_connect {
                            // Abort follow-up hydration commands in this batch when
                            // `ConnectCluster` fails so we never spam `cluster is not connected`.
                            break;
                        }
                    }
                }
            });

            run_batcher_loop(
                &mut rx,
                &cancel,
                &handle,
                &slot_for_task,
                gen_id,
                is_concurrent,
            )
            .await;

            // Explicitly drop `rx` BEFORE awaiting `producer` so any `tx.send().await` blocked on
            // a full channel receives `Err(SendError)` immediately instead of deadlocking (`CONC-03`).
            drop(rx);
            if tokio::time::timeout(PRODUCER_CANCEL_GRACE_TIMEOUT, &mut producer)
                .await
                .is_err()
            {
                producer.abort();
            }

            let slot_done = slot_for_task.clone();
            handle.update_state(move |state| {
                let was_active = if is_concurrent {
                    let active = state.tasks.is_concurrent_active(gen_id);
                    state.tasks.finish_concurrent(gen_id);
                    active
                } else {
                    let active = state.tasks.is_current(&slot_done, gen_id);
                    state.tasks.finish_slot(&slot_done, gen_id);
                    if active
                        && let TaskSlot::ClusterConnect(ref cid) = slot_done
                        && state.has_pending_post_connect(cid)
                        && state.gui.is_cluster_connected(cid)
                    {
                        state.on_cluster_connected(cid);
                    }
                    active
                };
                state.gui.active_task_count = state.tasks.active_count();
                was_active
            });
        });

        true
    }
}

async fn run_batcher_loop(
    rx: &mut mpsc::Receiver<CoreEvent>,
    cancel: &CancellationToken,
    handle: &TaskStateHandle,
    slot_for_task: &TaskSlot,
    gen_id: u64,
    is_concurrent: bool,
) {
    let mut pending: Vec<CoreEvent> = Vec::with_capacity(64);
    let mut last_flush = Instant::now();
    let mut interval = tokio::time::interval(EVENT_BATCH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                break;
            }
            maybe_ev = rx.recv() => {
                match maybe_ev {
                    Some(ev) => {
                        pending.push(ev);
                        if pending.len() >= 128 || last_flush.elapsed() >= EVENT_BATCH_INTERVAL {
                            let batch = coalesce_event_batch(std::mem::take(&mut pending));
                            flush_batch(handle, slot_for_task, gen_id, is_concurrent, batch);
                            last_flush = Instant::now();
                        }
                    }
                    None => {
                        if !pending.is_empty() {
                            let batch = coalesce_event_batch(std::mem::take(&mut pending));
                            flush_batch(handle, slot_for_task, gen_id, is_concurrent, batch);
                        }
                        break;
                    }
                }
            }
            _ = interval.tick() => {
                if !pending.is_empty() {
                    let batch = coalesce_event_batch(std::mem::take(&mut pending));
                    flush_batch(handle, slot_for_task, gen_id, is_concurrent, batch);
                    last_flush = Instant::now();
                }
            }
        }
    }
}

fn flush_batch(
    handle: &TaskStateHandle,
    slot: &TaskSlot,
    gen_id: u64,
    is_concurrent: bool,
    batch: Vec<CoreEvent>,
) {
    let slot_owned = slot.clone();
    handle.update_state_tx(move |state, tx| {
        let active = if is_concurrent {
            state.tasks.is_concurrent_active(gen_id)
        } else {
            state.tasks.is_current(&slot_owned, gen_id)
        };
        if !active {
            return false;
        }
        let mut changed = false;
        let mut saw_resource_batch = false;
        let mut newly_connected: Vec<ClusterId> = Vec::new();
        let mut metrics_dirty_clusters: HashSet<ClusterId> = HashSet::new();
        for ev in batch {
            if matches!(ev, CoreEvent::ResourceBatch { .. }) {
                saw_resource_batch = true;
            }
            if let CoreEvent::ClusterStateChanged {
                ref cluster_id,
                state: ClusterConnectionState::Connected,
                ..
            } = ev
            {
                newly_connected.push(cluster_id.clone());
            }
            if slot_owned == TaskSlot::EgoMapBuild
                && let CoreEvent::TopologyReady(graph) = ev
            {
                if state.gui.apply_ego_map_ready(graph) {
                    changed = true;
                }
                continue;
            }
            if let CoreEvent::Error(ref err) = ev
                && err.kind == clustivo_types::ErrorKind::NotFound
                && let Some(sid) = extract_inactive_terminal_session_id(&err.message)
            {
                state
                    .gui
                    .terminal
                    .mark_session_closed(&sid, "Session ended".to_owned());
                state.pending_terminal_resizes.remove(&sid);
                state.last_sent_terminal_dims.remove(&sid);
                state.tasks.cancel_terminal_input_queue(&sid);
                changed = true;
                continue;
            }
            if let CoreEvent::Error(ref err) = ev
                && err.kind == clustivo_types::ErrorKind::Network
                && err.message.contains("is not connected")
                && let Some(cid) = extract_disconnected_cluster_id(&err.message)
                && let Some(cs) = state.gui.clusters.get_mut(&cid)
                && cs.entry.connection_state == ClusterConnectionState::Connected
            {
                cs.entry.connection_state = ClusterConnectionState::Disconnected;
                changed = true;
            }
            if state
                .gui
                .apply_core_event_deferred_metrics(ev, &mut metrics_dirty_clusters)
            {
                changed = true;
            }
        }
        for cid in metrics_dirty_clusters {
            if let Some(cs) = state.gui.clusters.get_mut(&cid) {
                crate::state::GuiState::apply_metrics_to_cluster_resources(cs);
            }
        }
        if let Some(refetch_key) = state.gui.pending_conflict_refetch.take() {
            let strip = state.gui.inspector.strip_managed_fields;
            state.tasks.spawn_commands(
                TaskSlot::ResourceInspect,
                SpawnPolicy::ReplacePrevious,
                vec![CoreCommand::FetchResourceFull {
                    key: refetch_key,
                    strip_managed_fields: strip,
                }],
            );
            changed = true;
        }
        for cid in newly_connected {
            state.on_cluster_connected(&cid);
        }
        if state.drain_warm_daemon_hydrations() {
            changed = true;
        }
        if state.fulfill_pending_ephemeral_copy() {
            changed = true;
        }
        if saw_resource_batch && let Some(tx) = tx {
            sync_table_sticky_top_on_batch(state, tx);
        }
        state.tasks.drain_pending_gui_os_io(&mut state.gui);
        if state.gui.drain_global_live_diagnostics() {
            changed = true;
        }
        state.gui.active_task_count = state.tasks.active_count();
        changed
    });
}

/// Extracts a terminal session ID from errors formatted like
/// `"terminal session <id> not active"` so dead tabs stop receiving resize/input events.
fn extract_inactive_terminal_session_id(message: &str) -> Option<TerminalSessionId> {
    let lower = message.to_ascii_lowercase();
    let start = lower.find("terminal session ")? + "terminal session ".len();
    let tail = message.get(start..)?;
    let end = tail.to_ascii_lowercase().find(" not active")?;
    let cleaned = tail[..end]
        .trim()
        .trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | ':' | ','))
        .trim();
    (!cleaned.is_empty()).then(|| TerminalSessionId::new(cleaned))
}

/// Extracts a cluster ID from network errors formatted like `"cluster <id> is not connected"`
/// or `"cluster '<id>' is not connected"` so UI connection state stays synchronized.
fn extract_disconnected_cluster_id(message: &str) -> Option<ClusterId> {
    let idx = message.find("is not connected")?;
    let prefix = message[..idx].trim_end();
    let raw = prefix
        .rsplit_once("cluster")
        .map(|(_, tail)| tail.trim())
        .unwrap_or_else(|| prefix.split_whitespace().last().unwrap_or(""));
    let cleaned = raw
        .trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | ':' | ','))
        .trim();
    (!cleaned.is_empty()).then(|| ClusterId::from(cleaned))
}

#[cfg(test)]
mod concurrency_regression_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::HashSet;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use clustivo_core::CoreBackend;
    use clustivo_platform::StandardPaths;
    use clustivo_types::{
        AppConfig, AppError, ClusterConnectionState, ClusterId, ControlPlaneHealth, CoreCommand,
        CoreEvent, LogStreamId, LogStreamSpec, LogTarget, MetricsSeries, MetricsSourceKind,
        PlatformProfile, TerminalSessionId, TerminalSize, TerminalTarget, VtGridSnapshot,
    };
    use tokio::sync::{Barrier, Notify, mpsc};
    use tokio_util::sync::CancellationToken;

    use super::{GuiTaskManager, SpawnPolicy, TestUiUpdateFn, coalesce_event_batch};
    use crate::host::{
        RuneAppState, UPDATE_CHECK_INTERVAL_SECS, compute_next_update_check_delay, dispatch_live,
    };
    use crate::state::{ActiveView, GuiAction, GuiState, TaskSlot, TerminalTabMeta};

    type ExecFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

    fn make_test_harness(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
    ) -> (RuneAppState, mpsc::UnboundedReceiver<TestUiUpdateFn>) {
        let (ui_tx, ui_rx) = mpsc::unbounded_channel();
        let gui = GuiState::new(backend.profile(), backend.config());
        let tasks = GuiTaskManager::new_with_test_sink(rt, backend, ui_tx);
        let app_state = RuneAppState::new_with_tasks(gui, tasks);
        (app_state, ui_rx)
    }

    async fn pump_until<F>(
        state: &mut RuneAppState,
        ui_rx: &mut mpsc::UnboundedReceiver<TestUiUpdateFn>,
        timeout: Duration,
        mut pred: F,
    ) where
        F: FnMut(&RuneAppState) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            while let Ok(f) = ui_rx.try_recv() {
                let _changed = f(state);
            }
            if pred(state) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("timed out waiting for RuneAppState predicate");
            }
            if let Ok(Some(f)) =
                tokio::time::timeout(remaining.min(Duration::from_millis(50)), ui_rx.recv()).await
            {
                let _changed = f(state);
            }
        }
    }

    /// CONC-03: Cancelling a slot whose producer is blocked on a full 512-item `mpsc::Sender`
    /// (without checking `cancel`) drops `rx` BEFORE awaiting `producer` and completes promptly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn task_manager_cancel_does_not_deadlock_when_producer_blocked_on_full_channel() {
        struct FloodingBackend {
            blocked_on_send: Arc<Notify>,
            producer_exited: Arc<Notify>,
        }

        impl CoreBackend for FloodingBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                _cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    // Deliberately flood >512 events WITHOUT checking `cancel` so `send().await`
                    // blocks until the batcher drops `rx`.
                    for i in 0..1_200 {
                        if i == 600 {
                            self.blocked_on_send.notify_one();
                        }
                        if events
                            .send(CoreEvent::MutationCompleted {
                                action: format!("flood-{i}"),
                                summary: "burst".to_owned(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    self.producer_exited.notify_one();
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-flood"))
            }
        }

        let blocked = Arc::new(Notify::new());
        let exited = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(FloodingBackend {
            blocked_on_send: Arc::clone(&blocked),
            producer_exited: Arc::clone(&exited),
        });
        let (mut state, mut ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        let slot = TaskSlot::SanitizerScan;
        state.tasks.spawn_commands(
            slot.clone(),
            SpawnPolicy::ReplacePrevious,
            vec![CoreCommand::RunSanitizer {
                cluster_id: ClusterId::from("flood"),
            }],
        );

        // Wait until producer has filled past channel capacity 512.
        tokio::time::timeout(Duration::from_secs(3), blocked.notified())
            .await
            .expect("producer should have flooded >512 events");

        // Cancel slot -> batcher MUST drop `rx` so producer unblocks and exits promptly!
        state.tasks.cancel_slot(&slot);
        tokio::time::timeout(Duration::from_secs(3), exited.notified())
            .await
            .expect("producer blocked on full channel must unblock promptly on cancel_slot");
        pump_until(&mut state, &mut ui_rx, Duration::from_secs(2), |st| {
            st.tasks.active_count() == 0
        })
        .await;
    }

    /// CONC-03: Concurrent `SpawnPolicy::AlwaysRun` tasks in the same slot preserve events from
    /// ALL tasks (never clobbering `slots[slot]`) and `cancel_all()` cancels ALL of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn task_manager_always_run_preserves_events_and_cancels_all_concurrent_tasks() {
        struct ConcurrentAlwaysRunBackend {
            barrier: Arc<Barrier>,
            cancelled_count: Arc<AtomicUsize>,
            hold_until_cancel: Arc<AtomicBool>,
            all_entered: Arc<Notify>,
            entered_count: Arc<AtomicUsize>,
        }

        impl CoreBackend for ConcurrentAlwaysRunBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.hold_until_cancel.load(Ordering::Acquire) {
                        if self.entered_count.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                            self.all_entered.notify_one();
                        }
                        cancel.cancelled().await;
                        self.cancelled_count.fetch_add(1, Ordering::AcqRel);
                        return Ok(());
                    }
                    let action = match cmd {
                        CoreCommand::DeleteAppProject { project_id } => project_id,
                        _ => "other".to_owned(),
                    };
                    // Synchronize both concurrent AlwaysRun tasks so both overlap in flight.
                    let _ = self.barrier.wait().await;
                    drop(
                        events
                            .send(CoreEvent::MutationCompleted {
                                action: action.clone(),
                                summary: format!("completed {action}"),
                            })
                            .await,
                    );
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-always"))
            }
        }

        let cancelled_count = Arc::new(AtomicUsize::new(0));
        let hold_flag = Arc::new(AtomicBool::new(false));
        let all_entered = Arc::new(Notify::new());
        let entered_count = Arc::new(AtomicUsize::new(0));
        let backend: Arc<dyn CoreBackend> = Arc::new(ConcurrentAlwaysRunBackend {
            barrier: Arc::new(Barrier::new(2)),
            cancelled_count: Arc::clone(&cancelled_count),
            hold_until_cancel: Arc::clone(&hold_flag),
            all_entered: Arc::clone(&all_entered),
            entered_count: Arc::clone(&entered_count),
        });
        let (mut state, mut ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        // Part 1: Launch TWO concurrent AlwaysRun commands in TaskSlot::Mutation; BOTH events MUST land!
        state.tasks.spawn_commands(
            TaskSlot::Mutation,
            SpawnPolicy::AlwaysRun,
            vec![CoreCommand::DeleteAppProject {
                project_id: "proj-alpha".to_owned(),
            }],
        );
        state.tasks.spawn_commands(
            TaskSlot::Mutation,
            SpawnPolicy::AlwaysRun,
            vec![CoreCommand::DeleteAppProject {
                project_id: "proj-beta".to_owned(),
            }],
        );

        pump_until(&mut state, &mut ui_rx, Duration::from_secs(3), |st| {
            let has_alpha = st.gui.audit_log.iter().any(|e| e.action == "proj-alpha");
            let has_beta = st.gui.audit_log.iter().any(|e| e.action == "proj-beta");
            has_alpha && has_beta && st.tasks.active_count() == 0
        })
        .await;

        // Part 2: Launch TWO concurrent long-lived AlwaysRun tasks and assert `cancel_all()` cancels BOTH!
        hold_flag.store(true, Ordering::Release);
        state.tasks.spawn_commands(
            TaskSlot::Mutation,
            SpawnPolicy::AlwaysRun,
            vec![CoreCommand::ListAppProjects],
        );
        state.tasks.spawn_commands(
            TaskSlot::Mutation,
            SpawnPolicy::AlwaysRun,
            vec![CoreCommand::ListLocalDevClusters],
        );
        assert_eq!(state.tasks.active_count(), 2);

        tokio::time::timeout(Duration::from_secs(3), all_entered.notified())
            .await
            .expect("both AlwaysRun tasks must start");
        state.tasks.cancel_all();
        let deadline = Instant::now() + Duration::from_secs(3);
        while cancelled_count.load(Ordering::Acquire) < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            cancelled_count.load(Ordering::Acquire),
            2,
            "cancel_all() must cancel ALL concurrent AlwaysRun tasks"
        );
    }

    /// CONC-03: Rapid sequential `SendTerminalRawBytes` actions flow through the per-session
    /// FIFO worker and arrive at the backend in exact strict byte order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_keystrokes_preserve_strict_fifo_order() {
        struct RecordingTerminalBackend {
            received: Arc<Mutex<Vec<u8>>>,
            done_notify: Arc<Notify>,
            expected_len: usize,
        }

        impl CoreBackend for RecordingTerminalBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                _events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if let CoreCommand::TerminalInput { data, .. } = cmd {
                        tokio::task::yield_now().await;
                        let mut g = self.received.lock().unwrap();
                        g.extend_from_slice(&data);
                        if g.len() >= self.expected_len {
                            self.done_notify.notify_one();
                        }
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-tty-fifo"))
            }
        }

        let expected = b"kubectl get pods -A --watch\r";
        let received = Arc::new(Mutex::new(Vec::new()));
        let done_notify = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(RecordingTerminalBackend {
            received: Arc::clone(&received),
            done_notify: Arc::clone(&done_notify),
            expected_len: expected.len(),
        });
        let (mut state, _ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        state.gui.terminal.active_session_id = Some(TerminalSessionId::new("exec:fifo-test"));
        let mut tx = rune::Tx::default();
        for &b in expected {
            dispatch_live(
                &mut state,
                &mut tx,
                GuiAction::SendTerminalRawBytes(vec![b]),
            );
        }

        tokio::time::timeout(Duration::from_secs(3), done_notify.notified())
            .await
            .expect("all terminal keystrokes must be delivered");
        assert_eq!(
            received.lock().unwrap().as_slice(),
            expected,
            "terminal keystrokes must arrive in strict FIFO order"
        );
        state.tasks.cancel_all();
    }

    /// CONC-04: `hydrate_cluster` runs ALL long-lived watches (Pod, Deployment, Service, Node)
    /// AND ALL metadata commands (TLS, Webhooks, Operators, SavedPortForwards, Audit, Templates,
    /// WorkspaceState, Metrics) even when `WatchResourceKind` stays open forever until cancelled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hydrate_cluster_runs_all_watches_and_metadata_with_long_lived_watch_backend() {
        struct LongLivedWatchBackend {
            seen: Arc<Mutex<HashSet<String>>>,
        }

        impl LongLivedWatchBackend {
            fn mark(&self, tag: impl Into<String>) {
                self.seen.lock().unwrap().insert(tag.into());
            }
        }

        impl CoreBackend for LongLivedWatchBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    match cmd {
                        CoreCommand::ConnectCluster { cluster_id } => {
                            self.mark("connect");
                            drop(
                                events
                                    .send(CoreEvent::ClusterStateChanged {
                                        cluster_id,
                                        state: ClusterConnectionState::Connected,
                                        version: Some("v1.34.0".to_owned()),
                                    })
                                    .await,
                            );
                        }
                        CoreCommand::WatchResourceKind { kind, .. } => {
                            self.mark(format!("watch:{}", kind.kind));
                            // Mimic live RealCoreBackend: block until cancelled!
                            cancel.cancelled().await;
                        }
                        CoreCommand::ProbeControlPlane { .. } => self.mark("probe"),
                        CoreCommand::EvaluateRbac { .. } => self.mark("rbac"),
                        CoreCommand::InspectTlsCerts { .. } => self.mark("tls"),
                        CoreCommand::LoadSavedPortForwards => self.mark("saved_pf"),
                        CoreCommand::LoadAuditHistory { .. } => self.mark("audit"),
                        CoreCommand::ListYamlTemplates { .. } => self.mark("templates"),
                        CoreCommand::InspectWebhooks { .. } => self.mark("webhooks"),
                        CoreCommand::InspectOperators { .. } => self.mark("operators"),
                        CoreCommand::LoadUiWorkspaceState { .. } => self.mark("workspace"),
                        CoreCommand::PollMetrics { .. } => self.mark("metrics"),
                        _ => {}
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-hydrate"))
            }
        }

        let seen = Arc::new(Mutex::new(HashSet::new()));
        let backend: Arc<dyn CoreBackend> = Arc::new(LongLivedWatchBackend {
            seen: Arc::clone(&seen),
        });
        let (mut state, mut ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        let cid = ClusterId::from("live-cluster");
        state.gui.select_cluster_local(cid.clone());
        state.hydrate_cluster(cid);

        let required = [
            "connect",
            "probe",
            "rbac",
            "watch:Pod",
            "watch:Deployment",
            "watch:Service",
            "watch:Node",
            "tls",
            "saved_pf",
            "audit",
            "templates",
            "webhooks",
            "operators",
            "workspace",
            "metrics",
        ];

        let seen_check = Arc::clone(&seen);
        pump_until(&mut state, &mut ui_rx, Duration::from_secs(5), |_| {
            let g = seen_check.lock().unwrap();
            required.iter().all(|k| g.contains(*k))
        })
        .await;

        state.tasks.cancel_all();
    }

    /// CONC-04: Switching to or refreshing `ActiveView::Pulse` executes BOTH `ProbeControlPlane`
    /// AND `PollMetrics` in a single `TaskSlot::MetricsPoll` batch (never dropping `PollMetrics`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pulse_refresh_executes_both_probe_control_plane_and_poll_metrics() {
        struct PulseBackend {
            probed: Arc<AtomicBool>,
            polled: Arc<AtomicBool>,
            done: Arc<Notify>,
        }

        impl CoreBackend for PulseBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    match cmd {
                        CoreCommand::ProbeControlPlane { cluster_id } => {
                            self.probed.store(true, Ordering::Release);
                            drop(
                                events
                                    .send(CoreEvent::ControlPlaneUpdated {
                                        cluster_id,
                                        health: ControlPlaneHealth::default(),
                                    })
                                    .await,
                            );
                        }
                        CoreCommand::PollMetrics { cluster_id, .. } => {
                            self.polled.store(true, Ordering::Release);
                            drop(
                                events
                                    .send(CoreEvent::MetricsUpdated {
                                        cluster_id,
                                        series: Vec::new(),
                                    })
                                    .await,
                            );
                            self.done.notify_one();
                        }
                        _ => {}
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-pulse"))
            }
        }

        let probed = Arc::new(AtomicBool::new(false));
        let polled = Arc::new(AtomicBool::new(false));
        let done = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(PulseBackend {
            probed: Arc::clone(&probed),
            polled: Arc::clone(&polled),
            done: Arc::clone(&done),
        });
        let (mut state, _ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        let cid = ClusterId::from("pulse-dev");
        state.gui.select_cluster_local(cid.clone());
        state
            .gui
            .clusters
            .entry(cid)
            .or_default()
            .entry
            .connection_state = ClusterConnectionState::Connected;
        let mut tx = rune::Tx::default();
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::SetActiveView(ActiveView::Pulse),
        );

        tokio::time::timeout(Duration::from_secs(3), done.notified())
            .await
            .expect("PollMetrics must not be dropped by IgnoreIfRunning on Pulse");
        assert!(probed.load(Ordering::Acquire));
        assert!(polled.load(Ordering::Acquire));
    }

    /// Regression test for live diagnostic bug: navigating to cluster-scoped views while a
    /// cluster is still `Connecting` or `Disconnected` must NOT dispatch premature cluster probes
    /// (which fail with `cluster <id> is not connected`); instead `on_cluster_connected` refreshes
    /// the active view as soon as `ConnectCluster` succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unconnected_cluster_defers_view_refresh_until_connected() {
        struct CountingBackend {
            helm_calls: Arc<AtomicUsize>,
            helm_done: Arc<Notify>,
        }

        impl CoreBackend for CountingBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                _events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if matches!(cmd, CoreCommand::ListHelmReleases { .. }) {
                        self.helm_calls.fetch_add(1, Ordering::AcqRel);
                        self.helm_done.notify_one();
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-unconnected"))
            }
        }

        let helm_calls = Arc::new(AtomicUsize::new(0));
        let helm_done = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(CountingBackend {
            helm_calls: Arc::clone(&helm_calls),
            helm_done: Arc::clone(&helm_done),
        });
        let (mut state, _ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        let cid = ClusterId::from("connecting-k0s");
        state.gui.select_cluster_local(cid.clone());
        state
            .gui
            .clusters
            .entry(cid.clone())
            .or_default()
            .entry
            .connection_state = ClusterConnectionState::Connecting;
        state.pending_hydration_watches.insert(cid.clone());

        let mut tx = rune::Tx::default();
        let premature_cmds = crate::host::apply_action_local(
            &mut state.gui,
            &mut tx,
            GuiAction::SetActiveView(ActiveView::Helm),
        );
        assert!(
            premature_cmds.is_empty(),
            "SetActiveView(Helm) must not fire cluster commands while cluster is Connecting"
        );

        // Once the cluster transitions to Connected, `on_cluster_connected` hydrates the active view.
        state
            .gui
            .clusters
            .entry(cid.clone())
            .or_default()
            .entry
            .connection_state = ClusterConnectionState::Connected;
        state.on_cluster_connected(&cid);

        tokio::time::timeout(Duration::from_secs(3), helm_done.notified())
            .await
            .expect("on_cluster_connected must trigger deferred Helm refresh once Connected");
        assert_eq!(helm_calls.load(Ordering::Acquire), 1);
    }

    /// Regression test for v0.3.0 Catalog -> SelectCluster diagnostic bug:
    /// `LoadFavorites` (`TaskSlot::WorkspaceState`) previously sat in the middle of
    /// `enqueue_cluster_hydration_cmds`, splitting `TaskSlot::ClusterConnect(cid)` into two
    /// `ReplacePrevious` batches. The second batch immediately cancelled `ConnectCluster` and
    /// fired `InspectWebhooks` / `InspectOperators` / `PollMetrics` against the unconnected cluster,
    /// producing `ERROR cluster <id> is not connected` in the same second as `[NAV] cluster:<id>`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn select_cluster_from_catalog_runs_connect_before_hydration_probes() {
        struct HydrationOrderBackend {
            connected: Arc<Mutex<HashSet<ClusterId>>>,
            premature_errors: Arc<Mutex<Vec<String>>>,
            seen_tags: Arc<Mutex<HashSet<String>>>,
            favorites_loaded: Arc<AtomicBool>,
        }

        impl CoreBackend for HydrationOrderBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let check_connected = |cid: &ClusterId, op: &str| {
                        if !self.connected.lock().unwrap().contains(cid) {
                            let msg = format!("cluster `{cid}` is not connected during {op}");
                            self.premature_errors.lock().unwrap().push(msg.clone());
                            return Err(AppError::new(clustivo_types::ErrorKind::Network, msg));
                        }
                        Ok(())
                    };
                    match cmd {
                        CoreCommand::ConnectCluster { cluster_id } => {
                            // Yield so a split ReplacePrevious batch would have a chance to cancel us.
                            tokio::task::yield_now().await;
                            if cancel.is_cancelled() {
                                return Ok(());
                            }
                            self.connected.lock().unwrap().insert(cluster_id.clone());
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("connect:{cluster_id}"));
                            drop(
                                events
                                    .send(CoreEvent::ClusterStateChanged {
                                        cluster_id,
                                        state: ClusterConnectionState::Connected,
                                        version: Some("v1.34.0".to_owned()),
                                    })
                                    .await,
                            );
                        }
                        CoreCommand::DisconnectCluster { cluster_id } => {
                            self.connected.lock().unwrap().remove(&cluster_id);
                            drop(
                                events
                                    .send(CoreEvent::ClusterStateChanged {
                                        cluster_id,
                                        state: ClusterConnectionState::Disconnected,
                                        version: None,
                                    })
                                    .await,
                            );
                        }
                        CoreCommand::ProbeControlPlane { cluster_id } => {
                            check_connected(&cluster_id, "ProbeControlPlane")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("probe:{cluster_id}"));
                        }
                        CoreCommand::EvaluateRbac { cluster_id, .. } => {
                            check_connected(&cluster_id, "EvaluateRbac")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("rbac:{cluster_id}"));
                        }
                        CoreCommand::InspectTlsCerts { cluster_id, .. } => {
                            check_connected(&cluster_id, "InspectTlsCerts")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("tls:{cluster_id}"));
                        }
                        CoreCommand::InspectWebhooks { cluster_id } => {
                            check_connected(&cluster_id, "InspectWebhooks")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("webhooks:{cluster_id}"));
                        }
                        CoreCommand::InspectOperators { cluster_id } => {
                            check_connected(&cluster_id, "InspectOperators")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("operators:{cluster_id}"));
                        }
                        CoreCommand::PollMetrics { cluster_id, .. } => {
                            check_connected(&cluster_id, "PollMetrics")?;
                            self.seen_tags
                                .lock()
                                .unwrap()
                                .insert(format!("metrics:{cluster_id}"));
                        }
                        CoreCommand::LoadFavorites => {
                            self.favorites_loaded.store(true, Ordering::Release);
                        }
                        CoreCommand::WatchResourceKind {
                            cluster_ids, kind, ..
                        } => {
                            for cid in cluster_ids {
                                check_connected(
                                    &cid,
                                    &format!("WatchResourceKind({})", kind.kind),
                                )?;
                            }
                            cancel.cancelled().await;
                        }
                        _ => {}
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-catalog-nav"))
            }
        }

        let connected = Arc::new(Mutex::new(HashSet::new()));
        let premature_errors = Arc::new(Mutex::new(Vec::new()));
        let seen_tags = Arc::new(Mutex::new(HashSet::new()));
        let favorites_loaded = Arc::new(AtomicBool::new(false));
        let backend: Arc<dyn CoreBackend> = Arc::new(HydrationOrderBackend {
            connected: Arc::clone(&connected),
            premature_errors: Arc::clone(&premature_errors),
            seen_tags: Arc::clone(&seen_tags),
            favorites_loaded: Arc::clone(&favorites_loaded),
        });
        let (mut state, mut ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);
        let mut tx = rune::Tx::default();

        for raw_cid in ["passiontech-k0s-ops", "passiontech-k0s-nonprod"] {
            let cid = ClusterId::from(raw_cid);
            state
                .gui
                .clusters
                .entry(cid.clone())
                .or_default()
                .entry
                .connection_state = ClusterConnectionState::Disconnected;
            dispatch_live(
                &mut state,
                &mut tx,
                GuiAction::EnterGlobalScope(ActiveView::Catalog),
            );
            dispatch_live(&mut state, &mut tx, GuiAction::SelectCluster(cid.clone()));

            let required = [
                format!("connect:{raw_cid}"),
                format!("probe:{raw_cid}"),
                format!("rbac:{raw_cid}"),
                format!("tls:{raw_cid}"),
                format!("webhooks:{raw_cid}"),
                format!("operators:{raw_cid}"),
                format!("metrics:{raw_cid}"),
            ];
            let seen_check = Arc::clone(&seen_tags);
            let fav_check = Arc::clone(&favorites_loaded);
            pump_until(&mut state, &mut ui_rx, Duration::from_secs(5), |st| {
                let g = seen_check.lock().unwrap();
                st.gui.is_cluster_connected(&cid)
                    && fav_check.load(Ordering::Acquire)
                    && required.iter().all(|k| g.contains(k))
            })
            .await;
            assert!(
                premature_errors.lock().unwrap().is_empty(),
                "unexpected premature cluster commands for {raw_cid}: {:?}",
                premature_errors.lock().unwrap()
            );
        }

        // Reconnect-after-disconnect from Catalog must also execute ConnectCluster first.
        let ops_cid = ClusterId::from("passiontech-k0s-ops");
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::DisconnectCluster(ops_cid.clone()),
        );
        pump_until(&mut state, &mut ui_rx, Duration::from_secs(3), |st| {
            !st.gui.is_cluster_connected(&ops_cid)
        })
        .await;
        seen_tags.lock().unwrap().clear();
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::EnterGlobalScope(ActiveView::Catalog),
        );
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::SelectCluster(ops_cid.clone()),
        );
        let seen_reconnect = Arc::clone(&seen_tags);
        pump_until(&mut state, &mut ui_rx, Duration::from_secs(5), |st| {
            let g = seen_reconnect.lock().unwrap();
            st.gui.is_cluster_connected(&ops_cid)
                && g.contains(&format!("connect:{ops_cid}"))
                && g.contains(&format!("webhooks:{ops_cid}"))
        })
        .await;
        assert!(
            premature_errors.lock().unwrap().is_empty(),
            "unexpected premature commands on reconnect: {:?}",
            premature_errors.lock().unwrap()
        );

        // OpenClusterView on an unconnected cluster must also connect before firing view probes.
        let third_cid = ClusterId::from("passiontech-k0s-staging");
        state
            .gui
            .clusters
            .entry(third_cid.clone())
            .or_default()
            .entry
            .connection_state = ClusterConnectionState::Disconnected;
        seen_tags.lock().unwrap().clear();
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::OpenClusterView {
                cluster_id: third_cid.clone(),
                view: ActiveView::Helm,
            },
        );
        let seen_open = Arc::clone(&seen_tags);
        pump_until(&mut state, &mut ui_rx, Duration::from_secs(5), |st| {
            let g = seen_open.lock().unwrap();
            st.gui.is_cluster_connected(&third_cid)
                && g.contains(&format!("connect:{third_cid}"))
                && g.contains(&format!("webhooks:{third_cid}"))
        })
        .await;
        assert!(
            premature_errors.lock().unwrap().is_empty(),
            "unexpected premature commands on OpenClusterView: {:?}",
            premature_errors.lock().unwrap()
        );

        state.tasks.cancel_all();
    }

    /// CONC-20: Periodic update check schedules ONLY the remaining duration rather than pushing
    /// 12 hours forward on every 5-second `WAKE_AGE_TICK`.
    #[test]
    fn poll_app_state_schedules_update_check_for_remaining_interval_not_full_12h() {
        let base = Instant::now();
        let full = Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS);
        let almost_due = base + full - Duration::from_secs(60);

        let delay = compute_next_update_check_delay(Some(base), almost_due)
            .expect("should still have 60s remaining");
        assert_eq!(
            delay,
            Duration::from_secs(60),
            "must schedule remaining 60s, NOT another full 12h"
        );

        let overdue = base + full + Duration::from_secs(5);
        assert!(
            compute_next_update_check_delay(Some(base), overdue).is_none(),
            "overdue check must fire immediately"
        );
    }

    /// COV-05 / XPLAT-11 (`F-01.12`, `F-17.2`): Hiding the window via `on_visibility(false)`
    /// pauses `poll_app_state` background wakes (including `WAKE_UPDATE_CHECK` so `CheckForUpdates`
    /// is never spawned while hidden), and `on_visibility(true)` re-arms and resumes polling.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cov05_hidden_window_pauses_update_check_and_visible_resumes_it() {
        struct UpdateCheckSpyBackend {
            checks: Arc<AtomicUsize>,
            checked_notify: Arc<Notify>,
        }

        impl CoreBackend for UpdateCheckSpyBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                _events: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if matches!(cmd, CoreCommand::CheckForUpdates { .. }) {
                        self.checks.fetch_add(1, Ordering::AcqRel);
                        self.checked_notify.notify_one();
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(
                    std::env::temp_dir().join("clustivo-gui-test-visibility-pause"),
                )
            }
        }

        let checks = Arc::new(AtomicUsize::new(0));
        let checked_notify = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(UpdateCheckSpyBackend {
            checks: Arc::clone(&checks),
            checked_notify: Arc::clone(&checked_notify),
        });
        let (mut state, _ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);
        state.gui.config.update_settings.auto_check = true;
        // Simulate an already-overdue 12h periodic check so a visible poll would fire immediately.
        state.gui.last_periodic_update_check_instant =
            Instant::now().checked_sub(Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS + 60));
        if state.gui.last_periodic_update_check_instant.is_none() {
            // Monotonic clock started <12h ago (e.g. fresh container): force zero remaining by
            // verifying early return while hidden and non-false poll return when visible.
            state.gui.last_periodic_update_check_instant = Some(Instant::now());
        }

        let mut tx = rune::Tx::default();
        crate::host::apply_visibility_transition(&mut state.visible, &state.gui, false, &mut tx);
        assert!(!state.visible);

        // While hidden, poll_app_state must short-circuit and spawn zero update checks.
        let hidden_changed = crate::host::poll_app_state(&mut state, 0.0, &mut tx);
        assert!(
            !hidden_changed,
            "hidden window poll must pause background update checks and return false"
        );
        assert_eq!(
            checks.load(Ordering::Acquire),
            0,
            "CheckForUpdates must NOT fire while window is hidden"
        );

        // Re-showing the window re-arms WAKE_UPDATE_CHECK and allows polling to resume.
        crate::host::apply_visibility_transition(&mut state.visible, &state.gui, true, &mut tx);
        assert!(state.visible);

        let overdue =
            Instant::now().checked_sub(Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS + 60));
        if let Some(past) = overdue {
            state.gui.last_periodic_update_check_instant = Some(past);
            let visible_changed = crate::host::poll_app_state(&mut state, 0.0, &mut tx);
            assert!(
                visible_changed,
                "overdue update check must run once window becomes visible"
            );
            tokio::time::timeout(Duration::from_secs(3), checked_notify.notified())
                .await
                .expect("CheckForUpdates must execute once window is visible");
            assert_eq!(checks.load(Ordering::Acquire), 1);
        } else {
            // Even on fresh-boot runners with <12h uptime, visible poll runs normally (not blocked).
            let _ = crate::host::poll_app_state(&mut state, 0.0, &mut tx);
            assert_eq!(checks.load(Ordering::Acquire), 0);
        }
    }

    /// CONC-22: `CloseTerminalTab` and `StopLogStream` immediately cancel their matching
    /// `TaskSlot::Terminal(id)` and `TaskSlot::LogStream(id)` tokens inside `dispatch_live`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_terminal_and_log_tabs_cancels_matching_task_slots_immediately() {
        struct StreamCancelBackend {
            term_started: Arc<Notify>,
            log_started: Arc<Notify>,
            term_cancelled: Arc<Notify>,
            log_cancelled: Arc<Notify>,
        }

        impl CoreBackend for StreamCancelBackend {
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                cmd: CoreCommand,
                _events: mpsc::Sender<CoreEvent>,
                cancel: CancellationToken,
            ) -> ExecFuture<'async_trait>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    match cmd {
                        CoreCommand::OpenTerminal { .. } => {
                            self.term_started.notify_one();
                            cancel.cancelled().await;
                            self.term_cancelled.notify_one();
                        }
                        CoreCommand::StartLogStream(_) => {
                            self.log_started.notify_one();
                            cancel.cancelled().await;
                            self.log_cancelled.notify_one();
                        }
                        _ => {}
                    }
                    Ok(())
                })
            }
            fn profile(&self) -> PlatformProfile {
                PlatformProfile::default()
            }
            fn config(&self) -> AppConfig {
                AppConfig::default()
            }
            fn paths(&self) -> StandardPaths {
                StandardPaths::for_home(std::env::temp_dir().join("clustivo-gui-test-close-slots"))
            }
        }

        let term_started = Arc::new(Notify::new());
        let log_started = Arc::new(Notify::new());
        let term_cancelled = Arc::new(Notify::new());
        let log_cancelled = Arc::new(Notify::new());
        let backend: Arc<dyn CoreBackend> = Arc::new(StreamCancelBackend {
            term_started: Arc::clone(&term_started),
            log_started: Arc::clone(&log_started),
            term_cancelled: Arc::clone(&term_cancelled),
            log_cancelled: Arc::clone(&log_cancelled),
        });
        let (mut state, _ui_rx) = make_test_harness(tokio::runtime::Handle::current(), backend);

        let term_sid = TerminalSessionId::new("exec:close-me");
        let log_sid = LogStreamId::new("logs:close-me");
        state.gui.terminal.sessions.push(TerminalTabMeta {
            session_id: term_sid.clone(),
            title: "close-me".to_owned(),
            kind_badge: "exec".to_owned(),
            context_label: "dev".to_owned(),
            cluster_id: Some(ClusterId::from("dev")),
            namespace: None,
            closed_reason: None,
        });
        state.gui.terminal.active_session_id = Some(term_sid.clone());
        state.gui.logs.active_stream_id = Some(log_sid.clone());

        state.tasks.spawn_commands(
            TaskSlot::Terminal(term_sid.clone()),
            SpawnPolicy::ReplacePrevious,
            vec![CoreCommand::OpenTerminal {
                session_id: term_sid.clone(),
                target: TerminalTarget::LocalContextShell {
                    cluster_id: ClusterId::from("dev"),
                    namespace: None,
                    shell: None,
                },
                size: TerminalSize::default(),
            }],
        );
        state.tasks.spawn_commands(
            TaskSlot::LogStream(log_sid.clone()),
            SpawnPolicy::ReplacePrevious,
            vec![CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                stream_id: log_sid.clone(),
                cluster_id: ClusterId::from("dev"),
                namespace: "default".to_owned(),
                target: LogTarget::Pod {
                    name: "api-0".to_owned(),
                    container: None,
                },
                follow: true,
                previous: false,
                timestamps: true,
                tail_lines: Some(50),
                since_seconds: None,
                max_concurrent_streams: 4,
                include_init_containers: false,
                watch_rollout: true,
                additional_namespaces: Vec::new(),
                additional_cluster_ids: Vec::new(),
            }))],
        );

        tokio::time::timeout(Duration::from_secs(3), term_started.notified())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), log_started.notified())
            .await
            .unwrap();

        let mut tx = rune::Tx::default();
        dispatch_live(
            &mut state,
            &mut tx,
            GuiAction::CloseTerminalTab(term_sid.clone()),
        );
        dispatch_live(&mut state, &mut tx, GuiAction::StopLogStream);
        assert!(!state.tasks.is_slot_active(&TaskSlot::Terminal(term_sid)));
        assert!(!state.tasks.is_slot_active(&TaskSlot::LogStream(log_sid)));

        tokio::time::timeout(Duration::from_secs(3), term_cancelled.notified())
            .await
            .expect("CloseTerminalTab must immediately cancel TaskSlot::Terminal");
        tokio::time::timeout(Duration::from_secs(3), log_cancelled.notified())
            .await
            .expect("StopLogStream must immediately cancel TaskSlot::LogStream");
    }

    /// CONC-22: 60 ms batcher coalesces duplicate `TerminalFrameUpdated` (per session) and
    /// `MetricsUpdated` (per cluster) keeping only the latest frame while preserving other events.
    #[test]
    fn batcher_coalesces_duplicate_terminal_frames_within_60ms_window() {
        let sid_a = TerminalSessionId::new("exec:a");
        let sid_b = TerminalSessionId::new("exec:b");
        let cid = ClusterId::from("dev");

        let mut batch = Vec::new();
        for i in 0..50 {
            batch.push(CoreEvent::TerminalFrameUpdated {
                session_id: sid_a.clone(),
                snapshot: VtGridSnapshot {
                    title: format!("frame-a-{i}"),
                    ..VtGridSnapshot::default()
                },
            });
        }
        batch.push(CoreEvent::MutationCompleted {
            action: "keep".to_owned(),
            summary: "must remain".to_owned(),
        });
        batch.push(CoreEvent::TerminalFrameUpdated {
            session_id: sid_b.clone(),
            snapshot: VtGridSnapshot {
                title: "frame-b-final".to_owned(),
                ..VtGridSnapshot::default()
            },
        });
        batch.push(CoreEvent::MetricsUpdated {
            cluster_id: cid.clone(),
            series: Vec::new(),
        });
        batch.push(CoreEvent::MetricsUpdated {
            cluster_id: cid.clone(),
            series: vec![MetricsSeries {
                id: "cpu".to_owned(),
                label: "CPU".to_owned(),
                unit: clustivo_types::MetricUnit::Millicores,
                source: MetricsSourceKind::MetricsServer,
                points: Vec::new(),
            }],
        });

        let coalesced = coalesce_event_batch(batch);
        assert_eq!(
            coalesced.len(),
            4,
            "expected 1 frame for A + 1 mutation + 1 frame for B + 1 metrics update"
        );
        assert!(matches!(
            &coalesced[0],
            CoreEvent::TerminalFrameUpdated { session_id, snapshot }
                if session_id == &sid_a && snapshot.title == "frame-a-49"
        ));
        assert!(matches!(
            &coalesced[1],
            CoreEvent::MutationCompleted { action, .. } if action == "keep"
        ));
        assert!(matches!(
            &coalesced[2],
            CoreEvent::TerminalFrameUpdated { session_id, snapshot }
                if session_id == &sid_b && snapshot.title == "frame-b-final"
        ));
        assert!(matches!(
            &coalesced[3],
            CoreEvent::MetricsUpdated { cluster_id, series }
                if cluster_id == &cid && series.len() == 1
        ));
    }
}

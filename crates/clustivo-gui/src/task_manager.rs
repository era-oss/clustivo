//! Multi-slot async [`GuiTaskManager`] executing [`CoreCommand`]s against
//! `Arc<dyn CoreBackend>` with generation IDs, [`CancellationToken`]s, and a 60 ms
//! coalescing event batcher committing via `AppHandle::update_if`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clustivo_core::CoreBackend;
use clustivo_types::{CoreCommand, CoreEvent};
use rune::AppHandle;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::host::RuneAppState;
use crate::state::TaskSlot;

/// Batch flush interval coalescing high-frequency watch & log event bursts.
pub const EVENT_BATCH_INTERVAL: Duration = Duration::from_millis(60);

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

/// Coordinates concurrent background Tokio tasks and routes batched [`CoreEvent`]s
/// back into Rune's UI thread via [`AppHandle::update_if`].
pub struct GuiTaskManager {
    rt: tokio::runtime::Handle,
    backend: Arc<dyn CoreBackend>,
    handle: AppHandle<RuneAppState>,
    slots: HashMap<TaskSlot, ActiveSlot>,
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
            handle,
            slots: HashMap::new(),
            next_gen: 1,
        }
    }

    #[must_use]
    pub fn backend(&self) -> &Arc<dyn CoreBackend> {
        &self.backend
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_current(&self, slot: &TaskSlot, gen_id: u64) -> bool {
        self.slots.get(slot).is_some_and(|s| s.gen_id == gen_id)
    }

    pub fn finish_slot(&mut self, slot: &TaskSlot, gen_id: u64) {
        if self.is_current(slot, gen_id) {
            self.slots.remove(slot);
        }
    }

    pub fn cancel_slot(&mut self, slot: &TaskSlot) {
        if let Some(active) = self.slots.remove(slot) {
            active.cancel.cancel();
        }
    }

    pub fn cancel_all(&mut self) {
        for (_, active) in self.slots.drain() {
            active.cancel.cancel();
        }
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
        match policy {
            SpawnPolicy::IgnoreIfRunning if self.slots.contains_key(&slot) => return false,
            SpawnPolicy::ReplacePrevious => {
                self.cancel_slot(&slot);
            }
            SpawnPolicy::IgnoreIfRunning | SpawnPolicy::AlwaysRun => {}
        }

        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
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
        let slot_for_task = slot.clone();
        let rt_clone = self.rt.clone();

        self.rt.spawn(async move {
            let (tx, mut rx) = mpsc::channel::<CoreEvent>(512);
            let exec_cancel = cancel.clone();
            let exec_backend = Arc::clone(&backend);

            let producer = rt_clone.spawn(async move {
                for cmd in commands {
                    if exec_cancel.is_cancelled() {
                        break;
                    }
                    if let Err(err) = exec_backend.execute(cmd, tx.clone(), exec_cancel.clone()).await
                    {
                        drop(tx.send(CoreEvent::Error(err)).await);
                    }
                }
            });

            let mut pending: Vec<CoreEvent> = Vec::with_capacity(64);
            let mut last_flush = Instant::now();
            let mut interval = tokio::time::interval(EVENT_BATCH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        break;
                    }
                    maybe_ev = rx.recv() => {
                        match maybe_ev {
                            Some(ev) => {
                                pending.push(ev);
                                if pending.len() >= 128 || last_flush.elapsed() >= EVENT_BATCH_INTERVAL {
                                    let batch = std::mem::take(&mut pending);
                                    flush_batch(&handle, &slot_for_task, gen_id, batch);
                                    last_flush = Instant::now();
                                }
                            }
                            None => {
                                if !pending.is_empty() {
                                    let batch = std::mem::take(&mut pending);
                                    flush_batch(&handle, &slot_for_task, gen_id, batch);
                                }
                                break;
                            }
                        }
                    }
                    _ = interval.tick() => {
                        if !pending.is_empty() {
                            let batch = std::mem::take(&mut pending);
                            flush_batch(&handle, &slot_for_task, gen_id, batch);
                            last_flush = Instant::now();
                        }
                    }
                }
            }

            drop(producer.await);

            let slot_done = slot_for_task.clone();
            handle.update_if(move |state, _tx| {
                let was_current = state.tasks.is_current(&slot_done, gen_id);
                state.tasks.finish_slot(&slot_done, gen_id);
                state.gui.active_task_count = state.tasks.active_count();
                was_current
            });
        });

        true
    }
}

fn flush_batch(
    handle: &AppHandle<RuneAppState>,
    slot: &TaskSlot,
    gen_id: u64,
    batch: Vec<CoreEvent>,
) {
    let slot_owned = slot.clone();
    handle.update_if(move |state, _tx| {
        if !state.tasks.is_current(&slot_owned, gen_id) {
            return false;
        }
        let mut changed = false;
        for ev in batch {
            if state.gui.apply_core_event(ev) {
                changed = true;
            }
        }
        state.gui.active_task_count = state.tasks.active_count();
        changed
    });
}

# Clustivo Concurrency, Async & Lifecycle Code Review — Round 2

**Scope:** All 9 workspace crates (`crates/clustivo-{types,platform,k8s,helm,analysis,terminal,core,i18n,gui}`).  
**Focus Tracks:**
1. Lock Ordering (`std::sync::Mutex`/`RwLock`/`DashMap`) & Blocking Operations on Tokio Runtime / UI Thread
2. Task, Channel, FD & Subprocess Leaks / Cancellation Bugs (`tokio::spawn`, `std::thread::spawn`, `Drop`)
3. Reflector Watch, Delta Reconnect (`410 Gone`), Chunking & State Ordering Races
4. Terminal PTY/ConPTY, Remote Exec WebSocket & `LogEngine` Concurrency
5. GUI `GuiTaskManager` Generation IDs, 60 ms Event Batcher, `WAKE_*` Timers & Shutdown Choreography

---

## Executive Summary

| Severity | Count | Finding IDs |
| :--- | :---: | :--- |
| **CRITICAL** | 7 | `CONC-01`, `CONC-02`, `CONC-03`, `CONC-04`, `CONC-05`, `CONC-06`, `CONC-07` |
| **HIGH** | 11 | `CONC-08`, `CONC-09`, `CONC-10`, `CONC-11`, `CONC-12`, `CONC-13`, `CONC-14`, `CONC-15`, `CONC-16`, `CONC-17`, `CONC-18` |
| **MEDIUM** | 5 | `CONC-19`, `CONC-20`, `CONC-21`, `CONC-22`, `CONC-23` |
| **LOW** | 2 | `CONC-24`, `CONC-25` |
| **Total** | **25** | |

### Verified Strong Controls (Audited — No Defect Found)
- **Zero `std::sync` Lock Guards Held Across `.await`:** Enforced compile-time via workspace `clippy::await_holding_lock = "deny"` and confirmed manually across `clustivo-core`, `clustivo-k8s`, `clustivo-terminal`, `clustivo-platform`, and `clustivo-gui`.
- **Layer 0 / Pure-Analysis Isolation:** `clustivo-types`, `clustivo-analysis`, and `clustivo-i18n` contain zero `tokio`, zero I/O, and zero global mutexes/channels.
- **`TerminalSession` Lock Order (`crates/clustivo-terminal/src/emulator.rs`):** Every method (`process_bytes`, `drain_pty_writes`, `snapshot`) acquires `inner` strictly before `events`, preventing lock-inversion cycles between emulator state and event proxy.
- **`DashMap` Iteration-Then-Mutate Hygiene:** `WatchManager::stop_watch`/`stop_all`, `PortForwardManager::stop_all`, and `ClusterPool::sweep_all_resources` collect keys into a `Vec` before removing/re-reading entries, avoiding single-thread `DashMap` shard self-deadlocks.
- **`ApiRateLimiter` (`crates/clustivo-k8s/src/network.rs:265-290`):** Drops its `Mutex` guard before `tokio::time::sleep` and reserves token debt atomically to prevent thundering herds.
- **K8s Metadata Caches (`DiscoveryCache`, `RbacEvaluator`, `OpenApiSchemaCache`):** Drop all `std::sync::Mutex`/`RwLock` guards strictly prior to every network `.await`.

---

## CRITICAL Findings

### CONC-01 — `TerminalManager` + `LocalPtyTransport` Deadlock (`DashMap` Shard Lock Held Across Blocking PTY Write & Tokio-Thread `child.wait()`) + ConPTY/Unix Teardown Races

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-terminal/src/manager.rs:84-101, 156-201, 226-231` (`open_local`, `write_input`, `write_key`, `write_paste`, `resize`, `close`)
  - `crates/clustivo-terminal/src/pty.rs:519-584, 612-674` (`LocalPtyTransport::spawn`, `write_bytes`, `resize`, `close`, `Drop`)

```rust
// crates/clustivo-terminal/src/manager.rs:156-165, 226-231
pub async fn write_input(&self, session_id: &TerminalSessionId, data: &[u8]) -> Result<(), AppError> {
    let entry = self.sessions.get(session_id).ok_or_else(|| { ... })?;
    entry.transport.write_bytes(data) // <-- holds DashMap shard read lock across blocking OS write!
}

pub async fn close(&self, session_id: &TerminalSessionId) -> Result<(), AppError> {
    if let Some((_, session)) = self.sessions.remove(session_id) { // <-- shard WRITE lock!
        session.transport.close()?; // <-- synchronous child.kill() + child.wait() on Tokio worker!
    }
    Ok(())
}
```

```rust
// crates/clustivo-terminal/src/pty.rs:561-568, 616-626, 643-656
// Reader thread:
closed_reader.store(true, Ordering::Release);
if let Ok(mut guard) = child_reader.lock()
    && let Some(mut c) = guard.take()
    && let Err(err) = c.wait() { ... }

// TerminalTransport::write_bytes:
let mut writer = self.writer.lock()?;
writer.write_all(data)?; // blocking OS PTY write!
writer.flush()?;

// TerminalTransport::close:
let already_closed = self.closed.swap(true, Ordering::AcqRel);
if !already_closed
    && let Ok(mut guard) = self.child.lock()
    && let Some(mut child) = guard.take()
{
    child.kill();
    child.wait(); // blocks Tokio worker indefinitely; master/writer still open!
}
```

- **Concrete Deadlock / Race Scenarios:**
  1. **Permanent `write_input` vs `close` Deadlock:** If a local shell stops reading stdin (e.g., running `sleep 60`, suspended via `Ctrl+S` XOFF, or hung subprocess) and the kernel PTY input buffer (~4 KiB) fills up, pasting >4 KiB causes `TerminalManager::write_input` to block permanently inside `writer.write_all(data)` **while holding BOTH `self.writer` mutex AND the `DashMap` shard read lock** (`self.sessions.get`). When the user clicks Close Terminal, `TerminalManager::close` calls `self.sessions.remove(session_id)`, which blocks forever waiting for the **write lock on the same `DashMap` shard**. Neither `close` nor any other session on that shard can proceed—and only `close` could have killed the hung shell!
  2. **Blocking Tokio Async Workers:** `open_local` (`openpty` + `spawn_command`), `write_input` (`write_all`), `resize` (`ioctl`/`ResizePseudoConsole`), and `close` (`child.wait()`)—plus replacing an existing session in `self.sessions.insert(...)` which drops the old `LocalPtyTransport` inline—all execute blocking OS syscalls directly on Tokio multi-thread async workers.
  3. **Windows ConPTY / Reader-Thread `closed` Race:** If `reader.read` exits on a transient/non-EOF error while the child is still alive, the reader thread sets `closed_reader.store(true)` **before** taking `child_reader` and calling `c.wait()`. A concurrent `close()` sees `already_closed == true` and skips `child.kill()`, leaving the child alive, the reader thread hung forever in `c.wait()`, and `conhost.exe` leaked on Windows. Additionally, `close()` never closes `master`/`writer` handles (blocking ConPTY teardown on Windows) and never sends `SIGHUP`/process-group kill (`killpg`) on Unix, leaving background children holding the PTY slave open.
- **Exact Recommended Fix:**
  1. In `TerminalManager::write_input`, `write_key`, `write_paste`, and `resize`, clone `Arc::clone(&entry.transport)` (and `entry.emulator.clone()`) and **drop the `DashMap` `Ref` immediately** before calling transport methods.
  2. Replace synchronous `writer: Arc<Mutex<Box<dyn Write>>>` in `LocalPtyTransport` with a dedicated bounded writer channel + OS writer thread (or `spawn_blocking` with non-blocking/bounded queue) so `write_bytes` is non-blocking (`try_send`) and never stalls Tokio workers or `close()`.
  3. Execute `LocalPtyTransport::spawn`, `resize`, and `close` (`kill` + bounded `wait` + dropping `master`/`writer` before `wait` on Unix, or killing child -> draining/closing master in ConPTY-safe order on Windows) inside `tokio::task::spawn_blocking`.
  4. In `LocalPtyTransport::close`, NEVER guard `child.kill()` behind `closed` set by the reader thread: use a separate `kill_requested: AtomicBool` or unconditionally kill `child` if still present in `self.child` (using a `ChildKiller` handle cloned from `child.clone_killer()` so `close()` can kill the child even if the reader thread is already inside `c.wait()`!). On Unix, terminate the PTY process group (`kill(-pid, SIGHUP)` / `SIGKILL`) before reaping.
  5. In `TerminalManager::open_local` / `open_remote`, extract any replaced `Option<ManagedSession>` from `self.sessions.insert(...)` and close it asynchronously via `spawn_blocking` rather than dropping it inline on an async worker.
- **Required Regression Tests:**
  - `clustivo-terminal`: `pty_close_does_not_deadlock_when_pty_stdin_buffer_is_full` (spawn a non-reading shell process like `sh -c 'sleep 30'`, flood `write_input` past OS PTY buffer size, immediately invoke `TerminalManager::close` concurrently via `tokio::join!` with a bounded timeout, assert `close` succeeds promptly and reaps child).
  - `clustivo-terminal`: `pty_close_kills_child_even_when_reader_exits_before_child_terminates` (verify `clone_killer()` kills child even if `closed` flag is already set).

---

### CONC-02 — Guaranteed Permanent Deadlock in `wait_for_interactive_exec_plugin` When Exec Plugin Emits >128 Lines Before Exiting

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-k8s/src/kubeconfig.rs:623-632, 686-764, 808-838` (`wait_for_interactive_exec_plugin`, `stream_bounded_lines`)

```rust
// crates/clustivo-k8s/src/kubeconfig.rs:623-632, 708-711, 757-763
let (line_tx, mut line_rx) = mpsc::channel::<(bool, String)>(128);
let stdout_task = tokio::spawn(async move { stream_bounded_lines(stdout_pipe, false, stdout_tx).await });
let stderr_task = tokio::spawn(async move { stream_bounded_lines(stderr_pipe, true, stderr_tx).await });
...
// Inside select!:
status = child.wait() => {
    break WaitExit::Exited(status);
}
...
WaitExit::Exited(Ok(status)) => {
    let stdout_bytes = stdout_task.await.unwrap_or_default(); // <-- DEADLOCK if line_rx full!
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    while let Some((is_stderr, line)) = line_rx.recv().await {
        handle_line(is_stderr, line);
    }
```

```rust
// crates/clustivo-k8s/src/kubeconfig.rs:832-834
if !line.is_empty() && tx.send((is_stderr, line)).await.is_err() {
    break;
}
```

- **Concrete Deadlock / Leak Scenario:**
  1. An exec credential plugin (`aws`, `az`, `kubelogin`, `gcloud`, or a verbose SSO/OIDC debug wrapper) writes >128 non-empty lines to `stdout`/`stderr` (well below `MAX_EXEC_PROBE_CAPTURE_BYTES = 64 KiB`) and exits.
  2. `stdout_task` fills the bounded 128-element `line_tx` channel and suspends on line 129 in `tx.send((is_stderr, line)).await`.
  3. Meanwhile `child.wait()` completes and wins the `select!` at line 708, exiting the loop with `WaitExit::Exited(Ok(status))`.
  4. Line 758 awaits `stdout_task.await` **before** draining `line_rx` at line 760. `stdout_task` cannot finish until `line_rx` is drained, and `line_rx` will never be drained until `stdout_task` finishes. Because `deadline` and `cancel` are no longer polled in `WaitExit::Exited`, this is a **100% permanent, uncancellable deadlock** that permanently freezes cluster connection/re-authentication.
  5. Additionally, in `WaitExit::Cancelled` (`kubeconfig.rs:719-720`) and `WaitExit::TimedOut` (`kubeconfig.rs:731-738`), if the exec plugin spawned a helper/browser grandchild that inherited `stdout`/`stderr` FDs, `tokio::time::timeout(200ms, stdout_task)` times out and **drops `stdout_task`/`stderr_task` without calling `.abort()`**, leaking both Tokio tasks indefinitely.
- **Exact Recommended Fix:**
  1. Drain `line_rx` concurrently while awaiting `stdout_task` and `stderr_task` (or drain `line_rx` to `None` *before* awaiting `stdout_task`/`stderr_task`—since `line_tx` was dropped at line 631, `line_rx.recv()` returns `None` immediately once both reader tasks exit, guaranteed deadlock-free!). Better yet, wait for `line_rx` EOF inside the `select!` loop (do not break on `child.wait()` until `line_rx` closes, or handle `child.wait()` by continuing to drain `line_rx` bounded by `deadline`/`cancel`).
  2. In `WaitExit::Cancelled` and `WaitExit::TimedOut`, store `JoinHandle`s by mutable reference (`&mut stdout_task`) across `tokio::time::timeout` and call `stdout_task.abort(); stderr_task.abort();` whenever the grace timeout expires.
- **Required Regression Tests:**
  - `clustivo-k8s`: `interactive_exec_plugin_does_not_deadlock_with_more_than_128_output_lines` (spawn a script printing 300 lines to stderr + valid `ExecCredential` JSON to stdout and exiting immediately; assert `wait_for_interactive_exec_plugin` completes cleanly within a bounded `tokio::time::timeout` and delivers progress lines + token).
  - `clustivo-k8s`: `interactive_exec_plugin_aborts_pipe_readers_on_cancel_with_grandchild` (verify cancellation returns promptly even if a child holds pipe descriptors).

---

### CONC-03 — `GuiTaskManager` Channel-Owner Deadlock on Cancel (`drop(producer.await)` While Holding `rx`), `SpawnPolicy::AlwaysRun` Silent Event/Error Loss & Out-of-Order Terminal Keystrokes

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-gui/src/task_manager.rs:99-224` (`spawn_commands`, `flush_batch`)
  - `crates/clustivo-gui/src/host.rs:1257-1280, 2797-2807, 4769-4778` (`SendTerminalCommand`, `SendTerminalControl`, `SendTerminalRawBytes`, `ActiveView::Catalog`)

```rust
// crates/clustivo-gui/src/task_manager.rs:108-125, 132-197
match policy {
    SpawnPolicy::IgnoreIfRunning if self.slots.contains_key(&slot) => return false,
    SpawnPolicy::ReplacePrevious => { self.cancel_slot(&slot); }
    SpawnPolicy::IgnoreIfRunning | SpawnPolicy::AlwaysRun => {}
}
let gen_id = self.next_gen;
self.next_gen = self.next_gen.wrapping_add(1).max(1);
let cancel = CancellationToken::new();
self.slots.insert(slot.clone(), ActiveSlot { gen_id, cancel: cancel.clone() }); // <-- OVERWRITES prior AlwaysRun slot!
...
let (tx, mut rx) = mpsc::channel::<CoreEvent>(512);
let producer = rt_clone.spawn(async move { ... });
loop {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => { break; }
        maybe_ev = rx.recv() => { ... }
        _ = interval.tick() => { ... }
    }
}
drop(producer.await); // <-- rx STILL IN SCOPE! Deadlocks if producer blocked on tx.send().await!
```

```rust
// crates/clustivo-gui/src/host.rs:2797-2807, 4769-4778
GuiAction::SendTerminalRawBytes(data) => {
    cmds.push((TaskSlot::Mutation, SpawnPolicy::AlwaysRun, CoreCommand::TerminalInput { session_id, data }));
}
// ActiveView::Catalog:
cmds.push((TaskSlot::CatalogMeta, SpawnPolicy::ReplacePrevious, CoreCommand::ListLocalDevClusters));
cmds.push((TaskSlot::CatalogMeta, SpawnPolicy::AlwaysRun, CoreCommand::ListAppProjects));
```

- **Concrete Deadlock / Race Scenarios:**
  1. **Channel-Owner Deadlock on Cancel (`task_manager.rs:189`):** While `producer` emits a high-volume burst (e.g., 10,000 watch rows or log chunks) and blocks on `tx.send().await` (channel capacity 512), `cancel.cancelled()` breaks out of the `loop` at line 158. **`rx` is still alive** in the enclosing `async move` frame when line 189 executes `drop(producer.await)`. Because `watch.rs`, `logs.rs`, and `real.rs` do not race `tx.send().await` against `cancel`, `producer` blocks forever waiting for `rx` to drain or close, while the batcher task blocks forever awaiting `producer`. `finish_slot` never runs and both tasks hang forever.
  2. **Guaranteed Event & Error Loss for `SpawnPolicy::AlwaysRun`:** `self.slots` maps each `TaskSlot` to a single `ActiveSlot { gen_id, cancel }`. When two `AlwaysRun` tasks run concurrently in the same slot (e.g., `TaskSlot::Mutation`, or `ActiveView::Catalog` firing `ListLocalDevClusters` immediately followed by `ListAppProjects` in `TaskSlot::CatalogMeta`), the second call overwrites `self.slots[slot]` with `gen_id + 1`. When the first task finishes or fails, `flush_batch` (`task_manager.rs:212`) checks `if !state.tasks.is_current(&slot_owned, gen_id) { return false; }` and **silently drops every `CoreEvent` and `CoreEvent::Error` from the first task!** Additionally, the overwritten `cancel` token is lost, so `cancel_all()` on shutdown cannot cancel earlier `AlwaysRun` tasks.
  3. **Out-of-Order Terminal Keystrokes & Mutation Clobbering:** Typing `"ls\r"` in the embedded terminal spawns a separate concurrent Tokio task per keypress into `TaskSlot::Mutation` (`SpawnPolicy::AlwaysRun`). Multi-threaded Tokio work-stealing can execute `'s'` before `'l'` (corrupting user shell input!) while simultaneously clobbering the `gen_id` of any concurrent `ApplyYaml` / `DeleteResource` / `ScaleWorkload` in `TaskSlot::Mutation` and dropping its completion/error toast.
- **Exact Recommended Fix:**
  1. In `task_manager.rs:188`, explicitly `drop(rx);` immediately after breaking out of the `loop` so any `tx.send().await` in `producer` immediately receives `Err(SendError)` and unblocks; wrap `producer.await` in a bounded grace timeout (`tokio::time::timeout(Duration::from_secs(2), &mut producer)`) and call `producer.abort()` if it fails to yield.
  2. For `SpawnPolicy::AlwaysRun`, store tasks in a separate `concurrent_tasks: HashMap<u64, CancellationToken>` keyed by unique `gen_id` (rather than overwriting `self.slots`), commit their events without single-slot `is_current` rejection (checking `is_concurrent_active(gen_id)`), and cancel ALL entries in both `slots` and `concurrent_tasks` inside `cancel_all()`.
  3. Route terminal keystrokes (`SendTerminalRawBytes`, `SendTerminalCommand`, `SendTerminalControl`) through a dedicated per-session ordered `mpsc::UnboundedSender<Vec<u8>>` / FIFO queue (or `TaskSlot::TerminalInput` sequential worker) rather than spawning unordered concurrent `TaskSlot::Mutation` tasks per keypress.
  4. In `ActiveView::Catalog` (`host.rs:4769-4778`), dispatch `[ListLocalDevClusters, ListAppProjects]` in a single `spawn_commands` batch or distinct `TaskSlot`s.
- **Required Regression Tests:**
  - `clustivo-gui`: `task_manager_cancel_does_not_deadlock_when_producer_blocked_on_full_channel` (mock backend filling >512 events without checking cancel on `send`, cancel slot via `cancel_slot`, assert completion via `Notify` within bounded timeout).
  - `clustivo-gui`: `task_manager_always_run_preserves_events_and_cancels_all_concurrent_tasks` (launch two concurrent `AlwaysRun` commands in `TaskSlot::Mutation` synchronized via `tokio::sync::Barrier`, assert events from BOTH arrive and `cancel_all()` cancels BOTH).
  - `clustivo-gui`: `terminal_keystrokes_preserve_strict_fifo_order` (dispatch rapid sequential `SendTerminalRawBytes` and verify exact byte ordering at backend).

---

### CONC-04 — `RuneAppState::hydrate_cluster` Permanently Starves All Post-First-Watch Commands on Live Clusters (Plus `Pulse` `IgnoreIfRunning` Drop)

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:260-327, 4792-4805` (`hydrate_cluster`, `enqueue_view_refresh`)
  - `crates/clustivo-gui/src/task_manager.rs:137-147` (`spawn_commands` sequential command loop)
  - `crates/clustivo-core/src/real.rs:950-1048` (`handle_watch_resource_kind` infinite loop)

```rust
// crates/clustivo-gui/src/host.rs:265-326
self.tasks.spawn_commands(
    TaskSlot::ClusterConnect(cid.clone()),
    SpawnPolicy::ReplacePrevious,
    vec![
        CoreCommand::ConnectCluster { cluster_id: cid.clone() },
        CoreCommand::ProbeControlPlane { cluster_id: cid.clone() },
        CoreCommand::EvaluateRbac { cluster_id: cid.clone(), namespace: ns.clone() },
        CoreCommand::WatchResourceKind { cluster_ids: vec![cid.clone()], kind: active_kind, ... }, // <-- BLOCKS FOREVER on RealCoreBackend!
        CoreCommand::WatchResourceKind { cluster_ids: vec![cid.clone()], kind: ResourceKindRef::deployment(), ... }, // NEVER RUNS
        CoreCommand::WatchResourceKind { cluster_ids: vec![cid.clone()], kind: ResourceKindRef::service(), ... },    // NEVER RUNS
        CoreCommand::WatchResourceKind { cluster_ids: vec![cid.clone()], kind: ResourceKindRef::node(), ... },       // NEVER RUNS
        CoreCommand::InspectTlsCerts { ... },          // NEVER RUNS
        CoreCommand::LoadSavedPortForwards,            // NEVER RUNS
        CoreCommand::LoadAuditHistory { ... },         // NEVER RUNS
        CoreCommand::ListYamlTemplates { ... },        // NEVER RUNS
        CoreCommand::InspectWebhooks { ... },          // NEVER RUNS
        CoreCommand::InspectOperators { ... },         // NEVER RUNS
        CoreCommand::LoadUiWorkspaceState { ... },     // NEVER RUNS
        CoreCommand::PollMetrics { ... },              // NEVER RUNS
    ],
);
```

```rust
// crates/clustivo-gui/src/host.rs:4792-4804 (ActiveView::Pulse)
cmds.push((TaskSlot::MetricsPoll, SpawnPolicy::IgnoreIfRunning, CoreCommand::ProbeControlPlane { cluster_id: cid.clone() }));
cmds.push((TaskSlot::MetricsPoll, SpawnPolicy::IgnoreIfRunning, CoreCommand::PollMetrics { cluster_id: cid, namespace: ns }));
```

- **Concrete Starvation Scenario:**
  1. `GuiTaskManager::spawn_commands` executes `commands: Vec<CoreCommand>` **strictly sequentially** (`for cmd in commands { exec_backend.execute(cmd, ...).await }`).
  2. Against `MockCoreBackend` (`mock.rs:1415`), `WatchResourceKind` emits one snapshot batch and returns `Ok(())` immediately—hiding this bug in headless mock tests.
  3. Against a live Kubernetes cluster (`RealCoreBackend::handle_watch_resource_kind`, `real.rs:1001-1043`), `WatchResourceKind` runs a streaming `loop` until cancelled. Consequently, on **every live cluster connection**, `hydrate_cluster` permanently blocks on command #4 (`WatchResourceKind(active_kind)`). **Commands #5 through #15 NEVER EXECUTE**: Deployment, Service, and Node reflectors never start (breaking `DerivedPodHealth`, Topology, Capacity, and Node Topology), and TLS certs, saved port-forwards, audit history, YAML templates, webhooks, operators, workspace state, and initial metrics are never loaded!
  4. Independently, in `enqueue_view_refresh` for `ActiveView::Pulse` (`host.rs:4792-4804`), `dispatch_live` calls `spawn_commands` twice synchronously with the same `TaskSlot::MetricsPoll` and `SpawnPolicy::IgnoreIfRunning`. The first call inserts `TaskSlot::MetricsPoll`; the second call immediately sees `self.slots.contains_key(&TaskSlot::MetricsPoll) == true` and **unconditionally drops `CoreCommand::PollMetrics` every single time Pulse is opened or refreshed!**
- **Exact Recommended Fix:**
  1. In `hydrate_cluster`, keep only finite sequential handshake commands (`ConnectCluster`, `ProbeControlPlane`, `EvaluateRbac`, `InspectTlsCerts`, `LoadSavedPortForwards`, `LoadAuditHistory`, `ListYamlTemplates`, `InspectWebhooks`, `InspectOperators`, `LoadUiWorkspaceState`, `PollMetrics`) in `TaskSlot::ClusterConnect(cid)` (or trigger post-connect fan-out upon receiving `CoreEvent::ClusterStateChanged { state: Connected }`), and spawn each long-lived `WatchResourceKind` in its own dedicated `TaskSlot::ResourceWatch(cid, kind.canonical_key())` after connect completes!
  2. In `ActiveView::Pulse` (`host.rs:4792-4804`), pass `[ProbeControlPlane, PollMetrics]` in a single `spawn_commands` call (or assign distinct `TaskSlot`s).
- **Required Regression Tests:**
  - `clustivo-gui`: `hydrate_cluster_runs_all_watches_and_metadata_with_long_lived_watch_backend` (test backend whose `WatchResourceKind` awaits `cancel.cancelled()` after emitting initial batch; assert Deployment/Service/Node watches, TLS, Webhooks, Operators, and Metrics ALL complete via channel assertions without cancelling).
  - `clustivo-gui`: `pulse_refresh_executes_both_probe_control_plane_and_poll_metrics`.

---

### CONC-05 — `handle_open_terminal` Ignores `CancellationToken`, Drops `AttachedProcess` & `resize_task`, and Leaks PTYs, Exec WebSockets & Privileged `NodeDebugShell` Pods

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-core/src/real.rs:1051-1288, 1837-1844, 1873-1901` (`handle_open_terminal`, `OpenTerminal`, `CloseTerminal`)
  - `crates/clustivo-k8s/src/exec.rs:23-58, 134-159` (`PodExecSession`, `into_io_parts`)
  - `crates/clustivo-terminal/src/remote.rs:58-167` (`RemoteStreamTransport`)

```rust
// crates/clustivo-core/src/real.rs:1051-1060, 1842
CoreCommand::OpenTerminal { session_id, target, size } => {
    self.handle_open_terminal(session_id, target, size, &events).await // <-- `cancel` NOT PASSED!
}
async fn handle_open_terminal(&self, session_id: TerminalSessionId, ...) -> Result<(), AppError> {
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
    let session_cancel = CancellationToken::new(); // <-- completely detached from execute()'s `cancel`!
```

```rust
// crates/clustivo-k8s/src/exec.rs:134-151
pub fn into_io_parts(mut self) -> PodExecIoParts {
    ...
    let resize = self.resize_tx.take();
    PodExecIoParts { stdin, stdout, stderr, resize, attached: self.attached }
    // <-- self.resize_task (JoinHandle<()>) is DROPPED/DETACHED! PodExecSession has no Drop!
}
```

```rust
// crates/clustivo-terminal/src/remote.rs:95-115
tokio::spawn(async move {
    while let Some(Some(data)) = race_cancel(&write_cancel, input_rx.recv()).await {
        if let Err(err) = writer.write_all(&data).await { break; } // <-- NOT cancelled by write_cancel!
        if let Err(err) = writer.flush().await { break; }          // <-- NOT cancelled!
    }
    drop(writer.shutdown().await);                                 // <-- NOT cancelled!
    write_closed.store(true, Ordering::Release);                   // <-- does NOT cancel read_cancel!
});
```

- **Concrete Leak / Hang Scenarios:**
  1. **Uncancellable `OpenTerminal` Tasks:** Because `handle_open_terminal` never receives `CoreBackend::execute`'s `cancel`, replacing `TaskSlot::Terminal(session_id)` (`SpawnPolicy::ReplacePrevious`) or calling `GuiTaskManager::cancel_all()` **cannot stop** the running terminal loop, local PTY, exec WebSocket, or debug pod.
  2. **Leaked Privileged `NodeDebugShell` Pods & Ephemeral Kubeconfigs on Natural Exit:** When a user types `exit` inside a `LocalContextShell`, `PodExec`, or `NodeDebugShell` (causing `out_rx.recv()` to return `None` at `real.rs:1277`), `handle_open_terminal` simply returns `Ok(())` without: (a) calling `self.terminals.close(&sid)` (leaking `ManagedSession` + `EphemeralKubeconfigGuard` temp file in `TerminalManager.sessions`!), (b) removing `term_cancels[sid]`, (c) deleting the privileged `kube-system` debug Pod recorded in `self.debug_pods`, or (d) emitting `CoreEvent::TerminalClosed`! Furthermore, reopening a `NodeDebugShell` with the same `session_id` (`real.rs:1199`) overwrites the prior `DebugPodCleanup` entry without deleting the previous privileged Pod.
  3. **Leaked `kube::api::AttachedProcess` & `resize_task`:** `exec.rs:134-151` discards `self.resize_task` (detached background task staying alive as long as any `resize_tx` clone exists or `kube_tx.send().await` stalls), and `real.rs:1110-1253` drops `parts.attached` immediately without storing it so `attached.abort()` is never called on terminal close!
  4. **Stalled `RemoteStreamTransport` Writer:** On a half-open/stalled exec WebSocket where `SimplexStream` fills up, `writer.write_all`, `writer.flush`, and `writer.shutdown` (`remote.rs:97-110`) ignore `write_cancel`, leaking the writer task forever; conversely, a writer error exits without cancelling `read_cancel`, leaving the reader task orphaned.
- **Exact Recommended Fix:**
  1. Pass `cancel: &CancellationToken` into `handle_open_terminal` and derive `let session_cancel = cancel.child_token();` (and for remote targets, link `session.cancel` so `DisconnectCluster` also terminates all exec/debug terminals on that cluster!).
  2. In `PodExecIoParts`, retain `resize_task: Option<JoinHandle<()>>` and add an explicit `Drop` implementation on both `PodExecSession` and a handle stored inside `RemoteStreamTransport` (e.g., an `on_close: Option<Box<dyn FnOnce() + Send>>` or `AbortOnDrop` guard) that calls `attached.abort()` and `resize_task.abort()`.
  3. In `RemoteStreamTransport::spawn`, wrap `writer.write_all`, `writer.flush`, and `writer.shutdown` in `race_cancel(&write_cancel, ...)`, cancel `write_cancel` when the writer breaks on error, and drop `resize_tx` (stored in `Mutex<Option<mpsc::Sender<TerminalSize>>>`) inside `close()`.
  4. In `handle_open_terminal`, wrap the teardown path in guaranteed cleanup (on `session_cancel.cancelled()`, `out_rx` EOF, or `ev_tx` closed) that removes `term_cancels` (checking token identity), calls `self.terminals.close(&sid)`, deletes any associated `debug_pods` pod (also cleaning any replaced `debug_pods` entry before overwriting), and emits `CoreEvent::TerminalClosed`.
- **Required Regression Tests:**
  - `clustivo-core`: `open_terminal_cancel_cleans_up_local_pty_ephemeral_kubeconfig_and_node_debug_pod` (open `NodeDebugShell` against `fakekube`, trigger `cancel.cancel()`, verify `DELETE /api/v1/namespaces/kube-system/pods/<debug-pod>` is called, `term_cancels`/`debug_pods` are empty, and `TerminalClosed` is emitted).
  - `clustivo-terminal`: `remote_transport_cancel_unblocks_stalled_writer_and_aborts_resize_task` (feed a duplex stream whose reader stops draining so `write_all` blocks; call `transport.close()`, assert writer task terminates cleanly via oneshot/Notify).

---

### CONC-06 — App Shutdown Choreography (`std::process::exit(0)` & Missing Cleanup) Orphans Privileged Debug Pods, SSH Tunnels, Local PTYs, Ephemeral Kubeconfigs & Un-Checkpointed SQLite WAL

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:5365-5380, 5530-5580` (`poll_app_state`, `on_close_request`, `on_quit`, `run_gui_with_handle`)
  - `crates/clustivo-gui/src/main.rs:212-215` (Tokio `Runtime` drop unreachable)
  - `crates/clustivo-core/src/real.rs:92-101, 1441-1467` (`RealCoreBackend::drop`, `DisconnectCluster`)

```rust
// crates/clustivo-gui/src/host.rs:5530-5540, 5578-5580
.on_close_request(|s, tx| {
    if s.gui.config.tray_enabled && !s.gui.quitting_for_update {
        tx.minimize();
        return CloseResponse::Defer;
    }
    s.tasks.cancel_all();
    CloseResponse::Close
})
.on_quit(|s, _tx| {
    s.tasks.cancel_all();
});
...
app.run();
std::process::exit(0); // <-- SKIPS ALL Drop IMPLS (RealCoreBackend, ClusterPool, LocalPtyTransport, LocalStore, Runtime)!
```

```rust
// crates/clustivo-core/src/real.rs:92-100
impl Drop for RealCoreBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.kubeconfig_watcher.write()
            && let Some((_, tok)) = guard.take()
        {
            tok.cancel();
        }
        let _ = self.mcp_server.stop();
        // <-- NEVER cancels watches/logs/port-forwards/terminals, NEVER stops SSH tunnels, NEVER deletes debug_pods!
    }
}
```

- **Concrete Leak / Failure Scenario:**
  1. When the user closes Clustivo (or triggers F-17 staged-update relaunch via `poll_app_state` line 5367), `on_close_request`/`on_quit` ONLY calls `s.tasks.cancel_all()`, and `run_gui_with_handle` immediately invokes `std::process::exit(0)`.
  2. `std::process::exit(0)` bypasses all stack/heap destructors (`RuneAppState`, `RealCoreBackend`, `ClusterPool`, `ClusterSession`, `SshTunnelHandle`, `LocalPtyTransport`, `EphemeralKubeconfigGuard`, `LocalStore`, `tokio::runtime::Runtime`).
  3. Every single app exit therefore leaks:
     - **Privileged `NodeDebugShell` Pods** left running in `kube-system` for 1 hour (`sleep 3600`);
     - **OpenSSH Bastion Tunnel processes** (`ssh -N -D 127.0.0.1:<port>`) orphaned and holding `dynamic_socks_port` bound (causing `EADDRINUSE` on next launch!);
     - **Local PTY shell / Windows `conhost.exe` processes** and **`clustivo-kube-*.yaml` temporary kubeconfig files** (containing CA/auth data) left behind in `$TMPDIR`;
     - **Un-checkpointed SQLite WAL/SHM files** (and uncancelled `UpdateEngine` downloads leaving partial staging files).
  4. Even if `std::process::exit(0)` were removed without bounded teardown, `main.rs:213`'s `drop(rt)` (`tokio::runtime::Runtime::drop`) would hang indefinitely if any `spawn_blocking` thread (e.g., `brew upgrade` or `ureq` download) didn't exit promptly—blocking the update trampoline!
  5. Independently, `CoreCommand::DisconnectCluster` (`real.rs:1441-1467`) cancels `watch_cancels` and calls `pool.disconnect`, but **never cleans up `pf_cancels`, `log_cancels`, `term_cancels`, or `debug_pods`** associated with the disconnected cluster!
- **Exact Recommended Fix:**
  1. Add `async fn shutdown(&self)` (with default no-op on `CoreBackend` trait, implemented on `RealCoreBackend`) that: (a) cancels `kubeconfig_watcher`, `watch_cancels`, `log_cancels`, `pf_cancels`, `term_cancels`, `updater`, and `mcp_server`; (b) closes all local/remote terminals (`TerminalManager::close_all`) removing all `EphemeralKubeconfigGuard` temp files; (c) best-effort deletes all active `debug_pods` in parallel with a 2 s timeout; (d) disconnects all `ClusterPool` sessions (`shutdown_async`, terminating and reaping all `ssh` bastion tunnels); and (e) checkpoints SQLite (`PRAGMA wal_checkpoint(TRUNCATE)`).
  2. In `on_quit` (and before `tx.quit()` in `quitting_for_update`), cancel `s.tasks.cancel_all()` and run `rt_handle.block_on(tokio::time::timeout(Duration::from_secs(3), backend.shutdown()))` (bounded so app exit never hangs even if a cluster API server is unreachable).
  3. Return cleanly from `run_gui_with_handle` (instead of `std::process::exit(0)`) and call `rt.shutdown_timeout(Duration::from_secs(1))` in `main.rs` so all destructors execute cleanly without risking an infinite `Runtime::drop` hang.
  4. In `DisconnectCluster` (`real.rs:1441-1467`), also cancel/remove `pf_cancels`, `log_cancels`, `term_cancels`, close matching terminal sessions, and delete matching `debug_pods` for `cluster_id`.
- **Required Regression Tests:**
  - `clustivo-core`: `real_backend_shutdown_cleans_up_ssh_tunnels_ptys_ephemeral_kubeconfigs_mcp_and_debug_pods` (start MCP server, local PTY with ephemeral kubeconfig, SSH tunnel virtual handle, and `NodeDebugShell` against `fakekube`; invoke `backend.shutdown().await`; assert all handles stopped, temp kubeconfig removed, and debug pod deleted).
  - `clustivo-core`: `disconnect_cluster_cancels_terminals_logs_port_forwards_and_deletes_debug_pods`.

---

### CONC-07 — Linux X11/Wayland Clipboard `wait_with_output()` Permanent GUI Main-Thread Freeze (`xclip`/`wl-copy` Inherited `stderr` Pipe Hang)

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-platform/src/os_utils.rs:64-137, 206-240` (`copy_to_clipboard`, `run_clipboard_cmd`, `copy_with_auto_clear_using`, `open_external_url`)
  - `crates/clustivo-gui/src/host.rs:360-396, 420-469` (`perform_clipboard_copy`, `perform_open_url`, `perform_file_export`)

```rust
// crates/clustivo-platform/src/os_utils.rs:95-115
fn run_clipboard_cmd(program: &str, args: &[&str], text: &str) -> Result<(), AppError> {
    let mut child = std_command_no_window(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped()) // <-- xclip/wl-copy daemon inherits this pipe FD forever!
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(text.as_bytes())?;
    }
    let output = child.wait_with_output()?; // <-- HANGS FOREVER waiting for stderr EOF!
```

```rust
// crates/clustivo-gui/src/host.rs:373-391 (executed on Rune main UI thread!)
if live_os_io {
    let res = if sensitive {
        if tokio::runtime::Handle::try_current().is_ok() { // always false on UI thread!
            copy_to_clipboard_with_auto_clear(content, Duration::from_secs(30)).map(|_| ())
        } else {
            copy_to_clipboard(content).map(|()| {
                drop(std::thread::Builder::new().spawn(|| {
                    std::thread::sleep(Duration::from_secs(30));
                    drop(copy_to_clipboard("")); // blindly wipes newer clipboard content!
                }));
            })
        }
    } else {
        copy_to_clipboard(content) // synchronous blocking subprocess on UI event loop!
    };
```

- **Concrete Deadlock / Freeze Scenario:**
  1. On Linux X11 (or Wayland), `xclip -selection clipboard` (and `wl-copy` when serving the selection in a forked child) forks a background daemon that stays alive until another program takes clipboard ownership, **inheriting the `stderr` pipe write descriptor**.
  2. `child.wait_with_output()` (`os_utils.rs:112`) reads `stderr` until EOF before returning—which **never occurs** while the forked clipboard daemon is alive.
  3. Because `perform_clipboard_copy` runs synchronously on the **Rune UI main thread** (`host.rs:378, 390`, where `Handle::try_current()` is `Err`), clicking any "Copy" button in Clustivo on Linux with `xclip`/`wl-copy` **freezes the entire GUI permanently**.
  4. Secondary concurrency bugs in the same paths:
     - Copying Secret A at `t = 0s` spawns an OS thread sleeping 30 s; if the user copies anything else at `t = 25s`, the thread wakes at `t = 30s` and blindly overwrites the user's clipboard with `""` (no generation counter or content check).
     - `copy_with_auto_clear_using` (`os_utils.rs:130`) runs blocking `backend.clear()` (`std::process::Command`) directly on a Tokio async worker thread without `spawn_blocking`.
     - `open_external_url` (`os_utils.rs:206-240`) calls `std::process::Command::spawn()` and drops `Child` without reaping, leaking a Unix zombie process per browser click.
     - `perform_file_export` (`host.rs:462`) calls blocking `write_export_file_atomic` (including `sync_all()`) directly on the Rune main UI thread.
- **Exact Recommended Fix:**
  1. In `run_clipboard_cmd`, set `.stderr(Stdio::null())` (never `Stdio::piped()` for clipboard daemons!) and use `child.wait()` with a bounded timeout (killing on timeout) rather than `wait_with_output()`.
  2. Offload `copy_to_clipboard`, `open_external_url`, and `write_export_file_atomic` off the Rune UI thread onto `rt_handle.spawn_blocking(...)` (and on Unix reap `open_external_url`'s child in a `tokio::process::Command` or `spawn_blocking` wait).
  3. Track a monotonic `AtomicU64` clipboard generation counter inside `OsClipboardBackend` / `GuiTaskManager` (or cancel the prior Tokio timer handle) so an older 30 s secret-clear timer never wipes a newer clipboard copy.
- **Required Regression Tests:**
  - `clustivo-platform`: `clipboard_cmd_does_not_hang_when_grandchild_keeps_fds_open` (on Unix, spawn a helper that forks a 10 s background child and exits 0; verify clipboard invocation completes in <500 ms without hanging).
  - `clustivo-platform`: `clipboard_auto_clear_cancels_stale_timer_on_newer_copy` (verify a second copy before timer expiry cancels/supersedes the first clear).

---

## HIGH Findings

### CONC-08 — `stream_logs_watching_rollout` Permanently Skips Newly Rolled-Out Pods, Starves `max_concurrent_streams`, Spins at 100% CPU on `410 Gone`/EOF, and Deadlocks on Cancel

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/logs.rs:113-131, 165-185, 250-417, 470-517, 587-704` (`stream_logs`, `stream_logs_watching_rollout`, `reconcile_rollout_streams`, `stream_single_container`)

```rust
// crates/clustivo-k8s/src/logs.rs:260-264, 380-405, 484-496
let mut stream = match watch_res {
    Ok(s) => { backoff_ms = 200; s.boxed() } // <-- resets backoff on every 200 OK watch start!
    ...
};
...
Some(Ok(WatchEvent::Error(status))) => {
    if status.code == 410 {
        if let Ok(relist) = pods_api.list(&lp).await { // <-- DISCARDS relist.items!
            resource_version = relist.metadata.resource_version.unwrap_or_else(|| "0".to_owned());
        }
    }
    break; // <-- jumps straight to 'watch_loop with ZERO sleep/backoff!
}
...
// reconcile_rollout_streams:
for (pod_name, container_name) in matching_targets {
    if active_streams.len() >= max_streams { break; }
    let key = (pod_name.clone(), container_name.clone());
    if active_streams.contains_key(&key) { continue; } // <-- NEVER prunes handle.is_finished()!
```

```rust
// crates/clustivo-k8s/src/logs.rs:587, 621-698
let stream_res = pods.log_stream(&target.pod_name, &lp).await; // <-- NOT cancelled by `cancel`!
...
if !batch.is_empty() {
    drop(tx.send(LogChunk { ... }).await); // <-- post-cancel send NOT raced against `cancel`!
}
```

- **Concrete Race / Starvation / Leak Scenarios:**
  1. **Rolling-Update Logs Permanently Broken + Slot Starvation:** During a real Kubernetes rollout, every new Pod first triggers `WatchEvent::Added` in `Pending` / `ContainerCreating`. `reconcile_rollout_streams` spawns `stream_single_container`, which calls `pods.log_stream()`, immediately fails with `400 Bad Request (ContainerCreating)`, and exits. Because `active_streams` **never evicts finished `JoinHandle`s (`handle.is_finished()`)**, when the Pod becomes `Running` (`WatchEvent::Modified`), `active_streams.contains_key(&key)` is `true`—**permanently skipping the Pod's logs** while its dead entry permanently occupies one of the `max_concurrent_streams` (20) slots!
  2. **`410 Gone` Lost Reconcile + Zero-Backoff Spin Loop:** On `410 Gone`, `logs.rs:386` re-lists pods solely to grab `resource_version` and **discards `relist.items`**, permanently missing any Pods created or deleted during the gap (leaving deleted Pods' streams running forever). If `pods_api.list` fails (or the apiserver returns `WatchEvent::Error`, `Some(Err)`, or immediate EOF `None`), the inner loop `break`s straight to `'watch_loop` with **zero backoff sleep** (since HTTP 200 watch-open reset `backoff_ms`), hammering the API server in a tight CPU/network spin loop.
  3. **Cancellation Deadlock on `handle.await`:** `pods.log_stream().await` (`logs.rs:587`), `pods_api.list().await` (`logs.rs:165, 386`), and all `tx.send().await` calls (including the final flush at `logs.rs:692` executed *after* breaking on `cancel.cancelled()`) are not wrapped in `tokio::select! { () = cancel.cancelled() => ... }`. If the channel is full or the API server stalls when `cancel` fires, `stream_logs_watching_rollout` hangs forever in `drop(handle.await)` (`logs.rs:412`) and `stream_logs` hangs at `logs.rs:128`.
- **Exact Recommended Fix:**
  1. At the start of `reconcile_rollout_streams` (and on a periodic 1 s reconciliation tick inside `'watch_loop`), prune entries from `active_streams` where `handle.is_finished()`—and skip attaching containers whose `container_statuses` report `state.waiting` (`ContainerCreating`/`PodInitializing`) until a `Modified` event marks them `running` or `terminated`!
  2. On `410 Gone` relist (`logs.rs:384`), rebuild `matching_targets` from `relist.items`, detach any active streams whose pods are no longer present/running, and reconcile streams. Always apply bounded exponential backoff before looping `'watch_loop` after `WatchEvent::Error`, `Some(Err)`, or rapid `None` EOF.
  3. Race `pods.log_stream()`, `pods_api.list()`, and every `tx.send()` against `cancel.cancelled()`, skip the final flush at `logs.rs:692` when `cancel.is_cancelled()`, and on exit abort any child `handle` that does not finish within a short grace window (or on drop of a guard struct).
- **Required Regression Tests:**
  - `clustivo-k8s`: `rollout_log_watch_attaches_pod_transitioning_from_pending_to_running_and_respects_max_streams` (emit `Added` in `Pending` where `/log` returns 400, then `Modified` to `Running` where `/log` streams lines; assert logs arrive and active stream count never exceeds `max_concurrent_streams`).
  - `clustivo-k8s`: `rollout_log_watch_410_relist_reconciles_deleted_and_added_pods_with_backoff`.
  - `clustivo-k8s`: `log_stream_cancel_exits_promptly_when_receiver_full`.

---

### CONC-09 — Reflector Watch Races: Non-Atomic `WatchManager::start_watch` Leak, Cross-Namespace Stale `ClusterSnapshot` Pollution & Multi-Cluster `TaskSlot` Mismatch

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/watch.rs:84-130, 212-255, 320-436` (`start_watch`, `list_namespaces_fallback`, `run_reflector_loop`)
  - `crates/clustivo-k8s/src/discovery.rs:446-507` (`sweep_all_resources`)
  - `crates/clustivo-core/src/real.rs:950-1048` (`handle_watch_resource_kind`)
  - `crates/clustivo-gui/src/host.rs:518-531, 574-675` (`SelectCluster`, `ToggleMultiCluster`, `SelectNamespace`, `SelectResourceKind`)

```rust
// crates/clustivo-k8s/src/watch.rs:94-112
if let Some((_, prev)) = self.watches.remove(&key) {
    prev.cancel.cancel();
}
...
self.watches.insert(key.clone(), ActiveWatch { ... }); // <-- non-atomic! Overwrites & leaks concurrent start_watch!
```

```rust
// crates/clustivo-core/src/real.rs:956-973, 1001-1022
for cid in cluster_ids {
    let child_cancel = cancel.child_token();
    if let Ok(mut guard) = self.watch_cancels.write()
        && let Some(prev) = guard.insert((cid.clone(), kind.canonical_key()), child_cancel.clone())
    {
        prev.cancel();
    }
    self.pool.watch_resource_kind(&cid, kind.clone(), namespace.clone(), batch_tx, child_cancel)?;
    // <-- If cluster #2 fails with `?`, cluster #1's reflector is NOT cancelled!
}
...
Ok(batch) => {
    self.update_snapshot_batch(&batch); // <-- NO generation check! Stale watch #1 batch can land AFTER watch #2 reset!
```

- **Concrete Race / Leak Scenarios:**
  1. **Non-Atomic `WatchManager::start_watch` Task Leak & Stale `Store` Retention:** Two concurrent `start_watch` calls for the same `WatchKey` can both run `remove(&key)` -> `None`, then both call `insert(...)`, silently dropping the first `ActiveWatch` without cancelling its `CancellationToken` (leaking an orphan reflector task forever). Furthermore, switching namespace from `None` to `Some("prod")` uses a *different* `WatchKey`, leaving the old `(kind, None)` `Store<DynamicObject>` entry pinned in `self.watches` until `stop_all()`, and exiting loops (`401`/`403`/`tx` closed) never remove their entry from `self.watches`.
  2. **Cross-Namespace Stale `ClusterSnapshot` Interleaving:** When switching namespace from All (`None`) to `Some("prod")`, `RealCoreBackend` cancels `prev` without waiting for it to stop and has **no generation ID** guarding `update_snapshot_batch(&batch)`. A `WatchBatch` already queued from the old all-namespaces watch can commit into `self.snapshots` *after* the new `prod` watch commits `is_reset: true`, injecting phantom `kube-system`/`default` pods into the `prod` snapshot.
  3. **GUI `SelectCluster` Connect/Watch Race & Inconsistent Multi-Cluster `TaskSlot` Keys:** `GuiAction::SelectCluster` (`host.rs:518-531`) spawns `ConnectCluster` and `WatchResourceKind` in parallel across two slots—on any unconnected cluster, `WatchResourceKind` immediately fails with `"cluster is not connected"` before `ConnectCluster` completes! Meanwhile `ToggleMultiCluster(B)` keys its slot as `ResourceWatch(B, kind)` (`host.rs:574`), while `SelectNamespace` uses `ResourceWatch(active_cluster, kind)` (`host.rs:609`), leaving duplicate concurrent watches active whose stale batches pass `GuiTaskManager::is_current`.
  4. **Unbounded `tx.send().await` Cancel Stall & Task Leaks on Partial Error:** `run_reflector_loop` (`watch.rs:321-425`) and `handle_watch_resource_kind` (`real.rs:991, 1010`) never race `tx.send().await` against `cancel.cancelled()`. Both `WatchManager::list_namespaces_fallback` (`watch.rs:212-255`) and `discovery::sweep_all_resources` (`discovery.rs:446-507`) detach all remaining spawned `JoinHandle`s without aborting them if an early handle errors or the caller cancels.
- **Exact Recommended Fix:**
  1. In `WatchManager::start_watch`, cancel `if let Some(prev) = self.watches.insert(key.clone(), active) { prev.cancel.cancel(); }` atomically (no separate `remove`+`insert`), assign a monotonic `watch_gen: u64`, remove `self.watches` on loop exit only if `entry.watch_gen == watch_gen`, and pass a `stop_other_namespaces` / single-active-namespace policy when replacing a kind's watch.
  2. Track a monotonic `(cluster_id, kind_canonical) -> watch_gen: u64` in `RealCoreBackend` and discard any `WatchBatch` in `update_snapshot_batch` (and skip emitting `ResourceBatch`) if `batch_gen != current_gen`. Wrap `tx.send().await` in `tokio::select! { biased; () = cancel.cancelled() => break, res = tx.send(...) => ... }`.
  3. Use `tokio::task::JoinSet` (which automatically aborts all remaining tasks on drop!) in `WatchManager::list_namespaces_fallback` and `discovery::sweep_all_resources`, and cancel already-started `child_cancel` tokens if a later cluster fails in `handle_watch_resource_kind`.
  4. Use a single canonical `TaskSlot::ActiveTableWatch(kind_canonical)` for table watches in `clustivo-gui` and chain `WatchResourceKind` after `ConnectCluster` succeeds.
- **Required Regression Tests:**
  - `clustivo-k8s`: `watch_manager_concurrent_start_watch_cancels_replaced_reflector_and_cleans_map`.
  - `clustivo-core`: `rapid_namespace_switch_never_interleaves_stale_watch_batches_into_snapshot`.
  - `clustivo-k8s`: `list_namespaces_fallback_aborts_in_flight_tasks_on_first_error`.

---

### CONC-10 — `PortForwardManager` & `RealCoreBackend` Stop/Rebind Races: Zombie `Active` Status, `EADDRINUSE` on Restart, Serialized Accept-Loop Stall & Broken UI Stop State

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/portforward.rs:62-135, 191-310` (`PortForwardManager::start`, `run_accept_loop`)
  - `crates/clustivo-core/src/real.rs:1902-1937` (`StartPortForward`, `StopPortForward`)
  - `crates/clustivo-gui/src/host.rs:1428-1434` (`GuiAction::StopPortForward`)

```rust
// crates/clustivo-k8s/src/portforward.rs:84-100, 191-195, 259-307
let listener = TcpListener::bind(&bind_addr).await?; // <-- binds BEFORE stopping previous forward on same ID!
let (resolved_pod, remote_port) = resolve_target_pod(&client, &spec).await?;
if let Some((_, prev)) = self.forwards.remove(&spec.id) { prev.cancel.cancel(); }
self.forwards.insert(spec.id.clone(), ActiveForward { ... }); // <-- non-atomic race!
...
// Inside run_accept_loop:
let mut pf_res = pods_api.portforward(&current_pod, &[current_remote_port]).await; // <-- blocks accept loop & ignores cancel!
...
// Inside per-connection spawned task:
pump_connection(stream, upstream, Arc::clone(&conn_stats), conn_cancel).await;
pf.abort();
conn_stats.active_connections.fetch_sub(1, Ordering::Relaxed);
drop(conn_updates.send(snapshot_status(..., PortForwardState::Active, ...)).await); // <-- sends ACTIVE AFTER STOPPED!
```

```rust
// crates/clustivo-core/src/real.rs:1915-1937
tokio::spawn(async move {
    loop {
        tokio::select! {
            () = pf_cancel.cancelled() => break, // <-- exits BEFORE forwarding PortForwardState::Stopped!
            item = pf_rx.recv() => { ... }
        }
    }
});
...
CoreCommand::StopPortForward { id } => {
    if let Ok(mut guard) = self.pf_cancels.write() && let Some(tok) = guard.remove(&id) { tok.cancel(); }
    self.pool.stop_port_forward(&id).await // <-- NEVER emits CoreEvent::PortForwardUpdated(Stopped)!
}
```

- **Concrete Race / Failure Scenarios:**
  1. **Zombie `Active` Status After `Stop`:** When `cancel.cancel()` stops a port-forward with an active TCP connection, `run_accept_loop` immediately breaks from `listener.accept()` and emits `PortForwardState::Stopped` (`portforward.rs:297`). Moments later, the per-connection task wakes from `conn_cancel.cancelled()` in `pump_connection`, decrements `active_connections`, and emits **`PortForwardState::Active`** (`portforward.rs:288`), resurrecting the stopped forward to `Active`!
  2. **UI Never Marks Stopped Port-Forwards as `Stopped`:** Clicking Stop in the UI (`host.rs:1428`) spawns `CoreCommand::StopPortForward` in `TaskSlot::PortForward(id)` with `ReplacePrevious`, cancelling the `StartPortForward` task's `gen_id`. `real.rs:1918` immediately breaks on `pf_cancel.cancelled()` without draining `Stopped`, `GuiTaskManager` drops any remaining `gen_id = 1` events anyway, and `CoreCommand::StopPortForward` emits **zero** `PortForwardUpdated(Stopped)` events—leaving the UI permanently showing the stopped port-forward as `Active`!
  3. **Fixed-Port Restart `EADDRINUSE` & Concurrent `start` Leak:** `PortForwardManager::start` binds `TcpListener` *before* stopping any existing forward with the same `PortForwardId` (guaranteed `EADDRINUSE` on fixed-port restart), does non-atomic `remove`+`insert` (leaking listeners on concurrent starts), and never removes exited entries from `self.forwards` (stale `active_count()`/`bound_endpoint()`).
  4. **Head-of-Line Accept-Loop Blocking:** `pods_api.portforward` and `resolve_target_pod` run **inline inside `run_accept_loop`** with no `select! { cancel }`. One slow/hanging upstream Pod handshake blocks all concurrent TCP clients on that local port AND prevents `StopPortForward` from waking the accept loop until HTTP timeout.
- **Exact Recommended Fix:**
  1. Move `pods_api.portforward` and Service `EndpointSlice` re-resolution inside the per-connection spawned task (wrapping both in `tokio::select! { () = conn_cancel.cancelled() => ... }`), sharing the latest resolved `(pod, port)` behind a lightweight `Arc<RwLock<(String, u16)>>` (or proactively watching `EndpointSlice` for Service targets!).
  2. In the per-connection task, skip sending `PortForwardState::Active` when `conn_cancel.is_cancelled()`; wait for in-flight connection tasks (or a `JoinSet` with short abort timeout) before emitting the terminal `PortForwardState::Stopped`.
  3. In `PortForwardManager::start`, stop & await previous listener drop for `spec.id` *before* binding `TcpListener` (using an `ActiveForward` entry storing a `oneshot::Receiver<()>` exit signal and atomic `insert`), remove `self.forwards` on `run_accept_loop` exit (checking generation), and implement `Drop` on `PortForwardManager` to call `stop_all()`.
  4. In `RealCoreBackend` (`CoreCommand::StopPortForward`), emit `CoreEvent::PortForwardUpdated(stopped_status)` (or have `StartPortForward` remove `pf_cancels` on exit and let `StopPortForward` emit the authoritative `Stopped` state).
- **Required Regression Tests:**
  - `clustivo-k8s`: `port_forward_stop_with_active_connection_ends_with_stopped_not_active` (open TCP connection over port-forward, invoke `stop()`, drain status channel, assert final state is strictly `PortForwardState::Stopped` with no subsequent `Active`).
  - `clustivo-k8s`: `port_forward_restart_on_same_fixed_port_succeeds_without_eaddrinuse`.
  - `clustivo-core`: `stop_port_forward_command_emits_stopped_status_event`.

---

### CONC-11 — `ClusterPool` Leaked Cancellation-Bridge Tasks & `connect()` / `disconnect()` Session-Resurrection Race

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/pool.rs:394-514, 919-930, 965-976, 1247-1258` (`connect_with_kube_config_and_tunnel`, `connect_with_profile`, `disconnect`, `start_port_forward`, `watch_resource_kind`, `stream_logs`)
  - `crates/clustivo-core/src/real.rs:1803-1812` (`StartLogStream` rollout bridge)

```rust
// crates/clustivo-k8s/src/pool.rs:921-927 (identical pattern at 967-973, 1249-1255, and real.rs:1805-1811)
let linked = session.cancel.child_token();
tokio::spawn({
    let linked = linked.clone();
    async move {
        cancel.cancelled().await; // <-- NEVER wakes on linked.cancelled()! Leaks task & token node forever!
        linked.cancel();
    }
});
```

```rust
// crates/clustivo-k8s/src/pool.rs:424-441, 505-512
if let Err(err) = session.discovery.refresh(&session.client).await { ... }
// <-- If disconnect(cid) ran during discovery.refresh(), connect() STILL inserts the live session below!
if let Some(prev) = self.sessions.insert(cluster_id.clone(), Arc::clone(&session)) {
    prev.shutdown_async().await;
}
self.states.insert(cluster_id, ClusterConnectionState::Connected);
```

- **Concrete Leak / Race Scenarios:**
  1. **Four Permanently Leaking Cancellation-Bridge Tasks:** In `pool.rs` (`start_port_forward`, `watch_resource_kind`, `stream_logs`) and `real.rs` (`StartLogStream`), every invocation spawns a detached `tokio::spawn` task waiting exclusively on `cancel.cancelled().await`. Whenever a log fetch completes naturally (e.g., non-follow pod logs), a watch is stopped via `unwatch_resource_kind`, a port-forward fails or stops via `stop_port_forward`, or the cluster disconnects (`session.cancel.cancel()`), `cancel` is never triggered—so the bridge task **lives forever**, leaking Tokio task memory and pinning a child node onto `session.cancel`'s intrusive linked list on every single operation!
  2. **`connect()` vs `disconnect()` Session-Resurrection Race:** `connect_with_profile` has no per-cluster connection generation/serialization and no `CancellationToken`. If `disconnect(cid)` runs while `connect` is awaiting `probe_exec_plugin` or `session.discovery.refresh()` (1–15 s over network), `disconnect` finds no entry in `self.sessions`, sets `Disconnected`, and returns `Ok(())`. When `connect` finishes, it inserts the live `ClusterSession` (complete with active SSH bastion tunnel!) into `self.sessions` and overwrites state to `Connected`—silently reconnecting a cluster the user explicitly disconnected. Similarly, two concurrent `connect_with_profile` calls on an SSH bastion cluster spawn two competing `ssh -N -D 127.0.0.1:<same_port>` tunnels that collide on the local port.
- **Exact Recommended Fix:**
  1. Replace every bridge task with a helper `link_cancellation(parent_a: &CancellationToken, parent_b: &CancellationToken) -> (CancellationToken, CancelLinkGuard)` where the spawned task runs `tokio::select! { () = parent_a.cancelled() => linked.cancel(), () = linked.cancelled() => {} }` and dropping `CancelLinkGuard` (or ending the stream) cancels `linked` immediately so the bridge task exits deterministically.
  2. Maintain a per-cluster `connect_epochs: DashMap<ClusterId, u64>` (incremented on every `connect` and `disconnect`) + per-cluster `CancellationToken` for in-flight connects. Pass `cancel` into `connect_with_profile` (cancelling `probe_exec_plugin` and `discovery.refresh`), and before inserting `session` into `self.sessions`, verify the cluster's `connect_epoch` has not advanced—if it has, call `session.shutdown_async().await` and return `AppError::cancelled()`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `pool_stream_logs_and_watch_cancel_bridges_exit_when_session_cancels_or_finishes` (verify bridge tasks exit promptly without cancelling the caller's token, using a weak `Arc` count check or `Notify`).
  - `clustivo-k8s`: `pool_disconnect_during_in_flight_connect_does_not_resurrect_session` (stall discovery response via `Notify` barrier in `fakekube`, call `disconnect(cid)`, release discovery, assert session is shut down and state remains `Disconnected`).

---

### CONC-12 — `SshTunnelSpec::spawn` Unread `stderr` Pipe Deadlock & Missing SOCKS5 Startup Readiness Handshake

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/network.rs:423-442, 530-559` (`SshTunnelSpec::spawn`, `SshTunnelHandle`)
  - `crates/clustivo-k8s/src/pool.rs:483-496` (`connect_with_profile`)

```rust
// crates/clustivo-k8s/src/network.rs:425-433
let mut cmd = command_no_window("ssh");
cmd.args(args)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped()) // <-- NEVER READ ANYWHERE!
    .kill_on_drop(true);
let child = cmd.spawn()?;
Ok(SshTunnelHandle::from_process(self.clone(), child))
```

```rust
// crates/clustivo-k8s/src/pool.rs:487-496
let (proxy_uri, handle) = match hook.as_ref() {
    Some(h) => h.open_tunnel(&spec)?,
    None => DefaultSshTunnelHook.open_tunnel(&spec)?, // returns immediately after fork/exec!
};
kube_cfg.proxy_url = Some(proxy_uri);
ssh_handle = handle;
self.connect_with_kube_config_and_tunnel(cluster_id.clone(), kube_cfg, ssh_handle).await // immediately dials SOCKS5!
```

- **Concrete Deadlock / Race Scenario:**
  1. **Pipe-Buffer Deadlock:** `ssh` is spawned with `stderr(Stdio::piped())`, yet `SshTunnelHandle` never takes or reads `child.stderr`. Over a long-lived session, OpenSSH writes channel-open errors, proxy warnings, or keepalive notices to `stderr`. Once the OS pipe buffer (16–64 KiB) fills, `ssh` **blocks permanently inside `write(2)`**, freezing all SOCKS5 forwarding for every watch, exec, and log stream on that cluster.
  2. **Tunnel Startup Race:** `DefaultSshTunnelHook::open_tunnel` returns as soon as `ssh` is spawned (before TCP connect, SSH handshake, and `bind(127.0.0.1:<dynamic_socks_port>)` finish). `connect_with_kube_config_and_tunnel` immediately runs `discovery.refresh()`, racing against SSH startup and failing with `Connection refused`.
- **Exact Recommended Fix:**
  1. Take `child.stderr.take()` inside `SshTunnelHandle::from_process` and spawn a bounded draining task (retaining only the last ~8 KiB ring buffer for diagnostics, cancelled on `SshTunnelHandle::stop`/`Drop`)—or redirect `stderr` to `Stdio::null()` if diagnostics aren't surfaced.
  2. Add an async readiness wait in `open_tunnel` (bounded poll connecting `TcpStream::connect(("127.0.0.1", dynamic_socks_port))` racing against `child.try_wait()` early exit and a timeout/cancel token) before running `discovery.refresh()`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `ssh_tunnel_drains_stderr_without_blocking_child_past_pipe_capacity` (spawn a child emitting 256 KiB to stderr while remaining alive; verify it does not block and stops cleanly on `handle.stop().await`).
  - `clustivo-k8s`: `ssh_tunnel_waits_for_socks_port_readiness_or_early_exit`.

---

### CONC-13 — `LogEngine::merged_lines` Non-Transitive Comparator Panic, `DashMap` Shard Lock Contention & `RealCoreBackend` Log Stream Cancel/Memory Leaks

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-terminal/src/logs.rs:143-163, 248-259` (`StreamBuffer::push`, `line_byte_size`, `merged_lines`)
  - `crates/clustivo-core/src/real.rs:1753-1836` (`StartLogStream`, `StopLogStream`)

```rust
// crates/clustivo-terminal/src/logs.rs:248-259
pub fn merged_lines(&self, stream_id: &LogStreamId) -> Vec<LogLine> {
    let Some(buf) = self.streams.get(stream_id) else { return Vec::new(); }; // <-- shard lock HELD during sort!
    let mut lines: Vec<LogLine> = buf.lines.iter().cloned().collect();
    lines.sort_by(|a, b| match (&a.timestamp_rfc3339, &b.timestamp_rfc3339) {
        (Some(ta), Some(tb)) => ta.cmp(tb).then_with(|| a.seq.cmp(&b.seq)),
        _ => a.seq.cmp(&b.seq), // <-- VIOLATES STRICT WEAK ORDERING! PANICS IN RUST 1.81+!
    });
    lines
}
```

```rust
// crates/clustivo-core/src/real.rs:1787-1836
if forward_tx.send(CoreEvent::LogChunkReceived(chunk)).await.is_err() { break; } // <-- ignores cancel_fwd!
...
let session = self.pool.session(&spec.cluster_id)?; // <-- early `?` leaks `fwd` & `log_cancels`!
...
drop(fwd.await); // <-- hangs if forward_tx.send() blocked on cancel!
if let Ok(mut guard) = self.log_cancels.write() {
    guard.remove(&stream_id); // <-- NO generation check! Deletes NEWER stream's cancel token!
}
...
CoreCommand::StopLogStream { stream_id } => {
    // <-- NEVER calls self.logs.remove_stream(&stream_id) (leaks 64 MiB/stream forever!)
}
```

- **Concrete Panic / Race / Leak Scenarios:**
  1. **Guaranteed `sort_by` Panic on Mixed Timestamped/Untimestamped Logs:** Consider 3 lines in a multi-pod stream: `A = (Some("2026-01-01T00:00:02Z"), seq=1)`, `B = (None, seq=2)`, `C = (Some("2026-01-01T00:00:01Z"), seq=3)`. The comparator yields `A < B` (`1 < 2`), `B < C` (`2 < 3`), and `C < A` (`"01Z" < "02Z"`). Rust's `driftsort` (since Rust 1.81, active on toolchain `1.100.1`) detects transitivity violations and **panics with `"user-provided comparison function does not correctly implement a total order"`** whenever `search`, `filter`, `export`, or MCP `get_pod_logs` runs on mixed streams!
  2. **Shard Lock Held Across 100k-Line Clone & Sort:** `buf` (`DashMap` shard read lock) is not dropped before `lines.sort_by(...)`, stalling all concurrent `push_line` / `ingest_raw` writers on that shard while cloning and sorting up to 100,000 lines (~64 MiB). Also `line_byte_size` omits `line.spans.len() * size_of::<LogSpan>()`, undercounting heavily ANSI-styled logs.
  3. **Generation-Less `log_cancels` Removal Race & 64 MiB/Stream Memory Leak:** Restarting a log stream with the same `stream_id` cancels stream #1 and inserts `cancel_2`. When stream #1 exits at `real.rs:1825`, it unconditionally calls `guard.remove(&stream_id)`—**deleting `cancel_2`**, making subsequent `StopLogStream` commands a silent no-op! Furthermore, `forward_tx.send().await` (`real.rs:1788`) is not raced against `cancel_fwd`, risking `fwd.await` hanging at line 1823; early `?` at line 1802 leaves `log_cancels` dirty; and `StopLogStream` never removes the stream from `self.logs` or `self.log_streams`, leaking up to 64 MiB RAM per closed log session indefinitely.
- **Exact Recommended Fix:**
  1. Fix `merged_lines` to drop `buf` immediately after cloning (`let mut lines = { let Some(buf) = ...; buf.lines.iter().cloned().collect::<Vec<_>>() };`) and use a **total order** comparator: e.g., `(a.timestamp_rfc3339.as_deref(), a.seq).cmp(&(b.timestamp_rfc3339.as_deref(), b.seq))` (putting `None` consistently before or after `Some`, or comparing `Option::is_none()` explicitly). Include `line.spans.len() * std::mem::size_of::<LogSpan>()` in `line_byte_size`.
  2. Store `(u64, CancellationToken)` in `self.log_cancels` and remove on exit only when the stored generation matches; validate `self.pool.session(&spec.cluster_id)?` *before* spawning `fwd` and inserting `log_cancels`; race `forward_tx.send()` against `cancel_fwd.cancelled()`; and call `self.logs.remove_stream(&stream_id)` + prune `self.log_streams` in `StopLogStream` and `DisconnectCluster`.
- **Required Regression Tests:**
  - `clustivo-terminal`: `log_engine_merged_lines_does_not_panic_on_mixed_timestamps_and_none` (insert `[(Some(t2), 1), (None, 2), (Some(t1), 3)]` plus 100 mixed lines and assert `merged_lines()` succeeds without panic and maintains strict total order).
  - `clustivo-core`: `restart_log_stream_same_id_keeps_new_cancel_token_and_stop_frees_log_engine_buffer`.

---

### CONC-14 — Widespread Blocking I/O, SQLite Mutex, Keychain IPC & Global `snapshots.write()` `O(Workloads × Pods)` Starvation on Tokio Async Worker Threads

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/real.rs:288, 683-745, 777, 791, 1055-1080, 1416, 2033-2125, 2678-2682`
  - `crates/clustivo-core/src/real_ops.rs:513-707, 1332-1369, 1714-1879, 1989-2030, 2386-2396`
  - `crates/clustivo-core/src/real_helpers.rs:48-68` (`apply_watch_batch_to_snapshot`)
  - `crates/clustivo-k8s/src/kubeconfig.rs:902`, `crates/clustivo-k8s/src/network.rs:144, 169`

```rust
// crates/clustivo-core/src/real.rs:683-745
fn update_snapshot_batch(&self, batch: &WatchBatch) {
    let effective_ro = SafetyGuard::is_effective_read_only(&batch.cluster_id, &self.config());
    if let Ok(mut guard) = self.snapshots.write() { // <-- GLOBAL write lock across ALL clusters!
        ...
        apply_watch_batch_to_snapshot(entry, batch); // <-- O(N^2) Vec linear search per chunk!
        Self::refresh_derived_pod_health(entry);     // <-- deep-clones ALL Pods + O(workloads * pods) on EVERY watch event!
    }
}
```

```rust
// crates/clustivo-core/src/real.rs:777, 2120 (and real_ops.rs:1332, 1879)
self.keychain.get_secret(CLUSTIVO_KEYCHAIN_SERVICE, secret_ref) // <-- synchronous OS Keychain IPC on Tokio worker!
self.store().save_config_snapshot(&meta, &payload)?;            // <-- synchronous SQLite Mutex + disk fsync on Tokio worker!
```

- **Concrete Starvation Scenario:**
  1. **Global `snapshots` Write-Lock Thrashing:** Every single Pod/Deployment watch event acquires the global `std::sync::RwLock` write lock on `self.snapshots` (blocking all other clusters' watches, MCP requests, and topology/sanitizer reads), executes an `O(N^2)` linear scan in `apply_watch_batch_to_snapshot` (`real_helpers.rs:60`), deep-clones the entire cluster Pod list (`real.rs:702-706`), and loops `O(workloads × pods)` in `refresh_derived_pod_health`. On a 5,000-pod / 500-deployment cluster during a rollout (50 updates/s), this burns 100% of Tokio worker threads while holding the global write lock!
  2. **Synchronous OS Keychain / SQLite / File I/O on Async Workers:** `OsKeychainBackend` (macOS Keychain Services / Linux D-Bus Secret Service / Windows Credential Manager, which can block 30+ s waiting on a user unlock prompt—explicitly forbidden on async workers by `docs/ARCHITECTURE.md §3.2`), `LocalStore` (SQLite `Mutex<Connection>` with `busy_timeout = 5000 ms`), `save_config_atomic`/`save_keymaps_atomic` (`sync_all`), `Kubeconfig::read_from`, `std::fs::read` for CA/client-key/plugins/WASM/SSH config, `apply_staged_update`, and heavy CPU computations (`run_sanitizer`, `build_topology`, `compute_capacity_matrix`, `compute_reachability`) all run directly on Tokio async worker threads without `tokio::task::spawn_blocking`.
- **Exact Recommended Fix:**
  1. Shard `snapshots` per cluster (`DashMap<ClusterId, Arc<RwLock<ClusterSnapshot>>>` or `BTreeMap<ResourceUid, ResourceRecord>` index inside each kind bucket for `O(log N)` / `O(1)` upserts/deletes instead of `O(N^2)` linear scans).
  2. Never clone all Pods or recompute `refresh_derived_pod_health` synchronously on every single watch event while holding a write lock: index Pods by `owner_uid` / namespace and recompute only affected workloads (or debounce/coalesce derived health recomputation per 100 ms off-lock / via `spawn_blocking`).
  3. Wrap all `KeychainBackend`, `LocalStore`, `save_*_atomic`, kubeconfig/CA/plugin/WASM/SSH filesystem reads, `apply_staged_update`, and heavy `clustivo-analysis` calls in `tokio::task::spawn_blocking`.
- **Required Regression Tests:**
  - `clustivo-core`: `watch_batch_upsert_scales_subquadratically_on_10k_records` (verify applying 5 chunks of 2,000 records completes well within a tight budget without duplicating UIDs).
  - `clustivo-core`: `blocking_keychain_backend_does_not_starve_concurrent_tokio_tasks` (mock `KeychainBackend` blocking on a `std::sync::Barrier` / channel while another Tokio task on a 1-worker runtime makes forward progress, proving `spawn_blocking` isolation).

---

### CONC-15 — `LocalMcpServer` Concurrency Races: Restart `EADDRINUSE`, Concurrent `start()` Listener Leak, Accept-Loop 503 Stall & Missing `Drop`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/mcp.rs:146-243, 390-446` (`LocalMcpServer::start_with_io_timeout`, `stop`, `handle_connection`)

```rust
// crates/clustivo-core/src/mcp.rs:146-148, 173-175, 197-205
self.stop(); // <-- cancels token WITHOUT awaiting accept-loop exit / TcpListener drop!
let listener = TcpListener::bind(("127.0.0.1", config.port)).await?; // <-- EADDRINUSE on fixed-port restart!
...
if let Ok(mut g) = self.cancel.write() {
    *g = Some(token.clone()); // <-- concurrent start() overwrites prior token WITHOUT cancelling it!
}
...
let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
    drop(write_http_status_response(&mut stream, "503 Service Unavailable", ...).await); // <-- NO timeout/cancel inside accept loop!
    continue;
};
```

- **Concrete Race / Leak Scenarios:**
  1. **Fixed-Port Restart `EADDRINUSE`:** `start()` calls `self.stop()` and immediately calls `TcpListener::bind(("127.0.0.1", config.port))` without awaiting the old accept loop's exit. The old `TcpListener` is often still bound when `bind` runs, failing restarts with `AddrInUse`.
  2. **Concurrent `start()` Listener Leak:** Two concurrent `start()` calls lack a `tokio::sync::Mutex` lifecycle guard; both bind listeners (on port 0, both succeed), and the second overwrites `self.cancel` without cancelling the first token—leaking the first listener and accept task forever.
  3. **Accept-Loop Slowloris Stall & Missing `Drop`:** When 64 connections are active, connection #65 runs `write_http_status_response(503).await` inline on the accept loop with **zero timeout and zero cancellation**—if that client stalls its TCP receive window, the accept loop hangs permanently (blocking even `stop()`!). Furthermore, `handle_connection` does not race writes against `cancel.cancelled()`, executes CPU-heavy `run_sanitizer`/`build_topology` directly on Tokio async workers, and `LocalMcpServer` has no `Drop` impl.
- **Exact Recommended Fix:**
  1. Guard `start`/`stop` lifecycle transitions with a `tokio::sync::Mutex<Option<McpRunningHandle>>` storing `(CancellationToken, JoinHandle<()>)`; on restart/stop, cancel the token and await the accept loop handle (with short timeout) so `TcpListener` is guaranteed dropped before rebinding.
  2. Implement `Drop for LocalMcpServer` to cancel the active token synchronously.
  3. Wrap the 503 rejection write in a spawned task (or short `tokio::time::timeout(Duration::from_millis(250), ...)` raced against `token.cancelled()`), race `handle_connection` writes against `cancel.cancelled()`, and offload `run_sanitizer`/`build_topology` to `spawn_blocking`.
- **Required Regression Tests:**
  - `clustivo-core`: `mcp_server_restart_on_same_fixed_port_succeeds_cleanly` (start on port 0, record bound port `P`, restart 5 times consecutively on exact port `P`, assert zero `AddrInUse`).
  - `clustivo-core`: `mcp_server_concurrent_starts_do_not_leak_listeners`.

---

### CONC-16 — Subprocess Lifecycle Bugs: Background Plugins Instantly Killed (`kill_on_drop`), Leaked Cloud/Trivy/macOS-Shell Processes, Unbounded `stdin` Writes & Orphaned Helm Pipe Tasks

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/plugins.rs:315-378` (`execute_plugin_action`)
  - `crates/clustivo-core/src/cloud_wizards.rs:402-425` (`run_cloud_cli`)
  - `crates/clustivo-core/src/security.rs:84-170` (`run_trivy_cli_scan`)
  - `crates/clustivo-platform/src/process.rs:58-77` (`resolve_login_shell_path`)
  - `crates/clustivo-core/src/http_local.rs:329-333` (`https_curl_request`)
  - `crates/clustivo-core/src/ai_acp.rs:537-542` (`call_local_acp_cli`)
  - `crates/clustivo-helm/src/cli.rs:682-740`, `crates/clustivo-helm/src/local_drift.rs:655-710`

```rust
// crates/clustivo-core/src/plugins.rs:315-320, 371-378
cmd.args(&expanded_args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
...
if def.background {
    drop(child); // <-- IMMEDIATELY SIGKILLs THE BACKGROUND PLUGIN!
    return Ok(PluginExecutionResult { ... });
}
```

```rust
// crates/clustivo-core/src/security.rs:125-170 (same missing kill_on_drop in cloud_wizards.rs:402 & process.rs:63)
let mut cmd = command_no_window(bin);
cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
// <-- NO kill_on_drop(true)! Timeout or future cancellation leaks running trivy/aws/az/gcloud/$SHELL!
let output = tokio::time::timeout(TRIVY_SCAN_TIMEOUT, child.wait_with_output()).await;
if let Some(p) = temp_file_path { drop(std::fs::remove_file(p)); } // <-- skipped if future dropped/cancelled!
```

- **Concrete Failure / Leak Scenarios:**
  1. **Background Plugins Killed on Launch (`plugins.rs:372`):** `kill_on_drop(true)` combined with immediate `drop(child)` sends `SIGKILL`/`TerminateProcess` to every `background = true` plugin milliseconds after spawning (and closes piped stdout/stderr, triggering `SIGPIPE`).
  2. **Leaked Subprocesses & Temp Files on Timeout/Cancel:** `run_cloud_cli` (`cloud_wizards.rs`), `run_trivy_cli_scan` (`security.rs`), and macOS `resolve_login_shell_path` (`process.rs`) omit `.kill_on_drop(true)`. Whenever a timeout fires or a `GuiTaskManager` slot is cancelled, the spawned `aws`/`az`/`gcloud`/`trivy`/`$SHELL` process stays running orphaned. In `security.rs`, dropping the future on cancel also skips `std::fs::remove_file(p)`, leaking `clustivo-trivy-*.yaml` files on disk.
  3. **Unbounded `stdin.write_all` Outside Timeout:** Both `https_curl_request` (`http_local.rs:329-333`) and `call_local_acp_cli` (`ai_acp.rs:537-540`) write `stdin` **before** entering `tokio::time::timeout(...)`. For prompts/payloads larger than the OS pipe buffer (~64 KiB), a hung child blocks `stdin.write_all` forever!
  4. **Orphaned Helm/Kustomize Pipe Reader Tasks:** On timeout, `clustivo-helm/src/cli.rs:727` and `local_drift.rs:700` kill `child` without calling `stdout_task.abort(); stderr_task.abort();`, leaking both tasks if a Helm plugin/post-renderer grandchild keeps stdout/stderr open.
- **Exact Recommended Fix:**
  1. In `plugins.rs`, when `def.background` is `true`, set `.stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(false)` (and spawn a detached reaper task calling `child.wait().await` so Unix zombies don't accumulate).
  2. Set `.kill_on_drop(true)` in `cloud_wizards.rs`, `security.rs`, and `process.rs` (macOS), and wrap `security.rs`'s `temp_file_path` in a small RAII `Drop` guard so cancellation always removes the temp manifest.
  3. Move `stdin.write_all` + `shutdown` inside the `tokio::time::timeout` block (concurrent with stdout/stderr reads via `tokio::join!`) in `http_local.rs` and `ai_acp.rs`.
  4. In `clustivo-helm/src/cli.rs` and `local_drift.rs`, abort `stdout_task` and `stderr_task` on timeout/cancellation (e.g., via an abort-on-drop guard).
- **Required Regression Tests:**
  - `clustivo-core`: `background_plugin_stays_alive_after_execute_returns` (spawn a background script that writes a sentinel file after waiting on a pipe/FIFO or short probe, assert it executes rather than being `SIGKILL`ed).
  - `clustivo-core`: `trivy_scan_cancellation_kills_child_and_removes_temp_manifest` (cancel future mid-scan, verify child terminated and temp file removed).
  - `clustivo-core`: `https_curl_and_acp_stdin_write_respects_timeout_for_large_payloads`.

---

### CONC-17 — `UpdateEngine` Cancellation Race (`clear_download_cancel_token` Clobbering Newer Download), `blocking_send` Stall & Uncancellable `brew upgrade`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/real.rs:2633-2675` (`DownloadAndStageUpdate`)
  - `crates/clustivo-core/src/updater.rs:1169-1186, 1368-1390` (`begin_download_cancel_token`, `clear_download_cancel_token`, `HomebrewFormula`)

```rust
// crates/clustivo-core/src/real.rs:2633-2649
let dl_cancel = self.updater.begin_download_cancel_token(&cancel);
let dl_cancel_bg = dl_cancel.clone();
let events_bg = events.clone();
let res = tokio::task::spawn_blocking(move || {
    let mut on_progress = |progress: clustivo_types::UpdateProgress| {
        drop(events_bg.blocking_send(CoreEvent::UpdateDownloadProgress(progress))); // <-- blocks if channel full, ignores cancel!
    };
    let outcome = updater.download_and_stage(&paths, &profile, &dl_cancel_bg, &mut on_progress);
    updater.clear_download_cancel_token(); // <-- UNCONDITIONALLY wipes newer download's token!
    outcome
}).await?;
```

- **Concrete Race / Hang Scenarios:**
  1. **Generation-Less Token Clear Race:** If Download #1 is replaced by Download #2 (`begin_download_cancel_token` cancels `dl_cancel_1` and stores `dl_cancel_2`), when Download #1 exits `download_and_stage` it calls `updater.clear_download_cancel_token()`, **setting `active_download_cancel = None`** and wiping Download #2's handle. A subsequent `CoreCommand::CancelUpdate` can no longer cancel Download #2!
  2. **`blocking_send` Stall Inside `spawn_blocking`:** `events_bg.blocking_send(...)` blocks the `spawn_blocking` thread indefinitely if the bounded `events` channel is full (cannot wake on `dl_cancel_bg`), preventing cancellation and stalling `Runtime::drop` on shutdown.
  3. **Uncancellable `HomebrewFormula` Upgrade:** `updater.rs:1375-1382` runs synchronous `std_command_no_window(brew).output()` ignoring `cancel` for the entire duration of `brew upgrade`.
- **Exact Recommended Fix:**
  1. Store `(u64, CancellationToken)` in `UpdaterRuntimeState::active_download_cancel` and change `clear_download_cancel_token(token_id: u64)` to clear only when the stored ID matches.
  2. Replace `events_bg.blocking_send(...)` with `drop(events_bg.try_send(...))` for non-critical progress ticks (dropping an intermediate percentage frame under backpressure is harmless and never deadlocks).
  3. For `HomebrewFormula`, spawn `Child` via `.spawn()`, poll `try_wait()` with a `Condvar`/short bounded loop checking `cancel.is_cancelled()`, and call `child.kill()` + `child.wait()` on cancellation.
- **Required Regression Tests:**
  - `clustivo-core`: `updater_clearing_old_download_token_does_not_clear_newer_download_token` (verify `CancelUpdate` still cancels Download #2 after Download #1 exits and calls clear).
  - `clustivo-core`: `updater_progress_callback_does_not_block_when_events_channel_full` (fill a 1-slot `mpsc::channel` without draining, invoke progress emission, verify `download_and_stage` completes cleanly).

---

### CONC-18 — `start_kubeconfig_watcher` Pins `ReloadKubeconfigs`'s `events` Channel Forever, Uses Stale `AppConfig`, and Fails to Refresh `ClusterPool`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/real.rs:261-308, 788-814` (`start_kubeconfig_watcher`, `handle_reload_kubeconfigs`)
  - `crates/clustivo-gui/src/host.rs:212-220` (`spawn_initial_hydration`)

```rust
// crates/clustivo-core/src/real.rs:261-308, 812
// In handle_reload_kubeconfigs:
self.start_kubeconfig_watcher(events.clone()); // <-- clones one-shot command's `events` Sender into forever task!
...
let catalog_bg = catalog;
let cfg_bg = cfg; // <-- SNAPSHOTTED ONCE! Stale after SaveConfig!
tokio::spawn(async move {
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            changed = path_rx.recv() => {
                if changed.is_none() { break; }
                tokio::time::sleep(Duration::from_millis(120)).await; // <-- ignores cancel!
                while path_rx.try_recv().is_ok() {}
                if let Ok(contexts) = catalog_bg.load_resolved_contexts() { // <-- blocking fs I/O; NEVER updates pool or last_catalog!
                    ...
                    if events.send(CoreEvent::CatalogUpdated(entries)).await.is_err() { break; }
```

- **Concrete Leak / Stale-State Scenarios:**
  1. **Permanent `TaskSlot::CatalogWatch` Pin & Caller Channel Hang:** `handle_reload_kubeconfigs` returns `Ok(())`, but the spawned watcher keeps a clone of `events` alive forever. In `GuiTaskManager`, `rx.recv()` never observes `None`, so `TaskSlot::CatalogWatch` remains permanently active (`active_task_count >= 1` forever). Any CLI or test caller executing `ReloadKubeconfigs` and draining `while let Some(ev) = rx.recv().await` **hangs forever**!
  2. **Stale `cfg_bg` & Missing `ClusterPool` Registration:** Because `start_kubeconfig_watcher` captures `cfg_bg` by value and never touches `self.pool` or `self.last_catalog`: (a) toggling `global_read_only` or per-cluster `read_only` via `SaveConfig` is overwritten by stale `read_only` flags on the next kubeconfig save; (b) contexts newly added to `~/.kube/config` appear in the UI catalog, yet clicking Connect fails with `"cluster <id> not found in kubeconfig catalog"` because `self.pool.register_contexts(...)` was never called!
  3. **Blocking FS I/O & Non-Cancellable Sleep/Send:** `load_resolved_contexts()` runs synchronously on a Tokio async worker, and neither the 120 ms debounce sleep nor `events.send().await` selects on `cancel.cancelled()`.
- **Exact Recommended Fix:**
  1. Separate one-shot `ReloadKubeconfigs` from an explicit long-lived `WatchKubeconfigCatalog` command (or store a `Weak`/dedicated catalog broadcast channel) so one-shot `ReloadKubeconfigs` closes its `events` channel cleanly upon returning.
  2. Share `Arc<RwLock<AppConfig>>`, `Arc<ClusterPool>`, and `Arc<RwLock<Vec<ClusterCatalogEntry>>>` with the watcher task so file changes reload via `spawn_blocking`, update `pool.register_contexts(...)` and `last_catalog`, compute `read_only` from live config, and race both debounce sleep and `events.send()` against `cancel.cancelled()`.
- **Required Regression Tests:**
  - `clustivo-core`: `reload_kubeconfigs_closes_event_channel_when_complete_and_live_watch_registers_new_contexts_in_pool`.

---

## MEDIUM Findings

### CONC-19 — Terminal Output `try_send` Drops Final Burst Frame (`pty.rs` & `remote.rs`) + Background Terminal Tab Hijacks Active Viewport (`state.rs`)

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-terminal/src/pty.rs:547-550` (`LocalPtyTransport::spawn`)
  - `crates/clustivo-terminal/src/remote.rs:78-82` (`RemoteStreamTransport::spawn`)
  - `crates/clustivo-gui/src/state.rs:3842-3880` (`apply_core_event(TerminalFrameUpdated)`)

```rust
// crates/clustivo-terminal/src/pty.rs:547-550 (identical in remote.rs:78-82)
session.process_bytes(chunk);
if let Some(tx) = &output_tx
    && let Err(err) = tx.try_send(chunk.to_vec()) // <-- dropping LAST chunk leaves UI permanently stale!
{
    tracing::trace!(error = %err, "PTY output notification dropped");
}
```

```rust
// crates/clustivo-gui/src/state.rs:3873-3875
self.terminal.active_session_id = Some(session_id); // <-- background tab output steals active tab!
self.terminal.snapshot = Some(snapshot);
```

- **Concrete Race Scenario:**
  1. During a heavy output burst (`cat large.log` followed by the shell prompt), `out_tx` (capacity 128) fills up; the final chunk containing the prompt is processed by `alacritty_terminal`, then dropped by `try_send`. Because `handle_open_terminal` only emits a snapshot upon receiving from `out_rx`, the user's terminal display stays frozen on stale output until they press another key.
  2. With two terminal tabs open, any asynchronous output from the inactive tab sends `TerminalFrameUpdated` and **overwrites `self.terminal.active_session_id` and `self.terminal.snapshot`**, hijacking the user's visible terminal mid-typing!
- **Exact Recommended Fix:**
  1. Replace `mpsc::Sender<Vec<u8>>` notification channels with a coalescing dirty-flag + `Arc<tokio::sync::Notify>` (plus a `closed: AtomicBool` + `notify_one()` on EOF) throttled at 16 ms (60 fps), guaranteeing the final grid state is always emitted with zero per-chunk `Vec<u8>` copies!
  2. In `GuiState::apply_core_event(TerminalFrameUpdated)`, store per-session snapshots in `BTreeMap<TerminalSessionId, VtGridSnapshot>` and only update `self.terminal.snapshot` when `self.terminal.active_session_id.as_ref() == Some(&session_id)` (or when `active_session_id.is_none()`).
- **Required Regression Tests:**
  - `clustivo-terminal`: `pty_and_remote_burst_output_always_notifies_final_frame_after_backpressure`.
  - `clustivo-gui`: `background_terminal_frame_update_does_not_steal_active_terminal_tab`.

---

### CONC-20 — `poll_app_state` Timer Drift (`WAKE_UPDATE_CHECK` Continuously Postponed), Missing YAML Wake & Wall-Clock Sensitivity

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:4363, 5382-5430, 5516-5529` (`ApplyStructuredFormToYaml`, `poll_app_state`, `on_visibility`)
  - `crates/clustivo-gui/src/views/inspector.rs:1549`

```rust
// crates/clustivo-gui/src/host.rs:5386-5417
if state.gui.config.update_settings.auto_check {
    ...
    tx.wake_after_key(WAKE_UPDATE_CHECK, Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS));
    // <-- Called on EVERY 5s WAKE_AGE_TICK, pushing WAKE_UPDATE_CHECK 12h forward every 5 seconds!
}
```

- **Concrete Race / Timing Bug:**
  1. Every 5 seconds (`WAKE_AGE_TICK`) and every 500 ms (`WAKE_TOAST_PRUNE`), `poll_app_state` re-arms `WAKE_UPDATE_CHECK` to `now + 12 hours`. If the user hides/minimizes the window at 11h59m (`on_visibility(false)` cancels `WAKE_AGE_TICK`), the background check is delayed another full 12 hours (24h total instead of 1 minute).
  2. `GuiAction::ApplyStructuredFormToYaml` (`host.rs:4363`) sets `yaml_validation_deferred = true` on >50 KiB manifests without scheduling `WAKE_YAML_VALIDATE`, delaying validation up to 5 seconds until the next `WAKE_AGE_TICK`. Also `on_visibility(false)` forgets to cancel `WAKE_YAML_VALIDATE`, and `inspector.rs:1549` duplicates the raw magic ID `WakeKey::new(4)` instead of a shared constant.
  3. All debounce/expiry checks (`yaml_last_edit_ms`, `last_periodic_update_check_ms`, toast expiry) rely on wall-clock `SystemTime::now()` (`now_epoch_ms()`), so an NTP clock adjustment backward stalls YAML validation and toast dismissal.
- **Exact Recommended Fix:**
  1. Compute the remaining delay `remaining_ms = UPDATE_CHECK_INTERVAL_MS.saturating_sub(elapsed)` and schedule `WAKE_UPDATE_CHECK` for `Duration::from_millis(remaining_ms.max(1_000))` only when not already scheduled (or arm with remaining duration).
  2. Schedule `WAKE_YAML_VALIDATE` in `ApplyStructuredFormToYaml` whenever `yaml_validation_deferred` is set, export `pub(crate) const WAKE_YAML_VALIDATE`, cancel it in `on_visibility(false)`, and switch intra-process debounce/toast timers to monotonic `std::time::Instant`.
- **Required Regression Tests:**
  - `clustivo-gui`: `poll_app_state_schedules_update_check_for_remaining_interval_not_full_12h`.

---

### CONC-21 — `WatchManager` Reconnect Emits Spurious `CoreEvent::Error` on Normal `410 Gone` Compaction & Unchunked Reconnect Delta Spikes

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-k8s/src/watch.rs:351-385, 423-466` (`run_reflector_loop`, `classify_watcher_error`)

- **Concrete Failure Scenario:**
  1. Every ~5–30 minutes in real Kubernetes clusters, `kube-apiserver` compacts etcd history and returns `410 Gone` on active watches. `kube::runtime::watcher` emits `Err(WatchError(410))` and automatically relists (`Init` -> `InitApply*` -> `InitDone`).
  2. `run_reflector_loop` classifies `410` as `ErrorKind::Network`, sends `Err(app_err)` to `tx` (causing `RealCoreBackend` to flash a red `CoreEvent::Error` toast in the UI on routine watch compaction!), and unnecessarily sleeps 500 ms before letting `watcher` relist.
  3. On reconnect `InitDone` (`watch.rs:351-385`), all changed `upserts` (potentially tens of thousands of rows after a network outage) are emitted in one unchunked `WatchBatch`, bypassing `INITIAL_CHUNK_SIZE` (`2,000`).
- **Exact Recommended Fix:**
  1. In `run_reflector_loop`, detect `watcher::Error::WatchError(status) if status.code == 410` (and `kube::Error::Api(s) if s.code == 410`), log at `tracing::debug!`, reset `backoff_ms`, and immediately `continue` without emitting a user-facing `Err(app_err)`.
  2. Chunk reconnect `upserts` at `INITIAL_CHUNK_SIZE` (emitting `deletes` on the first chunk) so large reconnects never stall the UI thread.
- **Required Regression Tests:**
  - `clustivo-k8s`: `watch_manager_410_gone_recovers_silently_with_chunked_deltas_and_no_error_event`.

---

### CONC-22 — `CloseTerminalTab`, `StopLogStream` & `UnwatchResourceKind` Fail to Cancel Their `GuiTaskManager` Slots + Batcher Discards Buffered Events on Cancel

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:506, 560, 645, 995, 1020, 1068, 4232, 4241`
  - `crates/clustivo-gui/src/task_manager.rs:154-198`

- **Concrete Race / Leak Scenario:**
  1. `CloseTerminalTab`, `StopLogStream`, and `UnwatchResourceKind` dispatch a backend command via `TaskSlot::Mutation` instead of calling `state.tasks.cancel_slot(&TaskSlot::Terminal(id))` / `TaskSlot::LogStream(id)` / `TaskSlot::ResourceWatch(...)`. Thus the `GuiTaskManager` slot remains active until the backend happens to terminate (which never happens for terminals due to `CONC-05`), keeping `active_task_count` inflated and allowing late events from the closing stream to slip into the UI before the `Mutation` command runs.
  2. Inside `GuiTaskManager::spawn_commands`, breaking on `cancel.cancelled()` drops any `pending` events without coalescing duplicate high-frequency frames (`TerminalFrameUpdated`, `MetricsUpdated`) inside normal 60 ms batches—amplifying UI repaints when 128 terminal frames arrive within 60 ms.
- **Exact Recommended Fix:**
  1. Return explicit `Vec<TaskSlot>` cancellations alongside spawned commands from `apply_action_local_with_io` (or cancel `TaskSlot::Terminal(id)`, `TaskSlot::LogStream(id)`, and replaced `TaskSlot::ResourceWatch` directly inside `dispatch_live`).
  2. Coalesce consecutive duplicate `TerminalFrameUpdated` (keep latest per `session_id`) and `MetricsUpdated` (keep latest per `cluster_id`) inside each 60 ms `pending` batch before calling `flush_batch`.
- **Required Regression Tests:**
  - `clustivo-gui`: `closing_terminal_and_log_tabs_cancels_matching_task_slots_immediately`.
  - `clustivo-gui`: `batcher_coalesces_duplicate_terminal_frames_within_60ms_window`.

---

### CONC-23 — Non-Atomic `ClusterPool::set_cluster_ca_bundle_path`, Unbounded `AiApprovalStore` Growth & Single-Connection `LocalStore` Contention

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-k8s/src/pool.rs:304-325` (`set_cluster_ca_bundle_path`)
  - `crates/clustivo-core/src/ai_acp.rs:54-92` (`AiApprovalStore`)
  - `crates/clustivo-platform/src/store.rs:42-46` (`LocalStore`)

- **Concrete Concurrency Issue:**
  1. `ClusterPool::set_cluster_ca_bundle_path` reads `self.tls_overrides.get(cluster_id)`, clones, mutates `ca_bundle_path`, and calls `self.tls_overrides.insert(...)`—a non-atomic read-modify-write that can overwrite concurrent updates to `insecure_skip_tls_verify` or `custom_ca_pem`.
  2. `AiApprovalStore::pending` (`ai_acp.rs:55`) stores proposals indefinitely with no cap or expiration; unacted proposals accumulate without bound.
  3. `LocalStore` (`store.rs:44`) serializes ALL SQLite reads and writes behind a single `Mutex<Connection>` despite enabling `PRAGMA journal_mode = WAL` (missing the concurrent `ReaderPool` specified in `docs/ARCHITECTURE.md §3.2`).
- **Exact Recommended Fix:**
  1. Use `self.tls_overrides.entry(cluster_id.clone()).and_modify(|e| e.ca_bundle_path = Some(path.clone())).or_insert_with(...)`.
  2. Cap `AiApprovalStore::pending` (e.g., max 64 entries / 15 min TTL) evicting oldest entries on insert.
  3. Split `LocalStore` into a writer `Mutex<Connection>` plus a bounded pool of read-only WAL `Connection`s (`SQLITE_OPEN_READ_ONLY`) executed via `spawn_blocking`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `set_cluster_ca_bundle_path_preserves_concurrent_tls_override_flags`.
  - `clustivo-core`: `ai_approval_store_evicts_expired_and_excess_proposals`.

---

## LOW Findings

### CONC-24 — `run_http_benchmark_for_endpoint` Overruns `MAX_BENCHMARK_DURATION` on Deadline Break & Detaches Tasks on Drop

- **Severity:** `LOW`
- **Locations:**
  - `crates/clustivo-k8s/src/benchmark.rs:70-124` (`run_http_benchmark_for_endpoint`)

- **Concrete Issue:** Breaking out of the request-spawning loop when `Instant::now() >= deadline` (`benchmark.rs:73`) does not cancel already-spawned `req_cancel` tokens, allowing up to `per_req_timeout` (30 s) overrun past `MAX_BENCHMARK_DURATION`. If the future is dropped without cancelling `cancel`, up to 128 in-flight HTTP tasks continue detached.
- **Exact Recommended Fix:** Create an internal `run_cancel = cancel.child_token()`, use a `JoinSet` (which aborts all tasks on drop), and call `run_cancel.cancel()` when `deadline` elapses.
- **Required Regression Tests:**
  - `clustivo-k8s`: `http_benchmark_drop_aborts_in_flight_requests_cleanly`.

---

### CONC-25 — `GuiState::apply_core_event` `O(N²)` Linear Scans on Main UI Thread During `ResourceBatch` & `Event` Timeline Rebuild

- **Severity:** `LOW`
- **Locations:**
  - `crates/clustivo-gui/src/state.rs:3698-3739` (`apply_core_event(ResourceBatch)`)

- **Concrete Issue:** On every `ResourceBatch` (including 2,000-row initial chunks and every incremental `Event` tick), `state.rs:3706-3715` runs `bucket.retain(|r| !deletes.contains(&r.key.uid))` (`O(|bucket| × |deletes|)`) and `bucket.iter_mut().find(|r| r.key.uid == rec.key.uid)` (`O(|bucket| × |upserts|)`) and rebuilds the entire `timeline_entries` vector on the Rune UI thread—blocking UI responsiveness on 10k–100k row tables.
- **Exact Recommended Fix:** Maintain a per-kind `HashMap<ResourceUid, usize>` index alongside `Vec<ResourceRecord>` (or convert `deletes` into a `HashSet` and use `IndexMap<ResourceUid, ResourceRecord>`) for `O(1)` upserts/deletes, and incrementally update `timeline_entries` rather than rebuilding from scratch on every Event apply.
- **Required Regression Tests:**
  - `clustivo-gui`: `apply_resource_batch_handles_10k_chunked_upserts_and_deletes_without_duplicates`.

---

## Prioritized Remediation Order

1. **Immediate Deadlock & Freeze Fixes (`P0`):** `CONC-01` (Terminal `DashMap`/PTY deadlock), `CONC-02` (Exec plugin >128-line deadlock), `CONC-03` (`GuiTaskManager` cancel deadlock + `AlwaysRun` + keystroke ordering), `CONC-04` (`hydrate_cluster` live-cluster starvation + `Pulse` drop), `CONC-07` (Linux `xclip`/`wl-copy` UI freeze).
2. **Lifecycle & Resource Leak Fixes (`P0`):** `CONC-05` (`OpenTerminal` cancel / `AttachedProcess` / `NodeDebugShell` pod leaks), `CONC-06` (Graceful shutdown choreography replacing bare `std::process::exit(0)`), `CONC-11` (`ClusterPool` bridge task leaks & connect/disconnect race), `CONC-16` (Background plugin `kill_on_drop` & orphaned subprocesses).
3. **Streaming Reliability & Runtime Responsiveness (`P1`):** `CONC-08` (Rollout log watch & `410` spin loop), `CONC-09` (Reflector watch generation & namespace races), `CONC-10` (Port-forward stop/rebind races), `CONC-12` (SSH tunnel stderr pipe deadlock & readiness), `CONC-13` (`LogEngine` comparator panic & memory leak), `CONC-14` (`spawn_blocking` & sharded snapshots), `CONC-15` (MCP server restart/concurrent start races), `CONC-17` (Updater token race), `CONC-18` (Kubeconfig watcher channel/config/pool sync).
4. **Polish & Scaling Hardening (`P2`):** `CONC-19` through `CONC-25`.

# Broomie Cross-Platform User-Space Daemon Deep-Dive & Clustivo Implementation Blueprint

> **Study Source (Read-Only Reference):** `/home/oo00spy00oo/Work/Sources/broomie/crates/broomie-core/src/daemon/**`
> **Target Repository:** `/home/oo00spy00oo/Work/Sources/clustivo` (Strict 9-crate acyclic DAG · Single binary `clustivo` · Rust `1.100.1` · Edition `2024` · Rune GPU GUI)
> **Companion Specs:** [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) · [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) · [AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md) · [research-broomie-updater.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-updater.md) · [research-broomie-error-logs.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-error-logs.md)

---

## Executive Summary

Broomie's User-Space Daemon provides a hardened, zero-telemetry, on-demand local background engine shared across GUI, CLI, and automation clients over OS-native IPC (Unix domain sockets on Linux/macOS, Named Pipes on Windows) without requiring root privileges, system services, or extra network sockets.

Adapting this architecture to **Clustivo** solves five high-impact Kubernetes desktop workflows in a **single binary (`clustivo --daemon`) with zero new external crates and zero packaging changes**:

1. **Instant GUI Reopen & Warm Cluster State:** Closing the Rune desktop window no longer drops authenticated `ClusterPool` sessions, aggregated `DiscoveryCache` CRDs, cached `RbacEvaluator` reviews, or warm `ClusterSnapshot` informer caches. Reopening Clustivo reattaches in milliseconds.
2. **Persistent Port-Forwards, SSH Bastion Tunnels & Local MCP:** Active `PortForwardManager` tunnels, managed SSH bastion SOCKS5 tunnels (`ClusterSession`), and the opt-in loopback `LocalMcpServer` (`127.0.0.1`) keep serving local browsers and AI coding agents even after the GUI window closes (`daemon_keep_alive_on_close = true` by default).
3. **Warm CLI Automation (`--snapshot` / `--sanitize`):** Headless CLI commands reuse the already-authenticated daemon's cluster pool and snapshot caches when using the default kubeconfig, while cleanly bypassing the daemon whenever `--kubeconfig`, `--demo`, `--no-daemon`, or `CLUSTIVO_NO_DAEMON=1` is set.
4. **Single-Writer SQLite WAL Hygiene:** Consolidating `LocalStore` (`clustivo.db`), audit logs, and `app_error_logs` behind one long-lived daemon process eliminates cross-process SQLite write contention between GUI and CLI invocations.
5. **Windows-Safe Self-Update Coordination (`F-17`):** Because `clustivo.exe` serves as both desktop GUI and `--daemon`, `ApplyStagedUpdate` runs client-side, stops the daemon cleanly via `prepare_daemon_for_self_update()`, and confirms PID exit via `ensure_daemon_pid_stopped()` **before** spawning the pure-Rust trampoline—preventing Windows `ERROR_SHARING_VIOLATION` (`os error 32`) during binary or MSI replacement.

**Key Architectural Refinements for Clustivo's Strict 9-Crate DAG:**
- **Zero New External Crates & Zero New Workspace Crates:** Clustivo places all OS FFI (`libc` on Unix, `windows-sys 0.101.0` on Windows) cleanly inside **Layer 0.5 `clustivo-platform::daemon_transport`** (eliminating Broomie's `nix` dependency completely!) and keeps **Layer 2 `clustivo-core::daemon`** 100% OS-agnostic async Rust.
- **Single Binary, Unchanged Packaging:** `clustivo --daemon` runs in `handle_early_cli_modes()` before `rune::single_instance` or any GPU/AppKit initialization, working identically in both default (`rune-ui`) and `--no-default-features` builds, with zero changes to `dist-workspace.toml`, WiX MSI, macOS `.dmg`, or Linux `.AppImage` artifacts.
- **Port-Forward Lifetime Decoupling:** Clustivo's current `RealCoreBackend::StartPortForward` binds `pf_cancel` to the per-command `cancel` token and terminates on `ev_tx` close; this blueprint decouples daemon-owned port-forwards onto daemon lifetime + Pub/Sub status fan-out so tunnels genuinely survive GUI disconnect/reconnect.
- **16 MiB Bounded Framing + K8s Secret-Safe Diagnostics:** NDJSON frames are bounded at `16 MiB` (`MAX_DAEMON_FRAME_BYTES`) with pre-write per-request isolation and Kubernetes secret-redacted parse errors so oversized `ResourceBatch`/Helm frames never tear down other concurrent watches and malformed `SecretRevealed`/`PatchSecretData` frames never leak secret material.

---

## Part 1 — Broomie Reference Architecture Inventory

Every module in `/home/oo00spy00oo/Work/Sources/broomie/crates/broomie-core/src/daemon/` (plus `build.rs` and `broomie-gui/src/main.rs`) was inspected read-only:

| Broomie File | LOC | Primary Responsibility | Battle-Tested Invariants to Preserve |
| :--- | ---: | :--- | :--- |
| `daemon/mod.rs` | 79 | Public re-exports, env vars, `startup_exe()`, `build_id()` | `OnceLock<PathBuf>` caching `current_exe()` early at startup so Linux `/proc/self/exe (deleted)` after binary swap never breaks daemon spawning; shared `build_id()` fingerprint |
| `daemon/protocol.rs` | 1,290 | Versioned NDJSON framing, `ClientFrame` / `ServerFrame`, schema, secret-safe error extraction | `DAEMON_PROTOCOL_VERSION`, `read_bounded_line` before buffering, `FrameWriteError::RejectedBeforeWrite` vs `Transport`, `SafeNdjsonEnvelope` + quoted-string redaction in `serde_json::Error` |
| `daemon/transport.rs` | 1,280 | Cross-platform `DaemonStream`, `DaemonListener`, `DaemonLock`, hardened bind/connect, detached spawn | Unix: `sun_path <= 100`, `0o700` dir, `0o600` socket, symlink refusal, `SO_PEERCRED`/`getpeereid` UID check, `(st_dev, st_ino)` inode-safe unlink, `flock` + `O_NOFOLLOW`, `setsid` + zombie reaper. Windows: owner-only SDDL + `ME`/`HI` integrity, `reject_remote_clients`, `GetSecurityInfo` owner check, cancel-safe `next_server` rotation, `LockFileEx`, `StdioInheritGuard` |
| `daemon/server.rs` | 4,124 | Multi-client `DaemonServer` wrapping `Arc<RealCoreBackend>`, concurrency caps, panic isolation, shutdown | `MAX_CONCURRENT_CLIENTS = 64`, `MAX_IN_FLIGHT_PER_CLIENT = 128`, double-spawned panic isolation + `AbortHandleOnDrop`, `write_server_frame_isolated`, `SIGINT`/`SIGTERM`/ignore `SIGHUP`, immediate listener unlink + 5 s live-session drain |
| `daemon/client.rs` | 4,855 | `DaemonCoreBackend` implementing `CoreBackend`, `DaemonSessionManager`, reconnect, self-update & quit policies | Single-flight `watch`-coalesced reconnect, `RecoveryTimings` backoff + flap circuit breaker + build-mismatch cooldown, `is_idempotent_retryable_command` (never retries dispatched mutations), `POST_CANCEL_DONE_GRACE = 2 s`, TOCTOU double-check under `DaemonLock`, `prepare_daemon_for_self_update` + `ensure_daemon_pid_stopped`, `evaluate_gui_daemon_teardown_policy` |
| `daemon/pubsub.rs` | 833 | Bounded `broadcast` push bus (`DaemonEventBus`), topic bitmask, retained snapshots | `DAEMON_EVENT_BUS_CAPACITY = 256`, `DaemonTopicSet(u8)`, atomic per-topic subscriber counters + `Notify`, retained state replay on subscribe, RAII `ConnectionSubscription` drop guard, drop-oldest `dropped` lag counter, auto re-subscribe on reconnect |
| `broomie-core/build.rs` | 207 | Pure-`std` deterministic build fingerprint | Hashes `CARGO_PKG_VERSION`, `DAEMON_PROTOCOL_VERSION`, and workspace core/lower-layer sources into `CORE_BUILD_FINGERPRINT` so compatible builds never spuriously mismatch while protocol/source changes trigger safe daemon reload |
| `broomie-gui/src/main.rs` | 509 | Early `--broomie-daemon-child` dispatch before `rune::single_instance` & GUI init | Running daemon mode before `rune::single_instance` and GPU/AppKit initialization prevents single-instance collision and macOS Dock icon creation |

---

## Part 2 — Deep-Dive Analysis of Broomie's Cross-Platform Daemon Mechanics

### 2.1 Process Identity & Build Fingerprinting
- **`init_startup_exe()` / `startup_exe()`:** Captures `std::env::current_exe()` into a `OnceLock<PathBuf>` as the first action of `main()`. On Linux, replacing a running executable turns `/proc/self/exe` into `/path/to/bin (deleted)`; caching early guarantees subsequent auto-spawns resolve the real path.
- **Shared Build Fingerprint (`build.rs`):** Computes a 128-bit FNV/mixing hash over `CARGO_PKG_VERSION`, `DAEMON_PROTOCOL_VERSION`, and the sorted source tree of lower-layer crates + core. Because Clustivo ships a single binary linking `clustivo-core`, GUI and CLI invocations of the same build always share an identical `build_id()`. If an older idle daemon is running after an upgrade, the newer client detects the mismatch, gracefully stops the idle older daemon, and spawns the new build; if the running daemon is *newer* (or has a newer SQLite `LATEST_SCHEMA_VERSION`), the older client refuses to stop it and falls back locally (`ErrorKind::DaemonBuildMismatch`).

### 2.2 Versioned NDJSON Wire Protocol & Secret-Safe Error Diagnostics
- **Line-Delimited JSON Framing:** One compact JSON object followed by `\n` (no embedded unescaped newlines).
- **Pre-Buffering Size Cap (`read_bounded_line`):** Inspects `reader.fill_buf()` chunks incrementally and rejects frames exceeding `MAX_DAEMON_FRAME_BYTES` *before* allocating beyond the limit, preventing memory exhaustion on corrupted streams.
- **Typed Write Error Separation (`FrameWriteError`):**
  - `FrameWriteError::RejectedBeforeWrite(String)`: Serialization error or frame size `>= MAX_DAEMON_FRAME_BYTES`. Because **zero bytes** were written to the socket/pipe, the stream remains cleanly synchronized! On the server (`write_server_frame_isolated`), the offending `req_id` is cancelled, added to `failed_reqs`, and terminated with a tiny `CommandDone { req_id, ok: false, error }` while every other in-flight request on that connection continues unaffected.
  - `FrameWriteError::Transport(std::io::Error)`: Broken pipe / reset after partial write; tears down the connection cleanly and triggers client recovery.
- **Secret-Safe Parse Errors (`SafeNdjsonEnvelope` + `sanitize_serde_json_error`):** When `serde_json::from_str` fails on a malformed frame, Broomie NEVER logs the raw JSON line. It extracts only ASCII-sanitized structural metadata (`bytes`, `type`, `variant`, `req_id`, `line`, `col`) and replaces every quoted literal inside `serde_json::Error` with `"[REDACTED]"` before running secret scrubbing.

### 2.3 Cross-Platform Transport Hardening (`Unix` & `Windows`)

#### Unix (`Linux` & `macOS`)
- **Path Resolution & `sun_path` Budget (`MAX_UNIX_SOCKET_PATH_BYTES = 100`):** `sockaddr_un.sun_path` is 108 bytes on Linux and 104 bytes on macOS. Candidate order:
  1. `$CLUSTIVO_DAEMON_SOCKET` override (must be absolute and `<= 100` UTF-8 bytes).
  2. `$XDG_RUNTIME_DIR/clustivo/daemon.sock` (validated non-symlink, directory, `meta.uid() == geteuid()`).
  3. `/run/user/<uid>/clustivo/daemon.sock` (Linux only, same ownership/non-symlink check).
  4. `<temp_dir>/clustivo-<uid>/daemon.sock`, falling back to `/tmp/clustivo-<uid>/daemon.sock` if `> 100` bytes.
- **Directory & Socket Hardening:** `ensure_secure_socket_dir()` creates the directory with `DirBuilder::new().mode(0o700)` and validates `symlink_metadata()` post-creation (`!is_symlink()`, `is_dir()`, `meta.uid() == euid`, `mode & 0o077 == 0`). Bound sockets are immediately tightened to `0o600`. Connect targets validate both parent directory and socket non-symlink metadata before calling `UnixStream::connect()`.
- **Peer UID Authentication:** Both server (`accept`) and client (`connect_stream`) call `stream.peer_cred()` (which in `tokio 1.54.2` calls `getsockopt(SO_PEERCRED)` on Linux and `getpeereid()` on macOS) and verify `cred.uid() == geteuid()`. Transient macOS `ENOTCONN` (`os error 57`) when a probe disconnects before `getpeereid` is ignored without aborting the accept loop (`is_transient_accept_error`).
- **Stale Socket Recovery & Inode-Safe Cleanup:** On `bind()`, if a socket file exists and is non-symlink socket-typed, a synchronous `UnixStream::connect()` probe distinguishes a live daemon (`AddrInUse`) from a crashed daemon (`ConnectionRefused` → unlink and rebind). On listener drop, `DaemonListener::cleanup()` unlinks `socket_path` **only if** `(meta.dev(), meta.ino()) == bound_inode`, preventing a dying daemon from deleting a newly spawned replacement daemon's socket!
- **Exclusive Spawn Lock (`DaemonLock`):** Opens `daemon.lock` with `0o600` + `O_NOFOLLOW` and acquires non-blocking exclusive `flock(fd, LOCK_EX | LOCK_NB)`, polling at 10 ms intervals up to `connect_timeout`.
- **Detached Spawn & Zombie Avoidance:** Uses `pre_exec` calling async-signal-safe `setsid()` with `stdin`/`stdout`/`stderr` set to `Stdio::null()`. Spawns a lightweight background thread calling `child.wait()` so long-lived GUI processes never leave `<defunct>` zombie children when a daemon exits or restarts.

#### Windows (`x86_64-pc-windows-msvc` & `aarch64-pc-windows-msvc`)
- **Pipe Naming:** `\\.\pipe\clustivo-daemon-<user-hash>` (derived from current token user SID via `OpenProcessToken` → `GetTokenInformation(TokenUser)` → `ConvertSidToStringSidW`, hashed or sanitized to ASCII `[A-Za-z0-9_-]`; plus sandbox hash suffix under `CLUSTIVO_HOME`).
- **Owner-Only Security Descriptor (SDDL) & Remote-Client Rejection:**
  - Constructs SDDL: `O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{ME|HI})` (`HI` if `TokenElevation.TokenIsElevated != 0`, else `ME`).
  - Converts via `ConvertStringSecurityDescriptorToSecurityDescriptorW` (freed via RAII `LocalAllocGuard` calling `LocalFree`), passes `SECURITY_ATTRIBUTES { bInheritHandle: 0, lpSecurityDescriptor: sd }` into `ServerOptions::create_with_security_attributes_raw`, with `.first_pipe_instance(first_instance)`, `.reject_remote_clients(true)` (`PIPE_REJECT_REMOTE_CLIENTS`), and 64 KiB in/out buffers.
- **Client-Side Pipe Owner Verification:** Opens via `ClientOptions::new().security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)` (retrying `ERROR_PIPE_BUSY` = `231` up to 8× at 10 ms), then queries `GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, ...)` and asserts the pipe owner SID matches the current user SID (or `BUILTIN\Administrators` `S-1-5-32-544` only when elevated) to defend against named-pipe squatting.
- **Cancel-Safe Windows Accept Rotation:** Keeps the pending `NamedPipeServer` inside `self.next_server` while awaiting `pending.connect().await` so losing a `tokio::select!` race never tears down a live pipe instance. Immediately stages a replacement instance (`first_pipe_instance(false)`) after `connect()` returns, ignoring transient `ERROR_NO_DATA` (`232`) / `ERROR_PIPE_NOT_CONNECTED` (`233`).
- **Lockfile & Stdio Inheritance Guard:** Exclusive lock via `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)` handling `ERROR_LOCK_VIOLATION` (`33`) and `ERROR_ACCESS_DENIED` (`5`). Wraps child `spawn()` with `StdioInheritGuard::suppress()` (mutex-serialized `GetStdHandle` + `SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0)` restored on drop) plus `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` so CLI callers running `Command::output()` never hang on inherited stdout/stderr pipes and GUI builds never flash console windows.

### 2.4 Concurrent Server, Panic Isolation & Graceful Shutdown
- **Bounded Concurrency:** `Semaphore` caps simultaneous client connections (`MAX_CONCURRENT_CLIENTS = 64`) and per-connection in-flight commands (`MAX_IN_FLIGHT_PER_CLIENT = 128`). Excess clients receive a brief `ServerFrame::Error` (100 ms timeout) instead of starving the accept loop.
- **Handshake Timeout & Validation:** `HANDSHAKE_TIMEOUT = 10 s`; rejects non-`Hello` first frames, duplicate `Hello` frames, and mismatched `DAEMON_PROTOCOL_VERSION`.
- **Two-Tier Panic Isolation:** Each `ClientFrame::Execute` spawns a supervisor task in `foreground_tasks: JoinSet` which spawns an inner `tokio::spawn` execution task guarded by `AbortHandleOnDrop`. If any command panics, the supervisor catches `JoinError`, decrements `active_commands`, removes `req_id` from `in_flight`, logs `DAEMON_CMD_PANIC`, and emits `ServerFrame::CommandDone { req_id, ok: false, error }`—keeping both the daemon and the client's connection alive.
- **Signal Handling & Clean Teardown:** Catches `Ctrl+C` (all OS) and `SIGTERM` (Unix), explicitly ignores `SIGHUP` (Unix) so closing a launching terminal never kills the daemon. On shutdown: cancels `state.shutdown`, immediately unlinks the socket/drops the listener (preventing `AddrInUse` races with upgrading clients), drains live client writers for up to 5 s so `ShutdownAck` flushes cleanly, then runs `backend.shutdown()`.

### 2.5 Resilient Multiplexed Client, Single-Flight Recovery & Self-Update Coordination
- **Single-Flight Coalesced Reconnect (`watch::channel`):** When an IPC connection drops while multiple concurrent UI commands are active, only ONE task acquires `reconnect_exec_lock` and runs `connect_or_spawn_handshake()`; concurrent callers subscribe to `reconnect_join` (`watch::Receiver`) and receive the shared outcome without thundering-herd spawns.
- **Recovery Timings & Flap Circuit Breaker (`RecoveryTimings`):**
  - Exponential failure backoff: `[250, 500, 1_000, 2_000, 5_000, 15_000]` ms.
  - Flap breaker: `>= 5` reconnect recoveries within `15 s` opens the circuit for `15 s` (routing GUI calls to local fallback if enabled).
  - Build-mismatch cooldown: `60 s` before retrying after `DaemonBuildMismatch`.
- **Zero-Duplicate Mutation Safety (`is_idempotent_retryable_command`):** Tracks an atomic `dispatched_to_socket: AtomicBool` flipped right before `write_frame_typed()`. If the socket drops *before* dispatch, any command safely retries on the recovered connection. If it drops *after* dispatch, ONLY strictly read-only, idempotent commands retry automatically; cluster mutations and stateful commands return an explicit error asking the operator to inspect state before retrying.
- **Cancel Grace Timeout (`POST_CANCEL_DONE_GRACE = 2 s`):** When a client cancels `CancellationToken`, it sends `ClientFrame::Cancel { req_id }` and awaits `done_rx` for at most `2 s`. If the daemon is wedged, the client removes `req_id` from `pending` and returns `AppError::cancelled()` cleanly instead of hanging forever.
- **Self-Update Pre-Swap Teardown (`prepare_daemon_for_self_update` + `ensure_daemon_pid_stopped`):** Connects with a 3 s timeout, checks active daemon sessions, sends `ClientFrame::DaemonShutdown`, drops the client connection, and polls both IPC reachability AND OS PID liveness until the daemon process fully exits (escalating to `SIGTERM`/`SIGKILL` or `TerminateProcess` only when `force == true`).

### 2.6 Drop-Oldest Pub/Sub Push Bus (`DaemonEventBus`)
- Bounded `tokio::sync::broadcast` channel (`DAEMON_EVENT_BUS_CAPACITY = 256`) publishing `(seq: u64, Arc<DaemonPushPayload>)` without ever awaiting.
- Compact `DaemonTopicSet(u8)` bitmask + `[AtomicUsize; N]` per-topic subscriber counters + `Notify` so background daemon publishers sleep at 0% CPU when nobody subscribes.
- Retained state map replays the latest snapshot for state-like topics immediately upon `SubscribeEvents`, and `ConnectionSubscription::drop()` aborts the forwarder and decrements counters cleanly on disconnect.
- Slow clients receive `ServerFrame::PushEvent { seq, dropped, payload }` (drop-oldest backpressure) without slowing down other clients or server command execution.

---

## Part 3 — Dependency, Feature & Packaging Impact Audit

### 3.1 Zero New External Crates Required

Auditing Clustivo's locked [Cargo.toml](file:///home/oo00spy00oo/Work/Sources/clustivo/Cargo.toml), `Cargo.lock`, and crate manifests confirms **ZERO new external crates** need to be added to the workspace:

| Crate | Layer | Exact `Cargo.toml` Delta | New External Crates? |
| :--- | :---: | :--- | :---: |
| `clustivo-types` | L0 | **None** (already has `serde`, `serde_json`, `thiserror`) | **0** |
| `clustivo-platform` | L0.5 | 1. Extend `tokio` features from `["process", "rt", "time"]` to `["process", "rt", "time", "net", "io-util", "sync"]`<br>2. Reuse existing `[target.'cfg(unix)'.dependencies] libc = { workspace = true }` (no `nix` needed!)<br>3. Extend `[target.'cfg(windows)'.dependencies] windows-sys` features (all verified present in locked `windows-sys 0.101.0`, see §3.2) | **0** |
| `clustivo-k8s` | L1 | **None** | **0** |
| `clustivo-core` | L2 | 1. Add `serde = { workspace = true }` (already locked in `[workspace.dependencies]`)<br>2. Add `"signal"` to existing `tokio` features (`["rt-multi-thread", "sync", "time", "net", "io-util", "process", "signal"]`) | **0** |
| `clustivo-i18n` | L2.5 | **None** | **0** |
| `clustivo-gui` | L3 | **None** (`clustivo` stays the sole `[[bin]]`) | **0** |

### 3.2 Compiler-Verified `windows-sys 0.101.0` Feature & Symbol Audit

Every required Windows Named Pipe, SDDL ACL, file-lock, stdio-inheritance, and PID-liveness symbol was audited directly against the locked `windows-sys 0.101.0` crate sources so Windows CI compiles with **0 errors and 0 warnings**:

```toml
# crates/clustivo-platform/Cargo.toml
[target.'cfg(windows)'.dependencies]
windows-sys = { workspace = true, features = [
  "Win32_Foundation",
  "Win32_Security",
  "Win32_Security_Authorization",
  "Win32_Security_Cryptography",
  "Win32_Storage_FileSystem",
  "Win32_System_Console",
  "Win32_System_IO",
  "Win32_System_Pipes",
  "Win32_System_Threading",
] }
```

| `windows-sys 0.101.0` Module | Exact Verified Symbols | Usage in `clustivo-platform::daemon_transport` |
| :--- | :--- | :--- |
| `Win32::Foundation` | `CloseHandle`, `ERROR_ACCESS_DENIED`, `ERROR_LOCK_VIOLATION`, `ERROR_NO_DATA`, `ERROR_PIPE_BUSY`, `ERROR_PIPE_NOT_CONNECTED`, `GetHandleInformation`, `HANDLE`, `HANDLE_FLAG_INHERIT`, `HLOCAL`, `INVALID_HANDLE_VALUE`, `LocalFree`, `SetHandleInformation`, `STILL_ACTIVE`, `WAIT_OBJECT_0`, `WAIT_TIMEOUT` | Handle lifecycle, `LocalFree`, `StdioInheritGuard`, lock/pipe error matching, PID liveness (`STILL_ACTIVE` is in `Win32::Foundation` in `0.101.0`, **not** `System::Threading`!) |
| `Win32::Security` | `GetTokenInformation`, `OWNER_SECURITY_INFORMATION`, `PSECURITY_DESCRIPTOR`, `PSID`, `SECURITY_ATTRIBUTES`, `TOKEN_ELEVATION`, `TOKEN_QUERY`, `TOKEN_USER`, `TokenElevation`, `TokenUser` | Query current user SID & elevation level, populate `SECURITY_ATTRIBUTES` |
| `Win32::Security::Authorization` | `ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `GetSecurityInfo`, `SDDL_REVISION_1`, `SE_KERNEL_OBJECT` | Build owner-only SDDL security descriptor & verify named pipe owner SID on client connect |
| `Win32::Storage::FileSystem` | `LOCKFILE_EXCLUSIVE_LOCK`, `LOCKFILE_FAIL_IMMEDIATELY`, `LockFileEx`, `SECURITY_IDENTIFICATION`, `SECURITY_SQOS_PRESENT` | Non-blocking exclusive `DaemonLock` & SQOS flags on `ClientOptions` |
| `Win32::System::Console` | `GetStdHandle`, `STD_ERROR_HANDLE`, `STD_INPUT_HANDLE`, `STD_OUTPUT_HANDLE` | `StdioInheritGuard` clearing `HANDLE_FLAG_INHERIT` across detached daemon spawn |
| `Win32::System::IO` | `OVERLAPPED` | Offset-0 structure passed to synchronous `LockFileEx` |
| `Win32::System::Pipes` | *(transitively required by `tokio::net::windows::named_pipe`)* | Named pipe server/client async I/O |
| `Win32::System::Threading` | `CREATE_NEW_PROCESS_GROUP`, `CREATE_NO_WINDOW`, `DETACHED_PROCESS`, `GetCurrentProcess`, `GetExitCodeProcess`, `OpenProcess`, `OpenProcessToken`, `PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_SYNCHRONIZE`, `PROCESS_TERMINATE`, `TerminateProcess`, `WaitForSingleObject` | Detached daemon creation flags, token query, PID liveness & update-prep exit wait |

> **Unix Verification (`tokio 1.54.2` + `libc 0.2.191`):** Confirmed directly in `tokio-1.54.2/src/net/unix/ucred.rs` that `tokio::net::UnixStream::peer_cred()` uses `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)` on Linux and `libc::getpeereid(...)` on macOS. Combined with `libc::geteuid`, `libc::flock`, `libc::LOCK_EX`, `libc::LOCK_NB`, `libc::O_NOFOLLOW`, `libc::setsid`, and `libc::kill` (all in locked `libc 0.2.191`), Clustivo needs **zero** `nix` dependency.

### 3.3 Packaging & Release Pipeline Invariance
- **Single binary (`clustivo`):** `crates/clustivo-gui/Cargo.toml` retains its sole `[[bin]] name = "clustivo"`.
- **Zero `dist-workspace.toml` changes:** `packages = ["clustivo-gui"]`, all 6 targets, `crates/clustivo-gui/wix/main.wxs`, macOS `.dmg`, Linux `.AppImage`, and `crates/clustivo-gui/tests/release_pipeline_contract.rs` remain 100% untouched.
- **macOS App Bundle & Windows GUI Subsystem Safety:**
  - On macOS, spawning `/Applications/Clustivo.app/Contents/MacOS/clustivo --daemon` exits into `DaemonServer` inside `handle_early_cli_modes()` before Rune/winit/AppKit ever initialize `NSApplication`, so macOS spawns zero Dock icons or windows.
  - On Windows, `main.rs` sets `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` and detached spawn passes `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`, so no console window ever flashes.

---

## Part 4 — Clustivo 9-Crate Acyclic DAG Architecture & Concrete Contracts

```mermaid
flowchart TD
    L0["Layer 0: clustivo-types\nsrc/daemon.rs (DaemonStatusInfo)\nsrc/command.rs (GetDaemonStatus / StopDaemon / RestartDaemon,\nDaemonStatusUpdated)\nsrc/config.rs (daemon_enabled, daemon_keep_alive_on_close)\nsrc/error.rs (DaemonBusy, DaemonBuildMismatch)"]
    L05["Layer 0.5: clustivo-platform\nsrc/paths.rs (daemon_socket_path / daemon_lock_path / daemon_pid_path)\nsrc/daemon_transport.rs (Unix AF_UNIX 0o700+peer_cred+flock+setsid,\nWindows Named Pipe SDDL+LockFileEx+StdioInheritGuard+PID check)"]
    L1K["Layer 1: clustivo-k8s\nsrc/pool.rs (ClusterPool::active_ssh_tunnel_count)"]
    L2["Layer 2: clustivo-core\nbuild.rs (CLUSTIVO_CORE_BUILD_FINGERPRINT)\nsrc/daemon/mod.rs, protocol.rs (16 MiB NDJSON), pubsub.rs,\nserver.rs (DaemonServer -> Arc RealCoreBackend),\nclient.rs (DaemonCoreBackend -> CoreBackend + update prep + quit policy)"]
    L25["Layer 2.5: clustivo-i18n\nsrc/tables.rs (daemon.* EN + VI 100% parity)"]
    L3["Layer 3: clustivo-gui\nsrc/cli.rs (--daemon, --daemon-socket, --no-daemon, daemon status|stop|restart)\nsrc/main.rs (init_startup_exe, early --daemon, connect_gui_or_fallback)\nsrc/host.rs (ApplyStagedUpdate prep, quit teardown, status polling)\nsrc/shell.rs (status bar Daemon indicator)\nsrc/views/settings.rs (Settings -> General Background Daemon card)"]

    L05 --> L0
    L1K --> L05
    L1K --> L0
    L2 --> L1K
    L2 --> L05
    L2 --> L0
    L25 --> L0
    L3 --> L2
    L3 --> L25
    L3 --> L05
    L3 --> L0
```

> **Layering Guarantee:** Layer 1 crates (`clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`) remain strictly decoupled from each other and from `clustivo-core`. `clustivo-analysis` remains 100% pure in-memory. `clustivo-core` contains zero `#[cfg(unix)]`/`#[cfg(windows)]` FFI—all OS transport and PID syscalls live exclusively in `clustivo-platform`.

---

### 4.1 Layer 0: `clustivo-types`

#### New File: `crates/clustivo-types/src/daemon.rs` (re-exported from `src/lib.rs`)

```rust
use serde::{Deserialize, Serialize};

/// Live diagnostics snapshot for the Clustivo background User-Space Daemon (`F-19`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusInfo {
    /// `true` when connected to a live background daemon; `false` in standalone / demo mode.
    pub running: bool,
    /// OS process ID of the daemon (`0` when not running).
    pub pid: u32,
    /// Negotiated NDJSON IPC wire protocol version (`DAEMON_PROTOCOL_VERSION = 1`).
    pub protocol_version: u32,
    /// SemVer application version reported by the daemon binary (`env!("CARGO_PKG_VERSION")`).
    pub app_version: String,
    /// Resolved IPC endpoint string (Unix socket path or Windows `\\.\pipe\...` path).
    pub endpoint: String,
    /// Daemon process uptime in whole seconds.
    pub uptime_secs: u64,
    /// Number of currently connected IPC clients (GUI + CLI).
    pub connected_clients: usize,
    /// Number of live Kubernetes clusters currently connected in the shared `ClusterPool`.
    pub connected_clusters: usize,
    /// Number of active daemon-owned local Port-Forward tunnels.
    pub active_port_forwards: usize,
    /// Number of active managed SSH bastion SOCKS5 tunnels in `ClusterPool`.
    pub active_ssh_tunnels: usize,
    /// Whether the opt-in localhost read-only MCP server is currently listening.
    pub mcp_running: bool,
    /// Effective `AppConfig.daemon_keep_alive_on_close` setting on the daemon.
    pub keep_alive_on_gui_close: bool,
    /// Shared core build fingerprint for mismatch detection (`#[serde(default)]` for forward compat).
    #[serde(default)]
    pub build_id: String,
    /// Number of in-flight foreground RPC requests currently executing on the daemon.
    #[serde(default)]
    pub active_commands: usize,
    /// Number of active terminal sessions currently hosted by the daemon.
    #[serde(default)]
    pub active_terminals: usize,
}
```

#### Modified File: `crates/clustivo-types/src/command.rs`
- Add to `CoreCommand`:
  ```rust
  // User-Space Daemon Control (F-19; non-cluster-mutating)
  GetDaemonStatus,
  StopDaemon,
  RestartDaemon,
  ```
- Classify all three explicitly in `CoreCommand::is_cluster_mutation()` → `false` and `CoreCommand::target_cluster_id()` → `None`. All three remain fully operable even when `global_read_only` or Production read-only locks are enabled (`SafetyGuard` invariant!).
- Add to `CoreEvent` (and its explicit `std::fmt::Debug` match):
  ```rust
  DaemonStatusUpdated(DaemonStatusInfo),
  ```

#### Modified File: `crates/clustivo-types/src/config.rs`
- Add to `AppConfig` using the existing `default_true()` helper for full TOML/JSON backward compatibility:
  ```rust
  /// Enables auto-connecting/spawning the local User-Space Daemon (`F-19`).
  #[serde(default = "default_true")]
  pub daemon_enabled: bool,
  /// Keeps the background daemon alive after the GUI window closes so clusters,
  /// port-forwards, SSH tunnels, and local MCP persist across reopens (`F-19`).
  #[serde(default = "default_true")]
  pub daemon_keep_alive_on_close: bool,
  ```
- Update `AppConfig::default()` to set both to `true`. Legacy `config.toml` files without these keys deserialize cleanly with `daemon_enabled = true` and `daemon_keep_alive_on_close = true`.

#### Modified File: `crates/clustivo-types/src/error.rs`
- Add `ErrorKind::DaemonBusy` and `ErrorKind::DaemonBuildMismatch` plus `AppError::daemon_busy(...)` and `AppError::daemon_build_mismatch(...)` constructors so self-update busy checks and build-mismatch cooldowns stay strongly typed across IPC without fragile string parsing.

---

### 4.2 Layer 0.5: `clustivo-platform`

#### Environment Variables (exported from `clustivo_platform::daemon_transport`)
- `CLUSTIVO_NO_DAEMON`: When `"1"`, `"true"`, or `"yes"` (case-insensitive), disables daemon auto-connect/auto-spawn and forces local in-process `RealCoreBackend`.
- `CLUSTIVO_DAEMON_SOCKET`: Overrides the daemon IPC endpoint (Unix: absolute path `<= 100` UTF-8 bytes; Windows: must begin with `\\.\pipe\` or `\\?\pipe\`).
- `CLUSTIVO_DAEMON_CHILD`: Set to `"1"` on spawned daemon child processes to guarantee zero recursive auto-spawn loops.

#### Modified File: `crates/clustivo-platform/src/paths.rs`
Add three deterministic path accessors on `StandardPaths`:
```rust
impl StandardPaths {
    /// Resolved IPC endpoint path for the local User-Space Daemon (`F-19`).
    ///
    /// - Honors `CLUSTIVO_DAEMON_SOCKET` if non-empty.
    /// - Unix (real home): `$XDG_RUNTIME_DIR/clustivo/daemon.sock` (validated owned/non-symlink)
    ///   → `/run/user/<uid>/clustivo/daemon.sock` (Linux) → `<temp_dir>/clustivo-<uid>/daemon.sock`
    ///   with `/tmp/clustivo-<uid>/daemon.sock` fallback whenever UTF-8 length exceeds 100 bytes.
    /// - Unix (`CLUSTIVO_HOME` sandbox): `<temp_dir>/daemon.sock` if `<= 100` bytes, else
    ///   `/tmp/clustivo-<uid>-<8hex>/daemon.sock` (8-hex FNV-1a hash of `state_dir`), ensuring
    ///   parallel `cargo nextest` sandboxes never collide with each other or a live host daemon.
    /// - Windows: `\\.\pipe\clustivo-daemon-<user-hash>` (plus `-<8hex>` sandbox hash when
    ///   `!self.is_real_home()`).
    #[must_use]
    pub fn daemon_socket_path(&self) -> PathBuf { ... }

    /// Exclusive advisory lockfile guarding daemon auto-spawn races.
    /// Unix: `<socket_dir>/daemon.lock` (or `<socket_path>.lock` on override).
    /// Windows: `<state_dir>/daemon.lock` (or `<state_dir>/daemon-<override-hash>.lock`).
    #[must_use]
    pub fn daemon_lock_path(&self) -> PathBuf { ... }

    /// Diagnostic PID file (`<state_dir>/daemon.pid`, `0o600` atomic write on bind, removed on exit).
    #[must_use]
    pub fn daemon_pid_path(&self) -> PathBuf {
        self.state_dir.join("daemon.pid")
    }
}
```
> **Parallel Test Isolation Detail:** Because `StandardPaths::for_home(tmp)` creates long tempdir paths on macOS (`/var/folders/.../T/.tmpXXXXXX/tmp/daemon.sock` can exceed 100 bytes!), deriving an 8-hex deterministic hash of `self.state_dir` for the `/tmp/clustivo-<uid>-<8hex>/daemon.sock` fallback (and Windows pipe suffix) guarantees both `sun_path <= 100` compliance AND 100% hermetic isolation across parallel `cargo nextest` test workers!

#### New File: `crates/clustivo-platform/src/daemon_transport.rs` (re-exported from `src/lib.rs`)

Public surface (all `#[cfg(unix)]` / `#[cfg(windows)]` FFI isolated here with documented `// SAFETY:` comments):

```rust
pub const CLUSTIVO_NO_DAEMON_ENV: &str = "CLUSTIVO_NO_DAEMON";
pub const CLUSTIVO_DAEMON_SOCKET_ENV: &str = "CLUSTIVO_DAEMON_SOCKET";
pub const CLUSTIVO_DAEMON_CHILD_ENV: &str = "CLUSTIVO_DAEMON_CHILD";
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonEndpoint {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub pid_path: PathBuf,
}

pub fn resolve_daemon_endpoint(paths: &StandardPaths) -> Result<DaemonEndpoint, AppError>;
pub fn ensure_secure_socket_dir(dir: &Path) -> Result<(), AppError>;
pub fn is_transient_accept_error(err: &std::io::Error) -> bool;
pub fn remove_stale_socket_if_dead(endpoint: &DaemonEndpoint);

/// Cross-platform async duplex IPC stream (`AsyncRead + AsyncWrite + Unpin + Send`).
pub enum DaemonStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

/// Exclusive non-blocking advisory lockfile (`flock` + `O_NOFOLLOW` on Unix; `LockFileEx` on Windows).
pub struct DaemonLock { /* platform guard */ }
impl DaemonLock {
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, AppError>;
    pub async fn acquire_with_timeout(lock_path: &Path, timeout: Duration) -> Result<Self, AppError>;
}

/// Hardened listener verifying peer UID (Unix) or owner-only SDDL (Windows).
pub struct DaemonListener { /* platform listener + bound_inode on Unix */ }
impl DaemonListener {
    pub async fn bind(endpoint: &DaemonEndpoint) -> Result<Self, AppError>;
    pub async fn accept(&mut self) -> Result<DaemonStream, AppError>;
    pub fn cleanup(&mut self); // Inode-verified unlink on Unix; no-op on Windows
}

/// Connects to an existing daemon and verifies peer identity before returning.
pub async fn connect_stream(endpoint: &DaemonEndpoint) -> Result<DaemonStream, std::io::Error>;

/// Spawns detached `<exe> --daemon --daemon-socket <endpoint>` without flashing console windows
/// or leaving Unix zombie processes.
pub fn spawn_detached_daemon(
    exe: &Path,
    endpoint: &DaemonEndpoint,
    idle_timeout_secs: Option<u64>,
) -> Result<u32, AppError>;

/// Cross-platform PID liveness check (`kill(pid, 0)` on Unix; `OpenProcess` +
/// `WaitForSingleObject(0)` / `GetExitCodeProcess == STILL_ACTIVE` on Windows).
#[must_use]
pub fn is_process_alive(pid: u32) -> bool;

/// Cross-platform termination helper (refuses `pid <= 1` or `pid == current_pid`).
/// Unix: `SIGTERM` (`force = false`) or `SIGKILL` (`force = true`).
/// Windows: `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess(handle, 1)`.
pub fn signal_process_stop(pid: u32, force: bool) -> Result<(), AppError>;

/// Atomically writes `daemon.pid` (`0o600`, symlink-refusing) and cleans it up on drop.
pub struct PidFileGuard { path: PathBuf, pid: u32 }
impl PidFileGuard {
    pub fn write(path: &Path) -> Result<Self, AppError>;
}
```

**Platform Hardening Checklist for `daemon_transport.rs`:**
- **Unix `DaemonLock::try_acquire`:** Opens with `.mode(0o600).custom_flags(libc::O_NOFOLLOW)`, calls `unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }`. Treats `EWOULDBLOCK` / `EAGAIN` as `Ok(None)`. Releases lock cleanly on `Drop` (closing FD automatically releases `flock`).
- **Unix `verify_peer_uid`:** Calls `stream.peer_cred()?` (`SO_PEERCRED` on Linux, `getpeereid` on macOS) and compares `cred.uid() == unsafe { libc::geteuid() }`.
- **Unix `spawn_detached_daemon`:** Sets `CLUSTIVO_DAEMON_CHILD=1`, `CLUSTIVO_DAEMON_SOCKET=<socket>`, `Stdio::null()`, `unsafe { cmd.pre_exec(|| { if libc::setsid() == -1 { return Err(io::Error::last_os_error()); } Ok(()) }) }`, and spawns a named `"clustivo-daemon-reaper"` thread calling `child.wait()` to prevent zombie accumulation.
- **Windows `build_pipe_sddl` + `create_pipe_instance`:** Exact SDDL `O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{ME|HI})`, `first_pipe_instance(first)`, `reject_remote_clients(true)`, 64 KiB buffers, RAII `LocalAllocGuard` and `HandleGuard`.
- **Windows `current_user_pipe_suffix`:** Computes a compact 16-hex SHA-256 hash (using Clustivo's existing pure-Rust `clustivo_platform::updater::crypto::Sha256Hasher`!) of the current user SID (plus `state_dir` when `!is_real_home()`), yielding `\\.\pipe\clustivo-daemon-<16hex>`—short, collision-free, and never exposing the user's Windows account name in pipe listings!
- **Windows `spawn_detached_daemon`:** Passes `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` under `StdioInheritGuard::suppress()`.
- **Windows `is_process_alive(pid)`:** Opens `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid)`. If null: returns `GetLastError() == ERROR_ACCESS_DENIED` (running under different privilege) or `false` (`ERROR_INVALID_PARAMETER`). Otherwise checks `WaitForSingleObject(handle, 0) == WAIT_TIMEOUT` and confirms `GetExitCodeProcess` returns `STILL_ACTIVE` (from `Win32::Foundation`), closing `handle` via `HandleGuard`.

---

### 4.3 Layer 1 Touchpoint: `clustivo-k8s`

Add one small read-only telemetry method to [crates/clustivo-k8s/src/pool.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/pool.rs):

```rust
impl ClusterPool {
    /// Returns the count of connected cluster sessions with an active managed SSH bastion tunnel.
    #[must_use]
    pub fn active_ssh_tunnel_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|entry| entry.value().has_active_ssh_tunnel())
            .count()
    }
}
```
Zero new dependencies, zero behavior change to existing callers.

---

### 4.4 Layer 2: `clustivo-core`

#### Build Fingerprint (`crates/clustivo-core/build.rs`)
Pure-`std` `build.rs` (zero build-dependencies) mirroring Broomie's fingerprint generator over:
- `CARGO_PKG_VERSION`, `DAEMON_PROTOCOL_VERSION` (parsed from `src/daemon/protocol.rs`),
- `clustivo-core/src/**` + `Cargo.toml`,
- `clustivo-types/src/**`, `clustivo-platform/src/**`, `clustivo-k8s/src/**`, `clustivo-helm/src/**`, `clustivo-analysis/src/**`, `clustivo-terminal/src/**`.
Emits `cargo:rustc-env=CLUSTIVO_CORE_BUILD_FINGERPRINT=core:<ver>-p<proto>-<32hex>`.

#### Module Layout (`crates/clustivo-core/src/daemon/`)

```text
crates/clustivo-core/src/daemon/
├── mod.rs       # Exports, init_startup_exe()/startup_exe(), build_id(), DEFAULT_DAEMON_IDLE_TIMEOUT_SECS
├── protocol.rs  # DAEMON_PROTOCOL_VERSION=1, MAX_DAEMON_FRAME_BYTES=16 MiB, ClientFrame/ServerFrame,
│                # read_frame/write_frame_typed, SafeNdjsonEnvelope + K8s secret-redacted parse errors
├── pubsub.rs    # DaemonEventBus (cap=256), DaemonTopic/DaemonTopicSet, retained snapshots,
│                # ConnectionSubscription RAII guard, drop-oldest PushEvent forwarder
├── server.rs    # DaemonServer wrapping Arc<RealCoreBackend>, concurrency caps, panic isolation,
│                # daemon-owned Port-Forward & Pub/Sub bridge, signals, graceful/idle shutdown
└── client.rs    # DaemonCoreBackend (impl CoreBackend), DaemonSessionManager, RecoveryTimings,
                 # connect_or_spawn, connect_gui_or_fallback, connect_cli_or_fallback,
                 # prepare_daemon_for_self_update, ensure_daemon_pid_stopped,
                 # shutdown_daemon_if_idle_on_gui_quit
```

#### Wire Protocol (`src/daemon/protocol.rs`)

```rust
pub const DAEMON_PROTOCOL_VERSION: u32 = 1;
/// 16 MiB frame ceiling — safely accommodates large K8s ResourceBatch chunks, multi-doc Helm
/// manifests, OpenAPI schemas, and log bursts while bounding per-frame memory allocation.
pub const MAX_DAEMON_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Gui,
    Cli,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonTopic {
    DaemonStatus,      // bit 0 — retained
    ClusterState,      // bit 1 — retained per-cluster state transitions
    CatalogUpdated,    // bit 2 — retained latest kubeconfig catalog
    PortForwardStatus, // bit 3 — retained active port-forward snapshots
    McpStatus,         // bit 4 — retained MCP listener state
    AppErrorLog,       // bit 5 — live stream (non-retained)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "topic", rename_all = "snake_case")]
pub enum DaemonPushPayload {
    DaemonStatus(DaemonStatusInfo),
    ClusterState {
        cluster_id: ClusterId,
        state: ClusterConnectionState,
        version: Option<String>,
    },
    CatalogUpdated(Vec<ClusterCatalogEntry>),
    PortForwardSnapshot(Vec<PortForwardStatus>),
    PortForwardUpdated(PortForwardStatus),
    McpStatus(McpServerState),
    AppErrorLog(AppErrorLogEntry),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        protocol_version: u32,
        app_version: String,
        build_id: String,
        client_kind: ClientKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        storage_schema_version: Option<u32>,
    },
    Execute {
        request_id: u64,
        cmd: Box<CoreCommand>,
    },
    Cancel {
        request_id: u64,
    },
    WatchCatalog {
        request_id: u64,
    },
    DaemonStatus {
        request_id: u64,
    },
    DaemonShutdown {
        request_id: u64,
        graceful: bool,
        force: bool,
    },
    SubscribeEvents {
        request_id: u64,
        #[serde(default)]
        topics: Vec<DaemonTopic>,
    },
    UnsubscribeEvents {
        request_id: u64,
        #[serde(default)]
        topics: Vec<DaemonTopic>,
    },
    Ping {
        request_id: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Welcome {
        protocol_version: u32,
        app_version: String,
        build_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        storage_schema_version: Option<u32>,
        status: DaemonStatusInfo,
        profile: Box<PlatformProfile>,
        config: Box<AppConfig>,
        paths: Box<StandardPaths>,
    },
    Event {
        request_id: u64,
        event: Box<CoreEvent>,
    },
    CommandDone {
        request_id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<AppError>,
    },
    Status {
        request_id: u64,
        status: DaemonStatusInfo,
    },
    ShutdownAck {
        request_id: u64,
        accepted: bool,
        reason: String,
    },
    SubscriptionAck {
        request_id: u64,
        topics: Vec<DaemonTopic>,
    },
    PushEvent {
        seq: u64,
        dropped: u64,
        payload: Box<DaemonPushPayload>,
    },
    Pong {
        request_id: u64,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<u64>,
        error: AppError,
    },
}
```

> **Note on Typed Errors Across Wire:** Unlike Broomie's stringified `CommandDone.error: Option<String>`, Clustivo's `AppError` is already `Serialize + Deserialize` with `ErrorKind` (`ReadOnlyBlocked`, `ConfirmationRequired`, `Forbidden`, `SignInNeeded`, `Cancelled`, `DaemonBusy`, `DaemonBuildMismatch`). Carrying `Option<AppError>` directly on `ServerFrame::CommandDone` and `ServerFrame::Error` preserves 100% typed error semantics across IPC!
>
> **K8s Secret-Safe Parse Errors:** `read_frame()` uses `extract_safe_ndjson_envelope()` + `sanitize_serde_json_error()` chained with `SafetyGuard::redact_text_secrets()` + `clustivo_platform::scrub_platform_secrets()` so a corrupt `CoreEvent::SecretRevealed`, `CoreEvent::ServiceAccountKubeconfigExported`, or `CoreCommand::PatchSecretData` frame can NEVER leak credentials into logs or `app_error_logs`.

#### Server Execution & Resource-Persistence Semantics (`src/daemon/server.rs` & `src/real.rs`)

A critical difference between Broomie (batch scans) and Clustivo (long-lived K8s connections & tunnels) is **which resources belong to the daemon vs. which streams belong to an individual client connection**:

| Resource / Operation | Ownership Scope | On Client Disconnect (`EOF` / `Cancel`) | On GUI Reopen / Reconnect |
| :--- | :---: | :--- | :--- |
| `ClusterPool` sessions, `DiscoveryCache`, `RbacEvaluator`, warm `ClusterSnapshot` caches | **Daemon** | **Preserved** (warm!) | Instantly ready; `ClusterState` & `CatalogUpdated` replayed via Pub/Sub |
| Active **Port-Forwards** (`StartPortForward`) | **Daemon** | **Preserved** (tunnel stays open!) | Retained `PortForwardSnapshot` replayed via Pub/Sub so Port Forwards dock immediately reflects live tunnels |
| Active **SSH Bastion Tunnels** (`ClusterSession.ssh_tunnel`) | **Daemon** | **Preserved** (bastion tunnel stays open!) | Counted in `DaemonStatusInfo.active_ssh_tunnels` |
| Local **MCP Server** (`LocalMcpServer` on `127.0.0.1`) | **Daemon** | **Preserved** (AI clients stay connected!) | `McpStatus` replayed via Pub/Sub; `DaemonStatusInfo.mcp_running == true` |
| SQLite WAL `LocalStore` (`clustivo.db`, audit, `app_error_logs`) | **Daemon** | **Preserved** (single writer!) | Shared seamlessly between GUI and CLI |
| `WatchResourceKind` stream forwarder | **Client Request** | **Cancelled** (`req_cancel`) — stops IPC fan-out without clearing cached `ClusterSnapshot` | GUI restarts watch for active view/kind cleanly |
| `StartLogStream` stream forwarder | **Client Request** | **Cancelled** (`req_cancel`) — closes pod log HTTP streams cleanly | User starts new log stream on demand |
| `OpenTerminal` (Pod exec / local PTY / debug pod) | **Client Request** | **Cancelled** (`req_cancel`) — closes PTY & deletes ephemeral debug pod cleanly | Prevents orphaned privileged debug pods! |
| `WatchCatalog` (`notify` kubeconfig watcher) | **Daemon** (shared fan-out) | Client's forwarder stops; daemon keeps watching if other clients subscribe | Emits `CatalogUpdated` onto `DaemonEventBus` |

**Required `RealCoreBackend` Enhancements (`crates/clustivo-core/src/real.rs`):**
1. Add a daemon-lifetime `CancellationToken` field (`pf_root_cancel: CancellationToken`, cancelled only in `RealCoreBackend::shutdown()` and `Drop`) and an optional `event_observer: RwLock<Option<Arc<dyn Fn(&CoreEvent) + Send + Sync>>>` hook.
2. In `CoreCommand::StartPortForward`:
   - Derive `pf_cancel` from `self.pf_root_cancel.child_token()` (instead of the per-request `cancel`!) when running in daemon mode (`daemon_detached_port_forwards: bool`, set via `.with_daemon_mode(true)` on `RealCoreBackend`).
   - Emit the initial `PortForwardUpdated` synchronously onto `events` (waiting briefly for initial listener bind so `StartPortForward` still surfaces bind errors like `EADDRINUSE` immediately!), then spawn the status monitor updating `pf_statuses` and invoking `event_observer` (`DaemonTopic::PortForwardStatus`) so `StartPortForward` completes `CommandDone { ok: true }` cleanly while the tunnel stays alive indefinitely until `StopPortForward` or daemon shutdown!
3. Expose lightweight O(1) read-only getters on `RealCoreBackend`:
   - `pub fn connected_cluster_count(&self) -> usize` (already exists as `pub(crate)`, promote to `pub`)
   - `pub fn active_port_forward_count(&self) -> usize` (`pf_cancels.read().map_or(0, |g| g.len())`)
   - `pub fn active_port_forwards(&self) -> Vec<PortForwardStatus>` (`pf_statuses.read()` values)
   - `pub fn active_ssh_tunnel_count(&self) -> usize` (`self.pool.active_ssh_tunnel_count()`)
   - `pub fn active_terminal_count(&self) -> usize` (`term_cancels.read().map_or(0, |g| g.len())`)
   - `pub fn is_mcp_running(&self) -> bool` (`self.mcp_server.status().running`)
   - `pub fn active_mutating_commands` tracked via `ActiveCommandDropGuard` inside `DaemonServer`.
4. Add handlers in `RealCoreBackend::execute_inner` and `MockCoreBackend::execute` for `GetDaemonStatus`, `StopDaemon`, and `RestartDaemon` (when running standalone or in `--demo`, `GetDaemonStatus` emits `CoreEvent::DaemonStatusUpdated(DaemonStatusInfo { running: false, app_version, endpoint, keep_alive_on_gui_close, ... })`, and `StopDaemon`/`RestartDaemon` emit a clear non-fatal notice or status refresh).

#### `CoreBackend` Trait Extension (`crates/clustivo-core/src/lib.rs`)
Add default-implemented trait methods so existing `RealCoreBackend`, `MockCoreBackend`, and all tests remain 100% source-compatible:
```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendMode {
    Standalone,
    Daemon {
        pid: u32,
        endpoint: String,
    },
}

#[async_trait]
pub trait DaemonControl: Send + Sync {
    async fn daemon_status(&self) -> Result<DaemonStatusInfo, AppError>;
    async fn request_shutdown(&self, graceful: bool, force: bool) -> Result<(bool, String), AppError>;
    async fn restart_daemon(&self) -> Result<DaemonStatusInfo, AppError>;
    async fn subscribe_events(
        &self,
        topics: Vec<DaemonTopic>,
    ) -> Result<tokio::sync::broadcast::Receiver<DaemonPushEvent>, AppError>;
    fn daemon_endpoint(&self) -> DaemonEndpoint;
    fn daemon_pid(&self) -> Option<u32>;
}

// Added with defaults on CoreBackend:
fn backend_mode(&self) -> BackendMode { BackendMode::Standalone }
fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> { None }
```

#### `DaemonCoreBackend` Client Architecture (`src/daemon/client.rs`)

1. **Command Routing Matrix inside `DaemonCoreBackend::execute`:**
   - **Daemon Control Commands (`GetDaemonStatus`, `StopDaemon`, `RestartDaemon`):** Handled directly via `DaemonSessionManager` RPC (`ClientFrame::DaemonStatus`, `ClientFrame::DaemonShutdown`, or stop + respawn + reconnect for `RestartDaemon`), emitting `CoreEvent::DaemonStatusUpdated(info)`.
   - **F-17 Auto-Updater Commands (`CheckForUpdates`, `DownloadAndStageUpdate`, `ApplyStagedUpdate`, `CancelUpdate`, `SkipUpdateVersion`, `SetUpdateSettings`):** Executed on a **client-local `UpdateEngine`** inside `DaemonCoreBackend`!
     - Why client-local? Because `ApplyStagedUpdate` MUST write `parent_pid = GUI_PID` into `update_handoff.json` so the trampoline waits for the GUI to quit and relaunches the GUI, AND MUST stop the daemon *before* spawning the trampoline!
     - **Exact `ApplyStagedUpdate` Sequence in `DaemonCoreBackend`:**
       1. Query live daemon status (`active_port_forwards`, `active_ssh_tunnels`, `active_terminals`, `connected_clients`) and merge into `build_active_sessions_warning()`.
       2. Call `prepare_daemon_for_self_update(&endpoint, /* force */ true)` (after user already confirmed active sessions in the GUI update modal!).
       3. `prepare_daemon_for_self_update()` sends `ClientFrame::DaemonShutdown { graceful: true, force: true }`, closes the IPC stream, and calls `ensure_daemon_pid_stopped(Some(&endpoint), pid, /* force */ true)` which polls both `connect_stream` failure AND `!is_process_alive(pid)` (using `OpenProcess` + `WaitForSingleObject(0)` on Windows, `kill(pid, 0)` on Unix) — escalating to `signal_process_stop(pid, false/true)` if needed — until the daemon process has **100% exited** and released all binary file locks!
       4. Only after the daemon PID is confirmed exited does the local `UpdateEngine::apply_staged_update()` write `update_handoff.json` and spawn `<staged> --apply-staged-update --manifest <path>`.
       5. Emit `CoreEvent::UpdateReadyToRelaunch`, triggering `poll_app_state()` in `host.rs` to exit the GUI cleanly while the trampoline swaps `clustivo.exe` / `Clustivo.app` / `Clustivo.AppImage` with **zero `ERROR_SHARING_VIOLATION`**.
     - `SkipUpdateVersion` and `SetUpdateSettings` persist atomically to `config.toml` and also forward `CoreCommand::SaveConfig` (or notify the daemon) so in-memory config stays synchronized.
   - **Client-Local OS UI Command (`OpenAppLogFile`):** Runs locally in the GUI client process via `clustivo_platform::open_local_file_in_os` so the editor/log viewer launches in the user's active desktop session.
   - **All Other ~115 `CoreCommand`s:** Sent over multiplexed NDJSON `ClientFrame::Execute { request_id, cmd }` with `CancellationToken` forwarding (`ClientFrame::Cancel { request_id }`, `POST_CANCEL_DONE_GRACE = 2 s`).
2. **Idempotent Retry Classifier (`is_idempotent_retryable_command`):**
   - Exhaustive match (no wildcard catch-all!) over `CoreCommand` so every newly added command must be classified:
   - Returns `false` for ANY command where `cmd.is_cluster_mutation() == true`, plus all local-state/file/config mutating commands (`SaveConfig`, `SaveKeymaps`, `SaveAppProject`, `DeleteAppProject`, `SavePortForwardPreset`, `SaveConfigSnapshot`, `SaveUiWorkspaceState`, `ImportCloudCluster`, `ImportWorkspacePreset`, `ApproveAiAction`, `DenyAiAction`, `StartMcpServer`, `StopMcpServer`, `StartPortForward`, `StopPortForward`, `OpenTerminal`, `TerminalInput`, `CloseTerminal`, `StoreNetworkProfileSecret`, `RecordAppErrorLog`, `ClearAppErrorLogs`, `ExportDiagnosticReport`, `HelmAddRepo`, `HelmUpdateRepos`, `ConfigureExternalPrometheus`, `SendAiPrompt`, `StopDaemon`, `RestartDaemon`).
   - Returns `true` strictly for read-only, side-effect-free queries/watches (`ReloadKubeconfigs`, `ConnectCluster`, `ProbeControlPlane`, `EvaluateRbac`, `WatchResourceKind`, `FetchResourceFull`, `DiffResources`, `SweepAllResources`, `RunJsonPathQuery`, `DryRunApplyYaml`, `List*`, `Build*`, `Compute*`, `Inspect*`, `RunSanitizer`, `PollMetrics`, `RunPromQlQuery`, `Fetch*`, `GetDaemonStatus`, `McpServerStatus`, etc.).
3. **Client `shutdown()` vs Daemon Shutdown (Critical Invariant!):**
   - `DaemonCoreBackend::shutdown(&self)` ONLY cancels `self.session.backend_shutdown` to close this client's IPC connection cleanly. It **NEVER** stops the shared daemon! That guarantees CLI `--snapshot`/`--sanitize` finishing `backend.shutdown()` leaves the warm daemon running for the GUI and subsequent CLI runs.
   - Stopping the daemon happens **exclusively** via:
     - `CoreCommand::StopDaemon` / `clustivo daemon stop`,
     - `prepare_daemon_for_self_update()` inside `ApplyStagedUpdate`,
     - `shutdown_daemon_if_idle_on_gui_quit()` when GUI quits AND `daemon_keep_alive_on_close == false` AND daemon is idle (`connected_clients <= 1 && active_port_forwards == 0 && active_ssh_tunnels == 0 && !mcp_running && active_commands == 0`).
4. **Connection Entrypoints:**
   - `connect_or_spawn(config: DaemonClientConfig) -> Result<DaemonCoreBackend, AppError>`: fast-path connect → `DaemonLock::acquire_with_timeout` → TOCTOU double-check → `remove_stale_socket_if_dead` → `spawn_detached_daemon(&startup_exe(), &endpoint, idle_timeout)` → exponential backoff readiness poll (`10, 20, 40, 80, 160, 200 ms` up to `3 s`). Handles build-mismatch reload (gracefully replacing idle older daemon; falling back if newer daemon is running).
   - `connect_gui_or_fallback(no_daemon: bool, read_only_override: bool) -> Result<Arc<dyn CoreBackend>, AppError>`:
     - Checks `no_daemon`, `CLUSTIVO_NO_DAEMON`, `CLUSTIVO_DAEMON_CHILD`, and `AppConfig.daemon_enabled`.
     - If enabled, calls `connect_or_spawn` with `allow_local_fallback = true` (GUI seamlessly degrades to standalone `RealCoreBackend` if IPC bind/spawn fails on a restricted sandbox, logging a structured warning into `app_error_logs`!).
     - Note on `--read-only`: If CLI passed `--read-only`, GUI applies read-only locally on `GuiState` AND passes a per-session read-only guard (or falls back to standalone when `--read-only` differs from daemon config? Better: if `cli.read_only` is passed on a non-read-only daemon, either bypass to standalone local backend so `--read-only` strictly isolates the session without mutating the shared daemon's `global_read_only`!). Documented explicitly in §4.6.
   - `connect_cli_or_fallback(no_daemon: bool, custom_kubeconfig: bool) -> Result<Arc<dyn CoreBackend>, AppError>`:
     - When `no_daemon || custom_kubeconfig || CLUSTIVO_NO_DAEMON || CLUSTIVO_DAEMON_CHILD`: immediately returns local `RealCoreBackend`.
     - Otherwise tries `connect_existing(&endpoint, ClientKind::Cli)` (500 ms bounded timeout): if a warm daemon is already running and matches `build_id()`, reuses it directly! If no daemon is running, falls back immediately to local `RealCoreBackend` without auto-spawning a lingering background process during one-shot CI `--snapshot`/`--sanitize` jobs.
5. **GUI Quit Teardown Helper (`shutdown_daemon_if_idle_on_gui_quit`):**
   ```rust
   #[derive(Clone, Copy, Debug, PartialEq, Eq)]
   pub enum GuiDaemonQuitAction {
       ShutdownAndWait,
       KeepRunningPolicyEnabled,
       KeepRunningOtherClients,
       KeepRunningActivePortForwards,
       KeepRunningActiveSshTunnels,
       KeepRunningMcpServer,
       KeepRunningActiveCommands,
       KeepRunningStatusUnavailable,
   }

   #[must_use]
   pub fn evaluate_gui_daemon_quit_policy(
       keep_alive_on_gui_close: bool,
       status: &DaemonStatusInfo,
   ) -> GuiDaemonQuitAction {
       if keep_alive_on_gui_close || status.keep_alive_on_gui_close {
           return GuiDaemonQuitAction::KeepRunningPolicyEnabled;
       }
       if status.connected_clients > 1 {
           return GuiDaemonQuitAction::KeepRunningOtherClients;
       }
       if status.active_port_forwards > 0 {
           return GuiDaemonQuitAction::KeepRunningActivePortForwards;
       }
       if status.active_ssh_tunnels > 0 {
           return GuiDaemonQuitAction::KeepRunningActiveSshTunnels;
       }
       if status.mcp_running {
           return GuiDaemonQuitAction::KeepRunningMcpServer;
       }
       if status.active_commands > 0 {
           return GuiDaemonQuitAction::KeepRunningActiveCommands;
       }
       GuiDaemonQuitAction::ShutdownAndWait
   }
   ```
   `shutdown_daemon_if_idle_on_gui_quit(ctrl, keep_alive_on_gui_close, wait_timeout)` queries `daemon_status()` (200 ms timeout), evaluates the pure policy function above, and only when `ShutdownAndWait` sends `request_shutdown(true, false)` (250 ms timeout) and awaits `ensure_daemon_pid_stopped` (up to `wait_timeout`, default `1.5 s`).

---

### 4.5 Layer 2.5: `clustivo-i18n`

Add strongly-typed `MsgKey` entries to [crates/clustivo-i18n/src/tables.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-i18n/src/tables.rs) preserving **100% EN + VI key & placeholder parity**:

| `MsgKey` Variant | Dot Key | English (`en`) | Vietnamese (`vi`) |
| :--- | :--- | :--- | :--- |
| `DaemonCardTitle` | `daemon.card_title` | `Background Daemon` | `Dịch Vụ Nền (Daemon)` |
| `DaemonCardSubtitle` | `daemon.card_subtitle` | `Shares warm cluster caches, port-forwards, SSH tunnels, and local MCP across GUI & CLI` | `Chia sẻ bộ nhớ đệm cụm, chuyển tiếp cổng, hầm SSH và MCP cục bộ giữa GUI & CLI` |
| `DaemonStatusRunning` | `daemon.status.running` | `Running` | `Đang chạy` |
| `DaemonStatusStopped` | `daemon.status.stopped` | `Stopped` | `Đã dừng` |
| `DaemonStatusStandalone` | `daemon.status.standalone` | `Standalone` | `Độc lập` |
| `DaemonStatusBarRunning` | `daemon.status_bar.running` | `Daemon` | `Daemon` |
| `DaemonStatusBarStandalone` | `daemon.status_bar.standalone` | `Standalone` | `Độc lập` |
| `DaemonEnableToggle` | `daemon.enable_toggle` | `Enable background daemon` | `Bật dịch vụ nền (Daemon)` |
| `DaemonKeepAliveToggle` | `daemon.keep_alive_toggle` | `Keep running when window closes` | `Giữ chạy nền khi đóng cửa sổ` |
| `DaemonFieldPid` | `daemon.field.pid` | `PID` | `PID` |
| `DaemonFieldUptime` | `daemon.field.uptime` | `Uptime` | `Thời gian hoạt động` |
| `DaemonFieldEndpoint` | `daemon.field.endpoint` | `Endpoint` | `Điểm kết nối` |
| `DaemonFieldClients` | `daemon.field.clients` | `Clients` | `Kết nối` |
| `DaemonFieldClusters` | `daemon.field.clusters` | `Clusters` | `Cụm` |
| `DaemonFieldPortForwards` | `daemon.field.port_forwards` | `Port Forwards` | `Chuyển tiếp cổng` |
| `DaemonFieldSshTunnels` | `daemon.field.ssh_tunnels` | `SSH Tunnels` | `Hầm SSH` |
| `DaemonFieldMcp` | `daemon.field.mcp` | `Local MCP` | `MCP Cục Bộ` |
| `DaemonBtnStart` | `daemon.btn.start` | `Start Daemon` | `Khởi Động` |
| `DaemonBtnRestart` | `daemon.btn.restart` | `Restart` | `Khởi Động Lại` |
| `DaemonBtnStop` | `daemon.btn.stop` | `Stop` | `Dừng` |
| `DaemonBtnRefresh` | `daemon.btn.refresh` | `Refresh` | `Làm mới` |
| `DaemonToastStarted` | `daemon.toast.started` | `Background daemon running (PID {pid})` | `Dịch vụ nền đang chạy (PID {pid})` |
| `DaemonToastStopped` | `daemon.toast.stopped` | `Background daemon stopped` | `Đã dừng dịch vụ nền` |
| `DaemonToastRestarted` | `daemon.toast.restarted` | `Background daemon restarted (PID {pid})` | `Đã khởi động lại dịch vụ nền (PID {pid})` |

---

### 4.6 Layer 3: `clustivo-gui`

#### CLI Entrypoints (`crates/clustivo-gui/src/cli.rs` & `src/main.rs`)

Extend `CliArgs` (compiling identically in both default `rune-ui` and `--no-default-features` builds!):

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonSubcommand {
    Status,
    Stop,
    Restart,
}

// Added fields on CliArgs:
pub run_daemon: bool,                     // `--daemon`
pub daemon_socket: Option<PathBuf>,       // `--daemon-socket <PATH>`
pub daemon_idle_timeout: Option<u64>,     // `--idle-timeout <SECS>` (optional for `--daemon`)
pub no_daemon: bool,                      // `--no-daemon`
pub daemon_subcommand: Option<DaemonSubcommand>, // `clustivo daemon status|stop|restart`
pub force: bool,                          // `--force` (for `daemon stop` / `daemon restart`)
pub json_output: bool,                    // `--json` (for `daemon status`)
```

**Exact CLI Grammar & Behavior:**
1. **`clustivo --daemon [--daemon-socket <PATH>] [--idle-timeout <SECS>]`:**
   - Handled inside `handle_early_cli_modes(&cli)` in `main.rs` **before** `rune::single_instance`, GPU/wgpu setup, or AppKit initialization.
   - Calls `init_startup_exe()`, `init_process_session("daemon")`, opens rotating `clustivo.log` + `install_diagnostic_panic_hook()`.
   - Resolves `DaemonEndpoint` (applying `--daemon-socket` override if passed), constructs `Arc<RealCoreBackend>` (`.with_daemon_mode(true)`), writes `PidFileGuard`, binds `DaemonServer::bind()`, and runs `server.serve().await` on a multi-threaded Tokio runtime.
   - Exits `0` on graceful shutdown / idle timeout, `1` on fatal bind error. Works identically under `--no-default-features`!
2. **`clustivo daemon status | stop | restart [--force] [--json] [--daemon-socket <PATH>]`:**
   - Parsed when the first positional token is `"daemon"` followed by `"status"`, `"stop"`, or `"restart"`.
   - `daemon status`: Connects via `connect_existing` (no auto-spawn). Prints human-readable table or `--json` `DaemonStatusInfo`. Exits `0` if running, `3` if stopped (or `0` with `{"running":false}` under `--json`).
   - `daemon stop [--force]`: Calls `prepare_daemon_for_self_update(&endpoint, cli.force)` (clean graceful stop, or force-stop with `--force`). Prints PID and exits `0`.
   - `daemon restart [--force]`: Stops existing daemon if running, waits for PID exit, spawns fresh daemon via `connect_or_spawn`, prints new PID & endpoint.
3. **`clustivo --no-daemon`:**
   - Explicitly opts out of daemon auto-connect/auto-spawn for both GUI launch and headless CLI commands.
4. **Headless `--snapshot` / `--sanitize` Warm Daemon Reuse:**
   - In `build_headless_backend(cli)`:
     - Uses local `MockCoreBackend` when `cli.demo || (cli.kubeconfig.is_none() && !has_available_kubeconfig(None))`.
     - Uses local `RealCoreBackend` when `cli.kubeconfig.is_some() || cli.no_daemon || cli.read_only` (preserving strict `--kubeconfig` / `--read-only` isolation!).
     - Otherwise uses `connect_cli_or_fallback(false, false)` — seamlessly reusing the warm running daemon's authenticated `ClusterPool` & caches when available, and falling back to local `RealCoreBackend` when no daemon is running.
     - `execute_headless_cli` calls `backend.shutdown()` at exit, which on `DaemonCoreBackend` closes only the CLI's IPC stream without stopping the daemon!

#### Desktop GUI Integration (`main.rs`, `state.rs`, `host.rs`, `shell.rs`, `views/settings.rs`)

1. **`main.rs` Startup Choreography:**
   - Call `clustivo_core::daemon::init_startup_exe()` immediately after `configure_platform_startup_env()`.
   - After `acquire_single_instance_with_retry`:
     - When `!use_demo && !cli.no_daemon && cli.kubeconfig.is_none() && !cli.read_only`: call `rt.block_on(connect_gui_or_fallback(false))`.
     - Otherwise initialize `MockCoreBackend` or local `RealCoreBackend` with session overrides as before.
   - Seed `initial_gui.daemon_status` from initial backend mode (`Standalone` vs connected daemon welcome snapshot) and dispatch `CoreCommand::GetDaemonStatus` during `spawn_initial_hydration()` plus subscribe to `DaemonTopic::ALL` push events!
2. **`state.rs` & `host.rs` State & Lifecycle Wiring:**
   - Add to `GuiState`:
     - `pub daemon_status: Option<DaemonStatusInfo>`
     - `pub daemon_busy: bool` (disables Start/Restart/Stop buttons while an action is in-flight)
   - Add `TaskSlot::DaemonControl` and `GuiAction` variants:
     - `RefreshDaemonStatus`, `ToggleDaemonEnabled`, `ToggleDaemonKeepAlive`, `StartOrRestartDaemon`, `StopDaemon`, `OpenDaemonSettings` (switches to `ActiveView::Settings` + `SettingsSubTab::General`).
   - Apply `CoreEvent::DaemonStatusUpdated(info)` onto `gui.daemon_status`, clearing `gui.daemon_busy` and bumping revision.
   - **Pub/Sub Bridge Task in `GuiTaskManager`:** When `backend.daemon_control()` returns `Some(ctrl)`, spawn a dedicated `TaskSlot::DaemonPushListener` subscribing to `[DaemonStatus, ClusterState, CatalogUpdated, PortForwardStatus, McpStatus]` so live daemon port-forwards, cluster states, MCP status, and daemon counters stay instantaneously synchronized across GUI windows/reopens (using the existing 60 ms batcher + `update_if` so idle CPU stays `<1%`!).
   - **`ApplyStagedUpdate` Hook:** Because `DaemonCoreBackend::execute(CoreCommand::ApplyStagedUpdate, ...)` runs `prepare_daemon_for_self_update()` + `ensure_daemon_pid_stopped()` BEFORE spawning the trampoline, `GuiAction::ApplyStagedUpdate` in `host.rs` automatically stops the daemon cleanly and incorporates daemon `active_port_forwards` / `active_ssh_tunnels` / `active_terminals` into `active_k8s_sessions_warning()`!
   - **GUI Quit Hook (`RuneAppState::shutdown_blocking` in `host.rs`):**
     - Remember `on_close_request` with `tray_enabled && !quitting_for_update` returns `CloseResponse::Defer` (minimize to tray) and does **NOT** call `shutdown_blocking()`.
     - On real quit (`on_quit` → `shutdown_blocking()`):
       - Cancel all GUI tasks (`self.tasks.cancel_all()`).
       - If `!self.gui.quitting_for_update` and `let Some(ctrl) = backend.daemon_control()`: run `shutdown_daemon_if_idle_on_gui_quit(ctrl, self.gui.config.daemon_keep_alive_on_close, Duration::from_millis(1500))`.
       - Await bounded `backend.shutdown()` (which closes the IPC client handle if daemon mode, or performs full local cleanup if standalone).
3. **Status Bar Daemon Indicator (`crates/clustivo-gui/src/shell.rs`):**
   - In `render_status_bar`, add a compact clickable pill/button right next to `mode_tag` (`key("status-daemon-btn")`):
     - Shows `● Daemon` (green dot when `daemon_status.running == true`) or `○ Standalone` (muted when standalone / `--no-daemon` / `--demo`).
     - Tooltip / accessible label summarizes PID, connected clusters, and active port-forwards.
     - Styled with `.truncate().shrink().min_w(0.0).max_w(130.0)` so `960x620` narrow viewports and macOS SF Pro / Windows Segoe UI metrics never clip or overflow!
     - Clicking dispatches `GuiAction::OpenDaemonSettings` (jumps directly to Settings → General → Background Daemon card).
4. **Settings → General "Background Daemon" Control Card (`crates/clustivo-gui/src/views/settings.rs`):**
   - Rendered directly inside `render_general(ctx)` below the existing Appearance/Behavior card (`key("settings-daemon-card")`):
     - **Header Row (`.flex_wrap().shrink().min_w(0.0)`):** Title (`daemon.card_title`) + live status pill (`Running` green / `Stopped` amber / `Standalone` neutral) + subtitle (`.wrap().w_full().min_w(0.0)`).
     - **Live Metrics Chip Grid (`.flex_wrap().shrink().min_w(0.0)`):** Compact `chip_pill`s showing:
       - `PID: <pid>` · `Uptime: <format_age>` · `Clients: <n>` · `Clusters: <n>` · `Port Forwards: <n>` · `SSH Tunnels: <n>` · `Local MCP: On/Off`
       - Wrapped monospace `Endpoint` line (`.wrap().w_full().min_w(0.0)`).
     - **Toggle Rows:**
       - `Switch` for `daemon_enabled` (`daemon.enable_toggle`) → `GuiAction::ToggleDaemonEnabled` (persists via `SaveConfig`).
       - `Switch` for `daemon_keep_alive_on_close` (`daemon.keep_alive_toggle`) → `GuiAction::ToggleDaemonKeepAlive` (persists via `SaveConfig`, dynamically updating the running daemon!).
     - **Action Button Row (`.flex_wrap().shrink().min_w(0.0)`):**
       - `Start Daemon` (when stopped) or `Restart` (when running) (`key("settings-daemon-restart-btn")`, `ButtonVariant::Submit`)
       - `Stop` (`key("settings-daemon-stop-btn")`, `ButtonVariant::Outline`, enabled when `running == true`)
       - `Refresh` (`key("settings-daemon-refresh-btn")`, `ButtonVariant::Ghost`)

---

## Part 5 — Comprehensive Test & Cross-Platform Verification Plan

All tests strictly obey Clustivo's engineering contract: **zero bare `std::thread::sleep` for readiness ordering** (synchronize via channels, `Notify`, or bounded async timeouts), **zero raw `Path::display()` interpolation in JSON/TOML strings**, **zero Windows/macOS clippy warnings**, and **sharded GUI layout audits finishing well under `30 s`**.

### 5.1 Unit & Integration Test Matrix

| Layer / Crate | Test Suite / Cases | Platforms | What It Verifies |
| :--- | :--- | :---: | :--- |
| **L0 `clustivo-types`** | `daemon_status_and_commands_round_trip` | All | `DaemonStatusInfo` JSON round-trip; `GetDaemonStatus` / `StopDaemon` / `RestartDaemon` return `is_cluster_mutation() == false` & `target_cluster_id() == None`; legacy `AppConfig` JSON without `daemon_*` keys defaults both to `true`; `DaemonStatusUpdated` Debug & serde round-trip |
| **L0.5 `clustivo-platform`** | `unix_socket_dir_hardening_and_symlink_refusal` | Unix | `ensure_secure_socket_dir` enforces `0o700`, refuses symlinks and `0o755` / `0o777` dirs; `MAX_UNIX_SOCKET_PATH_BYTES <= 100` fallback; `CLUSTIVO_HOME` sandbox hash prevents collisions |
| **L0.5 `clustivo-platform`** | `unix_peer_uid_auth_and_inode_safe_cleanup` | Unix | `SO_PEERCRED` (Linux) / `getpeereid` (macOS) succeeds for same UID; `(st_dev, st_ino)` prevents stale listener drop from deleting a replacement listener's socket; stale dead socket removed on rebind; `DaemonLock` exclusive `flock` contention & `O_NOFOLLOW` symlink refusal |
| **L0.5 `clustivo-platform`** | `unix_detached_spawn_reaps_zombie` | Linux/macOS | Detached spawn runs with `setsid` + null stdio; short-lived child reaped with zero `<defunct>` zombie; `is_process_alive` transitions `true -> false` |
| **L0.5 `clustivo-platform`** | `windows_named_pipe_acl_roundtrip_and_lock` | Windows | Owner-only SDDL creation + `PIPE_REJECT_REMOTE_CLIENTS` + `verify_pipe_owner` round-trip; `LockFileEx` contention returns `Ok(None)`; `StdioInheritGuard` prevents pipe hang on `Command::output()`; `is_process_alive` detects live & exited child via `OpenProcess`/`WaitForSingleObject`/`STILL_ACTIVE` |
| **L2 `clustivo-core`** | `protocol_frame_limits_and_secret_safe_parse_errors` | All | Oversized `> 16 MiB` frames rejected before buffering; `FrameWriteError::RejectedBeforeWrite` isolates oversized response per-`request_id` without dropping sibling streams; malformed `SecretRevealed` / `PatchSecretData` frames NEVER leak K8s secrets into error text |
| **L2 `clustivo-core`** | `daemon_concurrent_clients_cancel_and_panic_isolation` | All | 4 concurrent clients execute multiplexed `CoreCommand`s + `WatchResourceKind` simultaneously; `ClientFrame::Cancel` cancels ONLY target `request_id` on daemon; simulated command panic emits `CommandDone { ok: false }` while keeping daemon & other clients healthy |
| **L2 `clustivo-core`** | `daemon_port_forward_and_cluster_persist_across_reconnect` | All | Client 1 connects to `fakekube` cluster & starts a `PortForward` → Client 1 disconnects → `PortForward` remains actively forwarding TCP traffic → Client 2 connects & receives retained `PortForwardSnapshot` + warm `connected_clusters == 1` via Pub/Sub → `StopPortForward` tears it down cleanly |
| **L2 `clustivo-core`** | `daemon_client_reconnect_and_mutation_no_duplicate_retry` | All | Idempotent read retries once across restart; dispatched `ScaleWorkload` / `DeleteResource` NEVER auto-retries after mid-flight disconnect; flap circuit breaker opens after threshold; `POST_CANCEL_DONE_GRACE` unblocks cancelled client against wedged server |
| **L2 `clustivo-core`** | `daemon_prepare_for_self_update_stops_pid_cleanly` | All | Spawns real test daemon listener / child, runs `prepare_daemon_for_self_update` + `ensure_daemon_pid_stopped`, asserts socket closed AND `!is_process_alive(pid)` before simulated binary rename (critical Windows `ERROR_SHARING_VIOLATION` regression guard!) |
| **L2 `clustivo-core`** | `daemon_no_daemon_env_and_quit_policy_matrix` | All | `CLUSTIVO_NO_DAEMON=1` and `daemon_enabled=false` fall back to standalone; `evaluate_gui_daemon_quit_policy` covers all 8 policy branches (keep-alive on, other clients, active PF, active SSH tunnel, active MCP, active commands, idle shutdown) |
| **L2.5 `clustivo-i18n`** | Existing parity test (`tables.rs`) | All | Automatically verifies 100% EN/VI key parity & `{pid}` placeholder parity for all 24 new `daemon.*` keys |
| **L3 `clustivo-gui`** | `cli_daemon_flags_and_subcommands` (default + `--no-default-features`) | All | Parses `--daemon`, `--daemon-socket`, `--idle-timeout`, `--no-daemon`, `daemon status|stop|restart --force --json`; verifies `--snapshot`/`--sanitize` bypass rules for custom `--kubeconfig`, `--demo`, `--no-daemon` |
| **L3 `clustivo-gui`** | `gui_daemon_status_bar_and_settings_card_audit` (sharded `<10 s`) | All (`rune-ui`) | Headless `rune::Runtime` layout audit at `1280x800` and `960x620` (both EN and VI, all 4 themes) verifying `status-daemon-btn` and `settings-daemon-card` render with zero text/chip overflow and zero clipping |

### 5.2 Mandatory Verification Gates (`AGENTS.md`)

Every implementation wave must pass all five workspace gates before merge:

```bash
mise exec -- cargo fmt --all -- --check
mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
```

Plus cross-platform CI matrix verification on `ubuntu-latest`, `macos-latest`, and `windows-latest` ensuring zero `#[cfg(windows)]` / `#[cfg(target_os = "macos")]` dead-code or unused-import clippy warnings.

---

## Part 6 — Parallel Non-Overlapping Implementation Waves

Structured so multiple coding agents can execute in parallel with **zero overlapping file edits**:

| Wave | Track / Agent Ownership | Strictly Owned Files | Dependencies | Done Gate |
| :---: | :--- | :--- | :---: | :--- |
| **Wave 1** | **Track A: L0 Types & L2.5 i18n** | `crates/clustivo-types/src/{daemon.rs,command.rs,config.rs,error.rs,lib.rs}`<br>`crates/clustivo-i18n/src/tables.rs` | None | `cargo nextest run -p clustivo-types -p clustivo-i18n` green; 100% EN/VI parity |
| **Wave 1** | **Track B: L1 Pool Helper** | `crates/clustivo-k8s/src/pool.rs` (only `active_ssh_tunnel_count`) | None | `cargo nextest run -p clustivo-k8s` green |
| **Wave 2** | **Track C: L0.5 Cross-Platform Transport** | `crates/clustivo-platform/Cargo.toml`<br>`crates/clustivo-platform/src/{paths.rs,daemon_transport.rs,lib.rs}` | Wave 1 (Track A) | Unix socket `0o700`+`peer_cred`+`flock` tests green; Windows Named Pipe SDDL + PID checks compile cleanly with `-D warnings` |
| **Wave 3** | **Track D: L2 Core Daemon Engine** | `crates/clustivo-core/Cargo.toml`<br>`crates/clustivo-core/build.rs`<br>`crates/clustivo-core/src/daemon/{mod,protocol,pubsub,server,client}.rs`<br>`crates/clustivo-core/src/{lib.rs,real.rs,mock.rs}`<br>`crates/clustivo-core/tests/daemon_integration.rs` | Wave 1 + Wave 2 | Full multi-client IPC, cancel, panic isolation, Port-Forward persistence, `prepare_daemon_for_self_update`, and fallback tests green |
| **Wave 4** | **Track E: L3 CLI & Entrypoints** | `crates/clustivo-gui/src/{cli.rs,main.rs}`<br>`crates/clustivo-gui/tests/round4_state_cli.rs` | Wave 3 | `clustivo --daemon`, `daemon status|stop|restart`, `--no-daemon`, and warm `--snapshot`/`--sanitize` pass under default & `--no-default-features` |
| **Wave 4** | **Track F: L3 GUI State, Host, Status Bar & Settings UI** | `crates/clustivo-gui/src/{state.rs,host.rs,task_manager.rs,shell.rs,views/settings.rs}`<br>`crates/clustivo-gui/tests/visual_layout_audit.rs` | Wave 3 | Status bar indicator + Settings → General card render cleanly at `960x620` & `1280x800` in EN + VI; `ApplyStagedUpdate` & quit policy hooks verified |
| **Wave 5** | **Track G: Docs & Full-Workspace CI Gate** | `docs/FEATURES.md` (append Pillar `F-19`), `docs/ARCHITECTURE.md` | Wave 4 | All 5 `AGENTS.md` verification gates + `typos` exit `0` |

> **Parallelism Note:** Within Wave 1, Track A and Track B run concurrently with zero file overlap. Within Wave 4, Track E (`cli.rs`, `main.rs`) and Track F (`state.rs`, `host.rs`, `task_manager.rs`, `shell.rs`, `views/settings.rs`) are strictly disjoint and run concurrently once Wave 3 lands!

---

## Part 7 — Pillar `F-19` Specification Draft for `docs/FEATURES.md`

Ready to append as Section `3.19` in [docs/FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md):

```markdown
### 3.19 Cross-Platform User-Space Daemon

Modeled on Broomie's hardened, zero-telemetry User-Space Daemon architecture (see [research-broomie-daemon.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-daemon.md)): single-binary (`clustivo --daemon`) local IPC daemon preserving warm Kubernetes sessions, port-forwards, SSH bastion tunnels, and the local MCP server across GUI closes and CLI invocations with zero root services and zero new external crates.

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-19.1` | **Hardened Cross-Platform Local IPC Transport (`AF_UNIX` & Windows Named Pipes)** | M1 | P0 | Isolates all OS transport FFI in `clustivo-platform::daemon_transport` with zero new crates. Unix enforces `sun_path <= 100` bytes (with `CLUSTIVO_HOME` sandbox hashing), `0o700` socket directory, `0o600` socket file, symlink refusal (`O_NOFOLLOW`), mutual peer UID verification (`SO_PEERCRED` on Linux / `getpeereid` on macOS), `(st_dev, st_ino)` inode-safe cleanup, exclusive `flock` spawn serialization, and `setsid` + zombie-reaper detached launch. Windows uses `\\.\pipe\clustivo-daemon-<user-hash>` with owner-only SDDL (`O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{ME|HI})`), `PIPE_REJECT_REMOTE_CLIENTS`, client-side `GetSecurityInfo` owner verification, cancel-safe pipe rotation, `LockFileEx`, `StdioInheritGuard`, and `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`. |
| `F-19.2` | **Versioned 16 MiB NDJSON Protocol, Pub/Sub Fan-Out & Per-Request Cancellation** | M1 | P0 | Multiplexes concurrent GUI and CLI clients over versioned NDJSON (`DAEMON_PROTOCOL_VERSION = 1`, `MAX_DAEMON_FRAME_BYTES = 16 MiB`) with pre-buffering length checks, pre-write per-request oversized-frame isolation (`FrameWriteError::RejectedBeforeWrite`), Kubernetes secret-redacted parse error envelopes, two-tier panic isolation (`AbortHandleOnDrop`), per-request `CancellationToken` forwarding (`ClientFrame::Cancel`), and a bounded drop-oldest `DaemonEventBus` replaying retained snapshots (`DaemonStatus`, `ClusterState`, `CatalogUpdated`, `PortForwardStatus`, `McpStatus`) to reconnecting clients. |
| `F-19.3` | **Shared Warm `RealCoreBackend`, Persistent Port-Forwards, SSH Tunnels & Single-Writer SQLite** | M1 | P0 | Hosts ONE shared `Arc<RealCoreBackend>` inside `DaemonServer`, keeping `ClusterPool` connections, `DiscoveryCache`, `RbacEvaluator`, warm `ClusterSnapshot` caches, active daemon-owned Port-Forwards, managed SSH bastion tunnels, opt-in localhost MCP (`127.0.0.1`), and single-writer SQLite WAL (`clustivo.db` / `app_error_logs`) alive across GUI close/reopen (`daemon_keep_alive_on_close = true` default) while cleanly cancelling client-scoped watches, log streams, and terminals (including ephemeral debug pods) on client disconnect. |
| `F-19.4` | **Transparent `DaemonCoreBackend`, Resilient Recovery & Windows-Safe Self-Update Coordination** | M1 | P0 | Implements `CoreBackend` transparently via `DaemonCoreBackend` with single-flight `watch`-coalesced reconnect, exponential backoff (`250 ms`–`15 s`), flap circuit breaker (`5` in `15 s`), exhaustive `is_idempotent_retryable_command` (never auto-retrying dispatched mutations), `2 s` cancel grace timeout, and transparent standalone fallback (`CLUSTIVO_NO_DAEMON=1`, `--no-daemon`, `daemon_enabled=false`). Routes `F-17` updater commands client-side and executes `prepare_daemon_for_self_update()` + `ensure_daemon_pid_stopped()` (`OpenProcess`/`WaitForSingleObject` on Windows, `kill(pid, 0)` on Unix) before spawning the staged-update trampoline so Windows binary/MSI swaps never hit `ERROR_SHARING_VIOLATION`. |
| `F-19.5` | **Single-Binary CLI Entrypoints & Warm Headless Companion Reuse** | M1 | P0 | Exposes `clustivo --daemon [--daemon-socket <PATH>] [--idle-timeout <SECS>]`, `clustivo --no-daemon`, and `clustivo daemon status|stop|restart [--force] [--json]` directly in the single `clustivo` binary (running before `rune::single_instance` or GPU/AppKit initialization, compiling in both default `rune-ui` and `--no-default-features` builds with zero `dist-workspace.toml` / installer changes). Headless `--snapshot` and `--sanitize` automatically reuse a warm running daemon for the default kubeconfig and bypass cleanly when `--kubeconfig`, `--demo`, `--no-daemon`, or `--read-only` is passed. |
| `F-19.6` | **Desktop Daemon Status Indicator, Background Daemon Settings Card & Quit Policy** | M1 | P0 | Displays a compact clickable **Daemon / Standalone** status indicator in the bottom status bar and a full **Background Daemon** control card in Settings → General (live status pill, PID, uptime, endpoint, connected clients, connected clusters, active port-forwards, active SSH tunnels, MCP status, `Enable background daemon` & `Keep running when window closes` toggles, and Start/Restart/Stop/Refresh controls—all non-cluster-mutating under Read-Only locks, narrow-pane `960x620` compliant, and 100% EN + VI localized). Honors `shutdown_daemon_if_idle_on_gui_quit()` when `daemon_keep_alive_on_close = false`. |
```

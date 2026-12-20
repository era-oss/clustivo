# Adversarial Delta Code Review — F-18, F-19, F-20, F-23 & Deep-Audit Fixes

- **Commit Reviewed:** `0761008` (delta `67eb719..0761008` — 180 files changed in `crates/`, +96,642 / -3,243 lines)
- **Scope:** Read-only adversarial review across all 9 workspace crates covering:
  - `F-18` Application Error Logs & Diagnostics (`ScrubbingLogWriter`, SQLite v3, panic hook, Detail Modal)
  - `F-19` Cross-Platform User-Space Daemon (Unix `0o700`/`peer_cred`, Windows SDDL ACL, NDJSON IPC, `DaemonTopicSet(u16)` pub/sub, keep-alive & self-update teardown)
  - `F-20.1`–`F-20.8` Global P0 features (YAML blame, 25-kind orphan sweeper & `0o600` backups, PolicyReports, Attack Paths, `pods/resize`, Startup Waterfall, Incidents, PVC Disk Usage, Workspaces, Global Search, Break-Glass Unlock)
  - `F-23.1`–`F-23.10` Expansion Suite (Encrypted Team Sync, Self-Hosted Web Server, Hubble L7 Flows, Optimization Planner & GitOps Draft PR, Local Clusters, Traffic Intercept, Pipelines/IDP, Runtime Security / Falco Webhook, Federation, Template Preview & WASM Extension Registry)
  - Combined `~/.kube/` folder scan + `$KUBECONFIG` discovery & live watch, plus all 161 Deep-Audit fixes.
- **Methodology:** Strictly read-only static inspection via `read_file`, `rg`, and `git diff` (zero code edits, zero `cargo` contention with `v2-verifier`), cross-referenced against the `v2-verifier` test run (`#273`).

---

## Executive Summary

| Severity | Count | Finding IDs |
|---|---:|---|
| **CRITICAL** | **6** | `DR-01` – `DR-06` |
| **HIGH** | **15** | `DR-07` – `DR-21` |
| **MEDIUM** | **18** | `DR-22` – `DR-39` |
| **LOW** | **11** | `DR-40` – `DR-50` |
| **Total** | **50** | Across all 6 adversarial lenses |

### Breakdown by Adversarial Lens

| Lens | CRITICAL | HIGH | MEDIUM | LOW | Total |
|---|---:|---:|---:|---:|---:|
| 1. Security & Zero-Bypass (`SafetyGuard`, Auth, Secrets, Injection) | 2 | 6 | 9 | 4 | 21 |
| 2. Cross-Platform CI (`#[cfg]`, `windows-sys`, Path/Shell) | 2 | 1 | 0 | 1 | 4 |
| 3. Concurrency, Resource Bounds & Panic Safety | 1 | 1 | 3 | 1 | 6 |
| 4. Live-Cluster K8s & Daemon Correctness | 1 | 3 | 4 | 3 | 11 |
| 5. Headless `--no-default-features` & GUI `960x620` / i18n Parity | 0 | 4 | 2 | 2 | 8 |

### Verified Strong Controls (No Defect Found)
- **Strict 9-crate acyclic DAG (`AGENTS.md`):** Verified across all 9 `Cargo.toml` files; `clustivo-types` stays pure DTOs, `clustivo-analysis` stays 100% pure in-memory (zero `tokio`/I/O), Layer 1 crates have zero cross-dependencies, `clustivo-core` has zero UI/i18n deps, `clustivo-i18n` depends solely on `clustivo-types`, and `clustivo-gui` is the sole binary crate activating `k8s-openapi/v1_34` and installing `rustls::crypto::aws_lc_rs::default_provider()`.
- **Zero new external crates:** `Cargo.lock` added zero new third-party dependencies since `67eb719`.
- **Zero non-test `.unwrap()` / `.expect()` calls** across all `crates/*/src/**/*.rs` production modules (only `#[cfg(test)]` modules including `fakekube_tests.rs`).
- **Zero `CREATE_NO_WINDOW` bypasses:** Every production child process (`git`, `gh`, `glab`, `hubble`, `k3d`, `kind`, `minikube`, `vcluster`, `telepresence`, `kubectl-sniff`, `helm`, `kubectl`, cloud CLIs, daemon spawner, trampoline) routes through `command_no_window`, `std_command_no_window`, or `CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`.
- **`windows-sys 0.101.0` FFI & feature parity:** All Win32 symbols, struct layouts, and `Cargo.toml` feature flags in `daemon_transport.rs`, `os_utils.rs`, and `trampoline.rs` match `windows-sys 0.101.0`.
- **Zero `std::thread::sleep` in tests** and **zero raw `Path::display()` interpolations into JSON/TOML strings in tests**.
- **Core security invariants verified intact:**
  - `BreakGlassStore` (`safety.rs:300-355, 384-396, 583-615`) **never** bypasses `global_read_only` or Production typed confirmation gates.
  - `LocalMcpServer` (`mcp.rs:515-565, 1020-1055`) rejects raw non-HTTP TCP streams fail-closed with `400 Bad Request` and defaults `allow_cluster_scoped = false`.
  - `sync_crypto.rs` implements RFC-verified PBKDF2-HMAC-SHA256 (`>= 100_000` floor), HKDF-SHA256 subkey separation, ChaCha20, fresh CSPRNG salt/nonce per seal, and constant-time MAC-before-decrypt with AAD binding.
  - `gitops_pr.rs:39-62` strictly refuses protected branches (`main`, `master`, `production`, `prod`, `HEAD`, `refs/heads/*`, `refs/remotes/*`, `refs/tags/*`).
  - `backup.rs` enforces `0o700` dir, `0o600` + `O_NOFOLLOW` + `create_new(true)` + `sync_all()`, traversal sanitization, and symlink-safe retention pruning.
  - `daemon_transport.rs` enforces Unix `0o700` dir / `0o600` socket / `peer_cred` UID verification, inode-safe cleanup, and Windows `O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{ME|HI})` SDDL + `reject_remote_clients(true)` + `first_pipe_instance(true)` + `GetSecurityInfo` owner verification.
  - `daemon/protocol.rs` enforces `MAX_DAEMON_FRAME_BYTES` (16 MiB) before buffering and scrubs quoted/backtick secret values from NDJSON parse errors.
  - `pods/resize` dry-run and `422` preservation (`mutations.rs:949-1055`, `real_ops.rs:3651-3672`), `events.k8s.io/v1` `regarding` support, and `wgpolicyk8s.io/v1beta1` fallback (`webhooks.rs:215-272`) verified correct.
  - `clustivo-i18n/src/tables.rs` maintains 100% EN/VI key parity (806/806 keys, zero duplicate keys, zero placeholder mismatches).
  - Headless `--no-default-features` cleanly compiles `--daemon`, `daemon status|stop|restart`, `--web-server`, and headless CLI subcommands (apart from Windows `cli.rs:890`, `DR-03`).

---

## CRITICAL Findings (`DR-01` – `DR-06`)

### DR-01 — Cross-cluster `SafetyGuard` bypass in `DeleteOrphanedResources` (actively triggered via GUI cluster switch)
- **Severity:** `CRITICAL` | **Lens:** Security & Zero-Bypass + GUI
- **Location:** `crates/clustivo-core/src/real_ops.rs:3447-3526`, `crates/clustivo-gui/src/state.rs:4520-4536`, `crates/clustivo-gui/src/host.rs:6161-6179`, `crates/clustivo-gui/src/views/orphans.rs:88, 212-235`
- **Root Cause:** `SafetyGuard::check_command_inner` validates `CoreCommand::DeleteOrphanedResources { cluster_id, keys, confirmation_name }` strictly against the top-level `cluster_id`, whereas `handle_delete_orphaned_resources` never verifies `key.cluster_id == *cluster_id` before calling `self.pool.fetch_resource_yaml(key, true)` and `self.pool.delete_resource(key, false)`, both of which route directly by `key.cluster_id` (`mock_ops.rs:2691, 2725` already enforces this check, but `real_ops.rs` omits it). In the GUI, `GuiState::select_cluster_local` (`state.rs:4527-4534`) does not clear `orphan_selected_keys` when switching clusters: selecting orphans in a read-only Production cluster and switching to a writable dev cluster enables `DeleteSelectedOrphans` without confirmation and deletes live Production resources via `cluster_id = dev`.
- **Concrete Fix:** Reject `DeleteOrphanedResources` in `handle_delete_orphaned_resources` (and `SafetyGuard::check_command_inner`) before backup/deletion with `AppError::validation` whenever any `key.cluster_id != *cluster_id`. Clear `self.orphan_selected_keys` on cluster change in `GuiState::select_cluster_local` and filter keys to `k.cluster_id == cid` in `host.rs:6169`.

### DR-02 — `VCluster` bypasses `SafetyGuard` when `host_cluster_id` is `None` and ignores `host_cluster_id` (mutating ambient `~/.kube/config`)
- **Severity:** `CRITICAL` | **Lens:** Security & Zero-Bypass + GUI
- **Location:** `crates/clustivo-core/src/local_clusters.rs:285-302`, `crates/clustivo-core/src/safety.rs:178-183`, `crates/clustivo-core/src/real_ops.rs:4595-4625`, `crates/clustivo-gui/src/views/local_clusters.rs:260-269`
- **Root Cause:** `MutationAction::from_command` (`safety.rs:178-183`) only classifies `RunLocalClusterAction` as a cluster mutation when `spec.provider == LocalClusterProvider::VCluster && spec.host_cluster_id.is_some()`, yet `validate_local_cluster_action` does not require `host_cluster_id` for `VCluster` and `views/local_clusters.rs:260-269` hardcodes `host_cluster_id: None`. Worse, `run_local_cluster_action` (`local_clusters.rs:289-302`) leaves `isolated_kubeconfig_env = None` and never forwards `host_cluster_id` via `--context` or a scoped `KUBECONFIG`, so even when `host_cluster_id` is set to a dev cluster (or `None` under `global_read_only = true`), `vcluster create/delete/pause/resume` mutates whatever `current-context` (including Production) is active in ambient `~/.kube/config` with zero `SafetyGuard` or audit enforcement.
- **Concrete Fix:** Classify all mutating `LocalClusterProvider::VCluster` actions unconditionally in `SafetyGuard`, require `spec.host_cluster_id.is_some()` in `validate_local_cluster_action`, and pass a scoped ephemeral `KUBECONFIG` (or explicit `--context`) bound to `host_cluster_id` into `run_cli_bounded`. Populate `host_cluster_id: gui.active_cluster.clone()` and disable mutating `VCluster` actions while read-only in `views/local_clusters.rs:260-269`.

### DR-03 — Windows CI `-D warnings` compile failure (`let_underscore_must_use = "deny"`) in `wait_for_shutdown_signal`
- **Severity:** `CRITICAL` | **Lens:** Cross-Platform CI
- **Location:** `crates/clustivo-gui/src/cli.rs:890`, `Cargo.toml:26`
- **Root Cause:** Under `#[cfg(not(unix))]`, `wait_for_shutdown_signal()` writes `let _ = tokio::signal::ctrl_c().await;` on a `#[must_use]` `io::Result<()>` (while the `#[cfg(unix)]` branch at line 884 correctly uses `drop(ctrl_c.await);`). Because workspace `Cargo.toml:26` sets `let_underscore_must_use = "deny"`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `--no-default-features` fail immediately on `windows-latest`.
- **Concrete Fix:** Replace `let _ = tokio::signal::ctrl_c().await;` at `cli.rs:890` with `drop(tokio::signal::ctrl_c().await);`, and explicitly declare `"signal"` in `crates/clustivo-gui/Cargo.toml`'s `tokio` feature list rather than relying on transitive feature unification.

### DR-04 — Windows CI `-D warnings` compile failure (`unused_variables`) in `diagnostics.rs` test
- **Severity:** `CRITICAL` | **Lens:** Cross-Platform CI
- **Location:** `crates/clustivo-core/src/diagnostics.rs:1006-1019`
- **Root Cause:** In `save_diagnostic_report_enforces_retention_cap_and_permissions`, `let p = save_diagnostic_report_to_dir(...).unwrap();` at line 1006 is referenced exclusively inside the `#[cfg(unix)]` block at lines 1013-1019. On `windows-latest`, `cargo clippy --locked --workspace --all-targets -- -D warnings` fails compilation with an `unused_variables` error on `p`.
- **Concrete Fix:** Assert `assert!(p.is_file());` outside `#[cfg(unix)]` (or bind `let _p = ...` on non-Unix targets).

### DR-05 — UTF-8 char-boundary panic on untrusted Kubernetes pod logs in `strip_ansi_escapes`
- **Severity:** `CRITICAL` | **Lens:** Concurrency, Resource Bounds & Panic Safety
- **Location:** `crates/clustivo-k8s/src/logs.rs:1302-1313`
- **Root Cause:** `parse_log_line` (`logs.rs:1336`) runs `strip_ansi_escapes` on every untrusted container log line. In the fallback ESC arm `_ => { i += 2; }` (`logs.rs:1302-1305`), if `0x1b` is followed by a multi-byte UTF-8 lead byte (`>= 0xC0`, e.g., `"\x1bé"`), `i += 2` lands inside a multi-byte character on a UTF-8 continuation byte, causing `&input[start..i]` at line 1313 to panic and crash the pod log streaming task.
- **Concrete Fix:** Only advance `i += 2` when `bytes[i + 1].is_ascii()`; otherwise advance `i += 1` (leaving valid UTF-8 bytes intact and always maintaining a valid UTF-8 char boundary).

### DR-06 — `prepare_daemon_for_self_update_endpoint` ordering causes UI-thread blocking, auto-respawn race (Windows sharing violation), swallowed errors & lost session warnings
- **Severity:** `CRITICAL` | **Lens:** Live-Cluster K8s & Daemon Correctness + GUI
- **Location:** `crates/clustivo-gui/src/host.rs:7591-7609, 6089-6095, 7664-7688`, `crates/clustivo-core/src/daemon/client.rs:1956-1979`
- **Root Cause:** On `CoreCommand::ApplyStagedUpdate`, `dispatch_live` (`host.rs:7591-7609`) blocks the Rune UI thread via `rt.block_on(timeout(4s, prepare_daemon_for_self_update_endpoint(&ep, true)))` *before* cancelling active GUI tasks, *before* `mark_explicit_shutdown()`, and *before* `DaemonCoreBackend::execute_local_updater` (`client.rs:1956-1979`). Consequently: (a) active background watches see EOF while `explicit_shutdown == false && auto_spawn == true` and can auto-respawn a fresh daemon right before trampoline swap (reintroducing Windows `ERROR_SHARING_VIOLATION`), (b) `DaemonCoreBackend`'s `daemon_status()` query always observes `(0, 0)` and drops `active_sessions_warning`, and (c) `drop(...)` silently swallows teardown failures/timeouts. Likewise, `QuitAllAndStopDaemon` (`host.rs:6089-6095, 7664-7688`) races an async `CoreCommand::StopDaemon` (`force=false`) against a second synchronous `prepare_daemon_for_self_update_endpoint(..., true)` before cancelling tasks.
- **Concrete Fix:** Remove the synchronous UI-thread `rt.block_on(prepare_daemon_for_self_update_endpoint(...))` from `host.rs:7591-7609`, cancel active GUI tasks on `ApplyStagedUpdate`, and perform daemon teardown asynchronously (propagating errors) inside `RealCoreBackend::execute(ApplyStagedUpdate)` just like `DaemonCoreBackend`. On `QuitAllAndStopDaemon`, cancel tasks first, mark explicit shutdown, and invoke a single bounded `prepare_daemon_for_self_update_endpoint(&ep, true)` in `shutdown_blocking()`.

---

## HIGH Findings (`DR-07` – `DR-21`)

### DR-07 — `is_loopback_host` prefix check (`starts_with("127.")`) permits cleartext `http://` sync credentials to external domains
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-platform/src/sync_transport.rs:342-349, 396-402`
- **Root Cause:** `is_loopback_host` accepts any host matching `clean.starts_with("127.")`, which evaluates `true` for attacker-controlled external hostnames like `127.evil.example`. As a result, `validate_sync_endpoint_url("http://127.evil.example/sync", false, "WebDAV" | "S3")` bypasses the non-loopback `https://` requirement and transmits WebDAV Basic credentials or AWS SigV4 requests in cleartext over HTTP.
- **Concrete Fix:** Replace `clean == "127.0.0.1" || clean == "::1" || clean.starts_with("127.")` with `clean.eq_ignore_ascii_case("localhost") || clean.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())`.

### DR-08 — `WebAuthMode::BearerOrOidcProxy` accepts weak Bearer tokens with `allow_remote = true`, plus multi-tenant scope leaks on `/api/v1/error-logs` and `/api/v1/clusters/{id}/pulse`
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/web_server.rs:423-444, 614-621, 1402-1444, 1633-1695`
- **Root Cause:** (a) When `allow_remote == true` and `auth_mode == WebAuthMode::BearerOrOidcProxy`, `validate_web_server_config` checks `has_strong_bearer || has_oidc_proxy`; if OIDC proxy headers are configured alongside an accidentally short `auth_token` (e.g., `"test"`), validation succeeds and `start_with_io_timeout` activates that weak Bearer token for any remote caller. (b) `GET /api/v1/error-logs` (`:1402-1444`) returns all application error logs without filtering by `allowed_clusters`, leaking metadata from restricted clusters in multi-tenant deployments; and `GET /api/v1/clusters/{id}/pulse` (`:1633-1695`) passes `namespace: None` to `BuildIncidents` and runs cluster-wide `RunSanitizer` even when `allowed_namespaces` restricts the tenant.
- **Concrete Fix:** In `BearerOrOidcProxy` with `allow_remote == true`, reject any non-empty `auth_token` shorter than `MIN_REMOTE_BEARER_TOKEN_LEN` (24 chars) even when `has_oidc_proxy` is true. Filter `/api/v1/error-logs` entries against `allowed_clusters` (dropping entries targeting disallowed clusters, or denying when `allowed_clusters`/`allowed_namespaces` scopes tenants) and filter `/api/v1/clusters/{id}/pulse` incidents and sanitizer findings by `allowed_namespaces`.

### DR-09 — Missing upper bound on `envelope.kdf_iterations` (`u32::MAX`) + synchronous 600k-round PBKDF2 on Tokio async worker threads
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass + Concurrency
- **Location:** `crates/clustivo-platform/src/sync_crypto.rs:367-417`, `crates/clustivo-core/src/team_sync.rs:640, 829, 945, 967, 1054`
- **Root Cause:** `open_sync_envelope_inner` enforces a floor (`>= 100_000`) on `envelope.kdf_iterations` but zero upper bound, allowing a tampered remote envelope declaring `kdf_iterations = u32::MAX` (4.29 billion) to trigger minutes of synchronous HMAC-SHA256 CPU spin. Moreover, `preview_team_sync_diff`, `pull_team_sync_space`, `push_team_sync_space_with_iterations`, and `resolve_team_sync_conflict_with_iterations` call `open_team_payload` and `seal_team_payload_with_iterations` (600,000 PBKDF2 iterations) directly on Tokio async worker threads rather than inside `tokio::task::spawn_blocking`.
- **Concrete Fix:** Enforce a strict ceiling `MAX_SYNC_KDF_ITERATIONS` (e.g., `2_000_000`) in both `seal_sync_envelope_inner` and `open_sync_envelope_inner`, and offload all `seal_team_payload*` and `open_team_payload` calls in `team_sync.rs` to `tokio::task::spawn_blocking`.

### DR-10 — Plaintext secret hygiene: `WebServerConfig.auth_token` exposed to `config.toml` via `SaveConfig`, and Team Sync passphrase retained in `TextEdit`
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass + GUI
- **Location:** `crates/clustivo-gui/src/host.rs:6513-6528, 6573-6581`, `crates/clustivo-types/src/command.rs:73-75`, `crates/clustivo-types/src/expansion.rs:198-200`
- **Root Cause:** (a) `GuiAction::StartWebServer(cfg)` (`host.rs:6574`) stores `cfg.clone()` — including `auth_token: Option<RedactedSecret>`, which derives `#[serde(transparent)]` — directly into `gui.config.web_server`, so any subsequent `SaveConfig` writes the plaintext web server bearer token to `config.toml` on disk. (b) `GuiAction::ConfigureTeamSync` (`host.rs:6513-6528`) never clears or zeroizes `gui.widgets.team_sync_passphrase_edit.text`, leaving the plaintext E2E sync passphrase resident in GUI memory after submission.
- **Concrete Fix:** Clear `auth_token = None` before assigning `gui.config.web_server` in `host.rs:6574` and mark `WebServerConfig.auth_token` with `#[serde(skip_serializing)]` (or strip it in `handle_save_config` before `save_config_atomic`). Zeroize and clear `gui.widgets.team_sync_passphrase_edit` immediately inside `GuiAction::ConfigureTeamSync`.

### DR-11 — F-20.2 backup-before-delete writes hollow stub on `fetch_resource_yaml` failure and still deletes live objects
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass + K8s
- **Location:** `crates/clustivo-core/src/real_ops.rs:3463-3526`
- **Root Cause:** When `self.pool.fetch_resource_yaml(key, true)` fails during `handle_delete_orphaned_resources` (e.g., transient API error or RBAC `get` denial), lines 3473-3497 silently fall back to cached `summary_json` (which may be absent or partial) or synthesize a hollow `{apiVersion, kind, metadata: {name, namespace}}` stub with zero `spec`/`data`, then write that incomplete backup bundle and proceed to permanently delete the live resources.
- **Concrete Fix:** Treat live `fetch_resource_yaml` errors as fatal (except `ErrorKind::NotFound` for already-deleted objects, which should be skipped from deletion) and abort before `write_orphan_backup_bundle` or `delete_resource`; also refuse to delete if `yaml_docs.is_empty()`.

### DR-12 — Partial-snapshot false-positive orphans & CRD-backed HPA false positives in 25-kind Orphan Sweeper
- **Severity:** `HIGH` | **Lens:** Live-Cluster K8s Correctness
- **Location:** `crates/clustivo-analysis/src/orphans.rs:58-115, 215-264, 491-600, 628-646, 669-670, 770, 942-950`
- **Root Cause:** While Rule #24 (CRDs), selector-less Services, PV `claimRef`, and RoleBinding/CRB checks guard against partial discovery, Rules #1-#3 (ConfigMap/Secret/PVC), #7-#8 (Ingress/HTTPRoute), #15 (HPA), #16-#17 (PDB/NetworkPolicy), #18-#20 (SA/Role/ClusterRole), and #23 (PriorityClass) assume complete inventory—so RBAC `403` or unwatched Pods/Services/Workloads/Bindings falsely flag live production resources as orphaned. Furthermore, `UsageIndex::build` (`orphans.rs:942-950`) only indexes 7 built-in workload kinds (falsely flagging HPAs targeting CRDs like Argo `Rollout`), and Rule #24 (`:669-670, 770`) matches `present_resource_kinds` by bare `kind` without API `group`.
- **Concrete Fix:** Gate each orphan rule on its required referencing resource kinds being present in `snapshot.resources_by_kind`, skip HPA orphan checks when `scaleTargetRef.apiVersion` targets a non-built-in CRD group (or index all snapshot kinds), and key CRD instance presence by `(group, kind)`.

### DR-13 — `WebConsoleServer` lacks timeouts/cancellation on HTTP/SSE writes, fails to exit broken plain-TCP SSE loop, strips port/scheme in `Origin` check, and overwrites duplicate headers
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass + Concurrency
- **Location:** `crates/clustivo-core/src/web_server.rs:893-916, 1070-1085, 1165-1334, 1844-1934`
- **Root Cause:** (a) Every `write_json_response`, `write_http_response`, and SSE `stream.write_all` after `read_http_request` runs without `io_timeout` or `cancel.cancelled()`, letting a slow/stalled TCP client pin one of the 128 connection permits past `WEB_SSE_MAX_DURATION` and past `stop_async()`. (b) In `handle_sse_pod_logs` (`:1906`), `if stream.write_all(...).await.is_err() { break; }` only breaks out of the inner `for line` loop, and `TcpStream::flush()` at `:1910` is a no-op returning `Ok(())`, so a closed plain-TCP SSE peer keeps spinning until the backend channel closes or 300s expires. (c) `origin_matches_host` (`:893-916`) strips ports and ignores `http://` vs `https://`, permitting cross-port/cross-scheme local origins (`http://localhost:3000` -> `https://localhost:8787`), and `read_http_request` (`:1070-1085`) overwrites duplicate `Host`, `Content-Length`, and OIDC identity headers in `BTreeMap` instead of rejecting duplicates (`400 Bad Request`).
- **Concrete Fix:** Wrap all response and SSE writes in `tokio::select! { () = cancel.cancelled() => ..., res = timeout(io_timeout, ...) => ... }` and use a labeled `'sse: loop` breaking `'sse` on write error. Require exact `(scheme, host, port)` matching in `origin_matches_host`, and reject duplicate `Host`, `Content-Length`, or configured OIDC identity headers with `400 Bad Request`.

### DR-14 — `DaemonSessionManager::restart_daemon` drops all Pub/Sub `DaemonTopicSet` subscriptions and races `reconnect_exec_lock`
- **Severity:** `HIGH` | **Lens:** Live-Cluster K8s & Daemon Correctness
- **Location:** `crates/clustivo-core/src/daemon/client.rs:1545-1646`
- **Root Cause:** Unlike `ensure_connection` (`client.rs:1258-1273`), `restart_daemon` duplicates the connection reader/writer setup inline without acquiring `reconnect_exec_lock`, without resetting `dispatched_to_socket` on `RejectedBeforeWrite` (`:1589` vs `:1068`), and without re-sending `ClientFrame::SubscribeEvents` for `self.subscribed_topics`. After any `RestartDaemon` command, GUI windows silently lose all live `DaemonTopicSet` push updates (`DaemonStatus`, `ClusterState`, `PortForwards`, `ErrorLogs`, `BreakGlassState`, `WebServerStatus`, `RuntimeSecurity`).
- **Concrete Fix:** Acquire `self.reconnect_exec_lock`, reuse a shared connection-spawning helper, and re-send `ClientFrame::SubscribeEvents` for non-empty `self.subscribed_topics` on the replacement connection before returning from `restart_daemon`.

### DR-15 — `StopDaemon` tears down client IPC and locks out reconnect before verifying `DAEMON_BUSY`
- **Severity:** `HIGH` | **Lens:** Live-Cluster K8s & Daemon Correctness
- **Location:** `crates/clustivo-core/src/daemon/client.rs:1976-1982`
- **Root Cause:** `DaemonCoreBackend::execute(CoreCommand::StopDaemon)` calls `self.session.mark_explicit_shutdown()` *before* awaiting `prepare_daemon_for_self_update_endpoint(&endpoint, false).await?`. When the daemon declines non-forced shutdown with `DAEMON_BUSY` (active port-forwards, terminals, or mutations), the error propagates to the UI while the client's IPC connection is already cancelled and `throttle.explicit_shutdown = true` permanently blocks all subsequent reconnects.
- **Concrete Fix:** Await `prepare_daemon_for_self_update_endpoint(&endpoint, false).await?` first and call `self.session.mark_explicit_shutdown()` only after shutdown succeeds.

### DR-16 — 8 non-`#[cfg(unix)]` tests spawn POSIX `sh -c` and `/dev/zero` (broken on Windows CI)
- **Severity:** `HIGH` | **Lens:** Cross-Platform CI
- **Location:** `crates/clustivo-k8s/src/kubeconfig.rs:1272-1294, 1332-1424, 1530-1650` (6 tests), `crates/clustivo-k8s/src/network.rs:1340-1461` (2 tests)
- **Root Cause:** All 8 async tests spawn `sh -c` with POSIX shell syntax and `/dev/zero` (`head -c 262144 /dev/zero | tr ...`, `while [ "$i" -le 300 ]`, `(sleep 3) &`) without `#[cfg(unix)]`, causing test failures on Windows runners lacking POSIX `sh`/coreutils.
- **Concrete Fix:** Gate these POSIX shell tests with `#[cfg(unix)]` (or provide `#[cfg(windows)]` `cmd.exe` equivalents matching `clustivo-terminal/src/pty.rs:1281-1295`).

### DR-17 — `SafetyGuard::redact_yaml_secrets` truncates single-line JSON into invalid JSON when a leading key matches `is_sensitive_key`
- **Severity:** `HIGH` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/safety.rs:1215-1232`, `crates/clustivo-core/src/wasm_registry.rs:347-350, 369`, `crates/clustivo-core/src/mcp.rs:766`
- **Root Cause:** `redact_text_secrets` runs `redact_yaml_secrets` over arbitrary text, including compact single-line JSON produced by `mcp.rs:766` and `wasm_registry.rs:348, 369`. When a JSON line's first key contains a sensitive substring (e.g., `{"api_key":"[REDACTED]","note":"Bearer secret"}`), `redact_yaml_doc_lines` (`safety.rs:1215`) splits at the first `:`, matches `is_sensitive_key("{\"api_key") == true`, and replaces the entire rest of the line with `"[REDACTED]"`—stripping the remaining fields and closing `}` to produce invalid JSON. In `wasm_registry.rs:349`, `serde_json::from_str(&redacted_input_str).unwrap_or(redacted_input_val)` then silently falls back to the un-text-scrubbed JSON input!
- **Concrete Fix:** Skip the YAML `key: value` whole-line replacement at `safety.rs:1215` when `trimmed.starts_with('{') || trimmed.starts_with('[')` (letting `scrub_all_http_auth_schemes` and `scrub_delimited_secret_tokens` scrub inline JSON values without corrupting JSON structure), and recursively apply `redact_text_secrets` to `Value::String` leaves in `SafetyGuard::redact_json_secrets`.

### DR-18 — `+ New Manifest` launcher (`StartBlankManifest` and template insertion) is broken/unreachable
- **Severity:** `HIGH` | **Lens:** GUI Wiring
- **Location:** `crates/clustivo-gui/src/host.rs:7081-7104, 3062-3086, 1304-1324`, `crates/clustivo-gui/src/shell.rs:2882-2905`, `crates/clustivo-gui/src/views/inspector.rs:41-52`
- **Root Cause:** `GuiAction::StartBlankManifest` (`host.rs:7081-7104`) opens the Inspector with blank `ConfigMap` YAML without setting `gui.inspector.key`; when `inspector.key` is `None`, `views/inspector.rs:41` renders `"No Resource Selected"` and hides the YAML editor completely (and if a prior resource was closed without clearing `inspector.key` at `host.rs:1304-1324`, the blank YAML opens attached to stale resource controls). Clicking a template in `+ New Manifest` (`shell.rs:2892-2905`) dispatches `InsertYamlTemplate` (`host.rs:3062-3086`), which never opens the Inspector or bumps UI revision.
- **Concrete Fix:** Support draft-manifest mode in `views/inspector.rs:41` (or allocate a clean synthetic draft `ObjectKey`), reset stale inspector fields on `StartBlankManifest` / `CloseInspector`, and have `InsertYamlTemplate` open the Inspector, check read-only against `active_cluster`, and call `gui.bump_revision()`.

### DR-19 — `ApplyPodResize` ignores edited CPU/Memory inputs unless Preview was re-clicked after editing
- **Severity:** `HIGH` | **Lens:** GUI Wiring
- **Location:** `crates/clustivo-gui/src/host.rs:6237-6323`, `crates/clustivo-gui/src/shell.rs:3288-3298`
- **Root Cause:** `OpenPodResizeModal` initializes `container_resizes` with all-`None` requests/limits while pre-filling the `TextEdit`s (`100m`/`500m`/`128Mi`/`512Mi`), and only `PreviewPodResize` parses those widgets into `container_resizes`. `ApplyPodResize` (`host.rs:6298-6323`) dispatches `gui.pod_resize_modal.container_resizes.clone()` directly (ignoring edits made after preview), and `shell.rs:3288-3298` neither disables Apply when `preview.supported == false` nor renders `pod_resize_modal.status`.
- **Concrete Fix:** Parse `pod_resize_{cpu_req,cpu_lim,mem_req,mem_lim}_edit` through a shared helper in both `PreviewPodResize` and `ApplyPodResize`, disable Apply when `!preview.supported` or read-only, and render `pod_resize_modal.status`.

### DR-20 — Shared `GuiWidgets` collisions (Settings AI Endpoint URL hijacks Prometheus URL), Settings Kubeconfig Reload no-op & `SelectClusterWorkspace` missing hydration
- **Severity:** `HIGH` | **Lens:** GUI Wiring
- **Location:** `crates/clustivo-gui/src/views/settings.rs:754, 920, 943-952, 2292-2335`, `crates/clustivo-gui/src/widgets.rs:178`, `crates/clustivo-gui/src/host.rs:6380-6405, 7499`
- **Root Cause:** (a) `views/settings.rs:2292` binds `"AI Endpoint URL"` to `widgets.settings_prom_url_edit` (pre-filled with `"https://prometheus.internal:9090"` at `widgets.rs:178`), so clicking `"Save AI"` silently overwrites `ai_config.endpoint_url` with the Prometheus URL (similarly `:754, :920` reuse `project_name_edit`/`project_desc_edit` from `catalog.rs`). (b) Settings Kubeconfig Paths `"Reload"` (`settings.rs:943-952`) dispatches `SaveSettings` + `RefreshActiveView`, which is a no-op for `ActiveView::Settings` (`host.rs:7499`). (c) `SelectClusterWorkspace` (`host.rs:6380-6405`) updates cluster/namespace state locally without enqueueing `enqueue_cluster_hydration_cmds`, `enqueue_view_refresh`, or `enqueue_save_workspace_state`.
- **Concrete Fix:** Add dedicated `ai_endpoint_edit`, `workspace_name_edit`, and `extra_kubeconfig_path_edit` fields on `GuiWidgets`; dispatch `GuiAction::ReloadKubeconfigs` at `settings.rs:950`; and trigger hydration, view refresh, and workspace-state persistence in `SelectClusterWorkspace`.

### DR-21 — Windows drive-letter path mangling & unrendered Live Drift diffs in `TemplatesPreview`, plus incomplete Traffic Intercept modal
- **Severity:** `HIGH` | **Lens:** Cross-Platform + GUI Wiring
- **Location:** `crates/clustivo-gui/src/views/templates_preview.rs:58-70, 185, 210-307`, `crates/clustivo-gui/src/shell.rs:3344-3474`, `crates/clustivo-gui/src/host.rs:7505-7540`
- **Root Cause:** (a) `views/templates_preview.rs:59` treats `values_text` as a values file only when `!values_text.contains(':')` and otherwise splits on `:` into `--set` overrides—mangling Windows paths like `C:\charts\values.yaml` into `--set C=\charts\values.yaml` (and reusing Helm's `helm_dry_run_values_edit`); clicking `"Live Drift"` also never renders `report.drift_entries` beyond a `Drift: N` count chip (`:185`). (b) `shell.rs:3344-3474` never renders `intercept_local_port_edit`, `intercept_remote_port_edit`, `intercept_path_edit`, `intercept_bpf_edit`, probed tool status chips, `intercept.steal_warning`, or `traffic_intercept_modal.preview` even though `build_traffic_intercept_spec` reads all four widgets.
- **Concrete Fix:** Give `TemplatesPreview` separate values-file and `--set` override widgets (avoiding `!contains(':')` detection) and render `report.drift_entries` diff cards; render the 4 missing intercept inputs, tool status pills, `Steal` warning banner, and `preview` output in `shell.rs:3344-3474`.

---

## MEDIUM Findings (`DR-22` – `DR-39`)

### DR-22 — Windows NTFS `.git.` / `.git ` alias bypasses `.git` interior refusal in `gitops_pr.rs` (plus unguarded leading-`-` PR metadata)
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/gitops_pr.rs:208-246, 574-586`
- **Root Cause:** `validate_relative_manifest_path` checks `seg.eq_ignore_ascii_case(".git")` only; on Windows NTFS, trailing dots and spaces are silently stripped, allowing `.git./hooks/pre-commit` or `.git /config` to pass validation and write inside `.git/`. Additionally, `resolve_non_empty_text` allows leading `-` in `pr_title`/`pr_body_markdown`/`commit_message` passed to `gh`/`glab` via `--title <val>` instead of `--title=<val>`.
- **Concrete Fix:** Reject path segments ending in `.` or `' '`, check `seg.trim_end_matches(['.', ' ']).eq_ignore_ascii_case(".git")`, reject Windows ADS/short-name characters (`:`, `~`), and pass `--title={val}`/`--body={val}` or reject leading `-` in forge flags.

### DR-23 — Git sync `subdir` intermediate symlink escape, missing `kill_on_drop(true)` on `git diff --cached`, and HTTP redirect downgrade risk
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass + Concurrency
- **Location:** `crates/clustivo-platform/src/sync_transport.rs:277-328, 416-435`
- **Root Cause:** (a) `git_sync_pull_and_read` and `git_sync_write_and_push` only check `validate_dir_not_symlink` on `repo_path` and leaf `target_dir`, never verifying intermediate `subdir` components against symlinks or checking `canonicalize(target_dir).starts_with(canonicalize(repo_path))`, so a symlinked directory inside a cloned repo escapes the repository root. (b) The `git diff --cached --quiet` command at line 319 omits `.kill_on_drop(true)` inside `tokio::time::timeout`. (c) `build_sync_http_agent` sets `.max_redirects(3)` without restricting `https://` -> `http://` scheme downgrades on redirect.
- **Concrete Fix:** Walk every component of `rel_subdir` with `symlink_metadata` and assert `canonicalize(target_dir).starts_with(canonicalize(repo_path))`; add `.kill_on_drop(true)` at line 325; and disable redirects (`.max_redirects(0)`) or reject `http://` redirect targets when `!allow_insecure_http`.

### DR-24 — Over-permissive `validate_bpf_filter` allows shell operators (`&`, `|`, `<`, `>`) and `validate_bounded_filter_text` allows leading `-`
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/traffic_intercept.rs:295-303, 444-456, 475-496`
- **Root Cause:** `validate_bpf_filter` permits `&`, `|`, `<`, and `>` (accepting e.g. `tcp port 80 | id` or `tcp port 80 && sh > /tmp/x`), which can be hazardous if downstream `kubectl-sniff` shells out remotely, whereas BPF natively supports word operators (`and`, `or`, `not`, `less`, `greater`). Separately, `validate_bounded_filter_text` does not reject leading `-` on `http_header_filter`/`http_path_filter` forwarded to `telepresence`.
- **Concrete Fix:** Remove `&`, `|`, `<`, and `>` from `validate_bpf_filter`'s character allowlist and reject `value.trim_start().starts_with('-')` in `validate_bounded_filter_text`.

### DR-25 — Missing `https://`-only and `validate_external_url` checks on external URLs in `security.rs`, `cloud_wizards.rs`, and `gitops_pr.rs`
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/security.rs:310, 363, 393, 500`, `crates/clustivo-core/src/cloud_wizards.rs:258-261, 314-317`, `crates/clustivo-core/src/gitops_pr.rs:792-799`
- **Root Cause:** `security.rs` copies `PrimaryURL`/`primaryLink`/`source` directly from untrusted Trivy CLI/CRD JSON without scheme/character validation (and `:310` misses CycloneDX `/source/url`); `cloud_wizards.rs` interpolates `https://{fqdn|endpoint}` without validating host characters; and `gitops_pr.rs` `extract_first_https_url` accepts any token starting with `https://` longer than 8 chars (including `https:///`, userinfo, or control/shell characters).
- **Concrete Fix:** Introduce a shared `sanitize_https_external_url` helper requiring `starts_with("https://")`, `validate_external_url(u).is_ok()`, and no `@` authority userinfo, and apply it across all three modules (also parsing CycloneDX `/source/url`).

### DR-26 — Raw kubeconfig credentials returned unredacted in `LocalClusterActionResult.stdout`
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/local_clusters.rs:338-401`, `crates/clustivo-core/src/real_ops.rs:4621`
- **Root Cause:** After writing `k3d`/`kind`/`minikube`/`vcluster` kubeconfigs to `0o600` files, `run_local_cluster_action` returns raw `stdout`/`stderr` (containing `client-key-data` and bearer tokens) inside `LocalClusterActionResult`, which `real_ops.rs:4621` emits over `CoreEvent::LocalClusterActionCompleted` (and over daemon NDJSON IPC).
- **Concrete Fix:** Scrub `stdout`, `stderr`, and `summary` through `SafetyGuard::redact_text_secrets` (or replace raw kubeconfig YAML in `stdout` with a confirmation notice once persisted to `imported_kubeconfig_path`).

### DR-27 — ACP CLI `env_remove("KUBECONFIG")` falls back to user `~/.kube/config`, plus unbounded output and unredacted stderr
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass + Concurrency
- **Location:** `crates/clustivo-core/src/ai_acp.rs:584-596, 878-883, 916-929, 952-956`
- **Root Cause:** Removing `KUBECONFIG` when `scoped_kubeconfig` is `None` causes `kubectl`/client-go invoked by external ACP CLIs to silently fall back to the user's writable `~/.kube/config` (bypassing read-only isolation). Additionally, `run_acp_child_with_stdin_timeout` uses unbounded `read_to_end` on stdout/stderr and embeds unredacted `stderr` into `response_text` at `:591`.
- **Concrete Fix:** Point `KUBECONFIG` to a guaranteed-nonexistent path inside a private Clustivo temp directory when no scoped kubeconfig is attached, cap stdout/stderr reads (e.g., `2 MiB` / `256 KiB` with draining), and redact `stderr` via `SafetyGuard::redact_text_secrets`.

### DR-28 — Missing `--` option guard and directory canonicalization in `HelmCli::render_local_directory`
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-helm/src/cli.rs:604-635, 1130-1132`, `crates/clustivo-helm/src/local_drift.rs:150-152`
- **Root Cause:** Unlike `template_preview.rs:238-252`, `build_kustomize_args` (`["kustomize", dir]`) and `build_kustomize_build_args` (`["build", dir]`) omit `--`, and `render_local_directory` passes uncanonicalized `dir` directly to `kubectl kustomize`—so a relative directory named `--enable-helm` injects CLI flags.
- **Concrete Fix:** Insert `"--"` before `dir` in both argument builders and canonicalize/validate `dir` in `render_local_directory`.

### DR-29 — Untrimmed cloud CLI tokens bypass whitespace/control validation in `build_import_command_args`
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/cloud_wizards.rs:47-66, 345-400`
- **Root Cause:** `validate_cloud_cli_token` trims `value` before validating and discards the trimmed slice, while `build_import_command_args` passes untrimmed `cluster.name`/`region`/`account_or_project` into `aws`/`az`/`gcloud` argv (allowing leading/trailing `\r`/`\n`/spaces; direct callers of `pub fn build_import_command_args` also skip validation).
- **Concrete Fix:** Reject untrimmed inputs (`value.trim() != value`) in `validate_cloud_cli_token` and validate/trim fields inside `build_import_command_args`.

### DR-30 — WASM `signature_verified` trusts archive-bundled self-signed pubkeys, and `sorted_extension_dirs` follows symlinks / exposes `.staging-*` directories
- **Severity:** `MEDIUM` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/wasm_abi.rs:463-482, 582-593`, `crates/clustivo-core/src/wasm_registry.rs:124`
- **Root Cause:** (a) `load_wasm_extension_dir` sets `signature_verified = true` when the extension archive itself bundles both `<wasm>.minisig` and `minisign_pubkey` / `<wasm>.pub`, allowing any untrusted extension author to self-sign and earn a verified badge without a user-pinned trusted publisher key. (b) `sorted_extension_dirs` (`wasm_abi.rs:582`) uses `p.is_dir()` (which follows symlinks) and does not filter out hidden `.staging-*` / `.backup-*` directories created during `install_wasm_extension`.
- **Concrete Fix:** Distinguish self-bundled signature integrity from trusted-keyring verification (or require user-configured trusted publisher keys for `signature_verified = true`), and in `sorted_extension_dirs` use `symlink_metadata` to reject symlinks and skip dot-prefixed internal directories.

### DR-31 — Unbounded line allocation before `MAX_HUBBLE_LINE_BYTES` check in Hubble CLI stream (OOM DoS)
- **Severity:** `MEDIUM` | **Lens:** Concurrency, Resource Bounds & Panic Safety
- **Location:** `crates/clustivo-core/src/hubble_bridge.rs:267, 283-287`
- **Root Cause:** `BufReader::new(stdout).lines().next_line()` buffers an arbitrarily large line into memory before `if line.len() > MAX_HUBBLE_LINE_BYTES` executes; a malformed stream omitting `\n` causes unbounded memory growth.
- **Concrete Fix:** Replace `.lines().next_line()` with a bounded `fill_buf()` reader (matching `daemon/protocol.rs:read_bounded_line`) that caps retention at `MAX_HUBBLE_LINE_BYTES` and discards excess bytes until the next `\n`.

### DR-32 — Long-lived Break-Glass timer & Falco webhook relay hold per-command `events` channel clones, stalling daemon command completion for 2 seconds
- **Severity:** `MEDIUM` | **Lens:** Concurrency & Daemon Correctness
- **Location:** `crates/clustivo-core/src/real_ops.rs:3995-4046, 4981-4994`, `crates/clustivo-core/src/daemon/server.rs:1183`
- **Root Cause:** `handle_unlock_cluster_temporarily` clones the per-command `events: mpsc::Sender<CoreEvent>` into a 15–60 minute background auto-relock timer task (`:3995`), and `handle_start_falco_webhook_receiver` clones `events` into the webhook listener relay task (`:4982`). Because `daemon/server.rs:1183` awaits `forwarder` (which waits for all `ev_tx` clones to drop) with a 2-second timeout before sending `CommandDone`, every `UnlockClusterTemporarily` and `StartFalcoWebhookReceiver` call stalls for 2,000 ms in daemon mode.
- **Concrete Fix:** Deliver detached background `BreakGlassStateUpdated` and webhook `RuntimeSecurityAlertsBatch` notifications strictly via `self.event_observer_arc()` (and an optional persistent backend broadcast/sink for standalone GUI mode) instead of retaining per-command `events` senders past command completion.

### DR-33 — Double-publishing of `DaemonEventBus` push events duplicates `RuntimeSecurityAlertsBatch`, `BreakGlassStateUpdated`, and `WebServerStatusUpdated`
- **Severity:** `MEDIUM` | **Lens:** Live-Cluster K8s & Daemon Correctness
- **Location:** `crates/clustivo-core/src/real_ops.rs:4052, 4098, 4251, 4262, 4937`, `crates/clustivo-core/src/daemon/server.rs:219-221, 1203`
- **Root Cause:** `RealCoreBackend` calls `self.notify_event_observer(&ev)` (publishing directly onto `DaemonEventBus`) and then sends `ev` over `events`, which `execute_command_on_server` (`server.rs:1203`) also forwards into `forward_bus.observe_core_event(&ev)`. Every `RuntimeSecurityAlertsBatch` (non-retained), `BreakGlassStateUpdated`, and `WebServerStatusUpdated` is emitted twice with consecutive sequence numbers.
- **Concrete Fix:** Remove redundant `self.notify_event_observer(&ev)` calls for events already emitted synchronously on the command's `events` channel, keeping `event_observer` exclusively for detached background tasks (expiry timers, webhooks, port-forward monitors).

### DR-34 — Unbounded `ClusterId` map growth in `RuntimeAlertRing` via arbitrary webhook cluster names
- **Severity:** `MEDIUM` | **Lens:** Concurrency & Resource Bounds
- **Location:** `crates/clustivo-core/src/runtime_sec.rs:67, 92-103, 782-784, 838-840`
- **Root Cause:** Although `RuntimeAlertRing` caps alerts at `2,000` per cluster, `alerts_by_cluster: BTreeMap<ClusterId, ...>` has no cap on distinct cluster keys, and `handle_webhook_connection` inserts arbitrary unvalidated `X-Clustivo-Cluster` or JSON `k8s.cluster.name` strings as new map entries.
- **Concrete Fix:** Validate incoming webhook cluster identifiers (1..=128 chars, no control chars) and cap `alerts_by_cluster.len()` (e.g., 64 clusters), falling back to `default_cluster_id` or evicting the oldest cluster when full.

### DR-35 — Kubeconfig `~/.kube/` discovery reads files without size cap & watcher misses relative single-segment `parent()` and symlink target parents
- **Severity:** `MEDIUM` | **Lens:** Live-Cluster K8s Correctness
- **Location:** `crates/clustivo-k8s/src/kubeconfig.rs:135-172, 340-346, 355-384`
- **Root Cause:** (a) `parse_kubeconfig_file` calls `std::fs::read_to_string(path)` with no file-size cap, so any large stray text/YAML file inside `~/.kube/` without an excluded suffix is read entirely into memory on every reload. (b) `watch_directories_with_inputs` does not normalize `Some(Path::new(""))` (from single-segment relative `$KUBECONFIG` entries) to `Path::new(".")`, and watches only `file.parent()` rather than canonical symlink target parents, missing in-place edits to symlinked kubeconfigs.
- **Concrete Fix:** Enforce a maximum file size (e.g., 16 MiB) in `is_candidate_kubeconfig_file`/`parse_kubeconfig_file`; normalize empty `parent()` to `Path::new(".")` and also register `canonicalize(&file).parent()` in `watch_directories_with_inputs`.

### DR-36 — `i64::MIN.abs()` overflow panic in PolicyReport timestamps, Hubble `TRACED` verdict misclassified as `Dropped`, and Anthropic default endpoint skips OS Keychain API key
- **Severity:** `MEDIUM` | **Lens:** Live-Cluster K8s / Analysis / Core Correctness
- **Location:** `crates/clustivo-analysis/src/policy_reports.rs:536`, `crates/clustivo-analysis/src/hubble_flows.rs:88, 253`, `crates/clustivo-core/src/ai_acp.rs:404-411, 453-460`
- **Root Cause:** (a) `parse_wgpolicy_timestamp` calls `n.abs()` (`policy_reports.rs:536`), which panics on `i64::MIN` in overflow-checked builds. (b) `hubble_flows.rs:253` maps `Some("DROPPED" | "TRACED") => HubbleVerdict::Dropped`, inflating `dropped_flows` and `error_rate_percent` (`:88`) on normal Cilium trace events. (c) `run_ai_prompt*` (`ai_acp.rs:404-411, 453-460`) only resolves `keychain_api_key_ref` when `endpoint_url` is non-empty, causing HTTP 401 failures when `AiProviderKind::Anthropic` uses its default `https://api.anthropic.com` endpoint (`endpoint_url: None`).
- **Concrete Fix:** Use `n.unsigned_abs() < 100_000_000_000` in `policy_reports.rs:536`; map `"TRACED"` to `HubbleVerdict::Audit` (or `Forwarded`) in `hubble_flows.rs:253`; and resolve `keychain_api_key_ref` unconditionally when `ai_config.provider == AiProviderKind::Anthropic`.

### DR-37 — `WebConsoleServer` maps `StatefulSet`/`DaemonSet`/`Job`/`CronJob` to core `""/v1` and permits negative `replicas` on `POST /actions/scale`
- **Severity:** `MEDIUM` | **Lens:** Live-Cluster K8s & Web Server Correctness
- **Location:** `crates/clustivo-core/src/web_server.rs:1744-1755, 1938-1988`
- **Root Cause:** `kind_ref_for_name` (`web_server.rs:1938-1988`) only recognizes 8 kinds (`Pod`, `Deployment`, `Service`, `Node`, `Event`, `Secret`, `ConfigMap`, `Ingress`) and puts every other kind (`StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`) into core group `""/v1`, causing `404` errors on live clusters for YAML inspection and `POST /actions/{restart,scale}`. Additionally, `POST /actions/scale` (`:1744-1755`) accepts negative integers (`replicas: -5`) without rejecting them with `400 Bad Request`.
- **Concrete Fix:** Add `apps/v1` (`StatefulSet`, `DaemonSet`, `ReplicaSet`), `batch/v1` (`Job`, `CronJob`), and `rbac.authorization.k8s.io/v1` mappings to `kind_ref_for_name` (or resolve via the cluster's discovered kinds), and validate `replicas >= 0` in `POST /actions/scale`.

### DR-38 — GUI wiring & state gaps: unwired actions, static-only Team Sync/Falco controls, skipped cluster-independent refreshes, premature stop toast, missing stream slot cancels & stuck modal flags
- **Severity:** `MEDIUM` | **Lens:** GUI Wiring
- **Location:** `crates/clustivo-gui/src/state.rs:1947, 1971, 2655-2666, 6338-6420`, `crates/clustivo-gui/src/host.rs:6068-6079, 7160-7162, 7472-7498, 7620-7646`, `crates/clustivo-gui/src/shell.rs:3120-3165`, `crates/clustivo-gui/src/views/{team_sync.rs:119-122, 172, runtime_security.rs:150-163}`
- **Root Cause:** (a) `GuiAction::QuitAllAndStopDaemon` and `UpdatePvcVolumeAttributesClass` have no UI button or palette trigger; `team_sync.rs:119-122` renders backend types as static pills with `backend_secret: None`, and `runtime_security.rs:150-163` hardcodes `auth_token: None` with no token input/display. (b) `enqueue_view_refresh` (`host.rs:7160`) returns early when `active_cluster` is `None`, blocking `LocalClusters`, `TeamSync`, `Catalog`, and `AiPanel` from hydrating on first run. (c) `GuiAction::StopDaemon` (`host.rs:6074`) toasts `"Daemon stopped"` before command execution; `dispatch_live` (`host.rs:7620-7646`) never cancels `TaskSlot::RuntimeSecurityStream` or `TaskSlot::HubbleFlows` on stop; `CoreEvent::Error` (`state.rs:6338`) leaves `global_search.loading` / `pod_resize_modal.loading` stuck `true`; `shell.rs:3120` never renders `break_glass_modal.error`; and `has_other_modal_open()` (`state.rs:2655`) omits `inspector.dirty_yaml_guard.is_some()`.
- **Concrete Fix:** Wire controls for `QuitAllAndStopDaemon`, VAC updates, Team Sync backend selection/credentials, and Falco bearer token; move cluster-independent refreshes ahead of the `active_cluster` guard; cancel stream slots on stop and toast daemon stop on `DaemonStatusUpdated(!running)`; clear modal loading flags on error, render `break_glass_modal.error`, and include `dirty_yaml_guard` in `has_other_modal_open()`.

### DR-39 — Pervasive hardcoded English strings across 11 new views, narrow-pane `960x620` overflow risks, and Operator sidebar pushing `nav-view-ErrorLogs` below `800px` viewport
- **Severity:** `MEDIUM` | **Lens:** GUI `960x620` / i18n Parity
- **Location:** `crates/clustivo-gui/src/shell.rs:1543, 1930-1960, 2423, 2474, 2604, 2812-3448`, `crates/clustivo-gui/src/views/{error_logs.rs:590,793, settings.rs:396-2480, timeline.rs:389,446, orphans.rs, policy_reports.rs, attack_paths.rs, pvc_disk.rs, pipelines.rs, runtime_security.rs, federation.rs, gitops_pr.rs, templates_preview.rs, team_sync.rs, local_clusters.rs}`
- **Root Cause:** (a) All 11 new F-20/F-23 views plus `settings.rs` and `shell.rs` modals render hardcoded English strings instead of `tr`/`tr_fmt`, while 27 newly added EN/VI keys in `clustivo-i18n/src/tables.rs` (`resize.policy_*`, `intercept.steal_warning`, `daemon.field.mcp`, etc.) go unused. (b) Text nodes at `views/error_logs.rs:590,793`, `shell.rs:1543,2423,2896,3021`, `views/settings.rs:396,584,734,907,2244,2402,2480`, and `views/timeline.rs:389,446` omit `.wrap().w_full().min_w(0.0)` / `.truncate().shrink().min_w(0.0)`, and `shell.rs:2474` (`render_audit_dock`) / `shell.rs:2604` (`render_status_bar`) pack multiple pills into non-wrapping rows that clip at `960px` (especially in Vietnamese). (c) Adding 11 new insight sidebar entries in `shell.rs:1930-1960` pushed `nav-view-ErrorLogs` to `y = 852` past an `800px` viewport, directly causing `v2-verifier` test failure #3 (`error_logs_view_audit.rs:268`).
- **Concrete Fix:** Route all user-facing strings through `tr`/`tr_fmt` (wiring the 27 unused keys and adding missing EN/VI pairs); add `.wrap().w_full().min_w(0.0)` / `.truncate().shrink().min_w(0.0)` and `.flex_wrap().shrink().min_w(0.0)` to the listed text nodes and pill rows; and place the sidebar navigation list in a scrollable/collapsible group (or pin `ErrorLogs` in the compact footer) so `nav-view-ErrorLogs` remains inside `1280x800` and `960x620`.

---

## LOW Findings (`DR-40` – `DR-50`)

### DR-40 — `ScrubbingLogGuard::write` lacks unconditional 64 KiB flush, `try_open_log_file` omits `O_NOFOLLOW`, and stderr fallback layer omits `ScrubbingLogWriter`
- **Severity:** `LOW` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-platform/src/diagnostics.rs:212-234, 1691-1701`, `crates/clustivo-gui/src/main.rs:230-241`
- **Root Cause:** `ScrubbingLogGuard::write` only flushes at 64 KiB when a `\n` is present (growing unbounded on a single newline-free event until `Drop`), `try_open_log_file` omits `.custom_flags(libc::O_NOFOLLOW)` on Unix between `symlink_metadata` and `open`, and `main.rs:230-241` wires raw `std::io::stderr` instead of `ScrubbingLogWriter::new(std::io::stderr())` on the stderr fallback layer.
- **Concrete Fix:** Flush `ScrubbingLogGuard::event_buf` unconditionally when it hits `MAX_SCRUBBING_LINE_BUFFER_BYTES`, add `opts.custom_flags(libc::O_NOFOLLOW)` under `#[cfg(unix)]` in `try_open_log_file`, and wrap `std::io::stderr()` in `ScrubbingLogWriter::new(...)` in `main.rs:235`.

### DR-41 — `FalcoWebhookReceiver` allows missing `Host` header, accepts short explicit tokens, and scrubs only `alert.message`
- **Severity:** `LOW` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/runtime_sec.rs:87, 420-428, 733-741`
- **Root Cause:** `handle_webhook_connection` checks `Host` only when `host_header.is_some()` (permitting omitted `Host`), `start_with_io_timeout` accepts arbitrarily short caller-supplied `auth_token` values, and `RuntimeAlertRing::push_alerts` redacts only `alert.message` (leaving `process_binary`/`rule_name`/`action_taken` untouched).
- **Concrete Fix:** Require a valid loopback `Host` header (`403 Forbidden` if missing), enforce a minimum length (`>= 16` chars) on caller-supplied `auth_token`, and redact optional string fields on ingested alerts.

### DR-42 — `TempManifestGuard` armed before `create_new(true)` open, plus unbounded/unredacted CLI stderr
- **Severity:** `LOW` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-core/src/security.rs:100-103, 168-180`, `crates/clustivo-core/src/gitops_pr.rs:669-695, 751-786`, `crates/clustivo-core/src/cloud_wizards.rs:483-492`
- **Root Cause:** Constructing `TempManifestGuard` before `opts.open(&tmp_path)?` removes `tmp_path` on drop even if `create_new(true)` fails with `AlreadyExists`, and `trivy`/`git`/`gh`/`glab`/cloud CLI stderr is buffered without a byte cap and returned without `SafetyGuard::redact_text_secrets`.
- **Concrete Fix:** Construct `TempManifestGuard` only after `opts.open` succeeds, cap child stdout/stderr reads, and scrub CLI error text through `SafetyGuard::redact_text_secrets`.

### DR-43 — `HelmCli::show_schema` follows symlinks and reads unbounded `values.schema.json`; WASM manifest/sig reads lack size caps
- **Severity:** `LOW` | **Lens:** Security & Zero-Bypass
- **Location:** `crates/clustivo-helm/src/cli.rs:557-572`, `crates/clustivo-core/src/wasm_abi.rs:401, 456-470`
- **Root Cause:** `HelmCli::show_schema` checks `schema_path.is_file()` and calls unbounded `std::fs::read_to_string`, and `load_wasm_extension_dir` reads `clustivo-extension.toml`, `.minisig`, and `.pub` via unbounded `read_to_string` (unlike `.wasm` which caps at 16 MiB).
- **Concrete Fix:** Reject symlinks via `symlink_metadata` in `show_schema` and bound local manifest/schema/signature reads with `File::take(...)` (e.g., `1 MiB` for schema, `64 KiB` for manifests/signatures).

### DR-44 — `kubectl-neat` built-in plugin puts `-n $NAMESPACE` after `--`, and `call_local_acp_cli` ignores `expanded_ai_cli_search_dirs`
- **Severity:** `LOW` | **Lens:** Core Correctness
- **Location:** `crates/clustivo-core/src/plugins.rs:78-86`, `crates/clustivo-core/src/ai_acp.rs:247-250, 873`
- **Root Cause:** `builtin_fallback_plugins` puts `"-n", "$NAMESPACE"` after `"--"` (`["neat", "get", "--", "$KIND", "$NAME", "-n", "$NAMESPACE"]`), where `kubectl` parses them as positional arguments; and `call_local_acp_cli` spawns bare `command_no_window(agent_id)` via `PATH` alone even though `discover_ai_agents` discovers binaries in `~/.local/bin`, `~/.bun/bin`, nvm, fnm, and Homebrew.
- **Concrete Fix:** Move `"-n", "$NAMESPACE"` before `"--"` in `plugins.rs:80-85`, and resolve `agent_id` through `find_executable_in_path_and_dirs` before spawning in `ai_acp.rs:873`.

### DR-45 — Minor resource/cleanup leaks in `prepare_daemon_for_self_update_endpoint`, `handle_launch_traffic_intercept`, and dead accept check in `daemon/server.rs`
- **Severity:** `LOW` | **Lens:** Concurrency & Resource Bounds
- **Location:** `crates/clustivo-core/src/daemon/client.rs:2513-2544`, `crates/clustivo-core/src/real_ops.rs:4753-4755`, `crates/clustivo-core/src/daemon/server.rs:413-419`
- **Root Cause:** (a) On `DAEMON_BUSY` early returns (`client.rs:2520, 2544`), `prepare_daemon_for_self_update_endpoint` drops `client` without calling `client.shutdown().await`, leaving its reader/writer tasks live until daemon exit. (b) `handle_launch_traffic_intercept` removes `temp_cfg_path` after `.await` instead of using a `Drop` guard, leaking the `0o600` temp file if the future is aborted. (c) `server.rs:414` wraps `err.message` in `std::io::Error::other(...)`, for which `is_transient_accept_error` is always `false`.
- **Concrete Fix:** Call `client.shutdown().await` before returning `Err(daemon_busy_error(...))`; wrap `temp_cfg_path` in an RAII `Drop` guard; and remove the dead `is_transient_accept_error` branch in `server.rs:413-419`.

### DR-46 — macOS `.app` relaunch watchdog 3s default budget shorter than 5s `--post-update-handoff` lock retry
- **Severity:** `LOW` | **Lens:** Cross-Platform
- **Location:** `crates/clustivo-platform/src/updater/trampoline.rs:27, 33, 495-500, 1090-1128`
- **Root Cause:** `monitor_macos_app_relaunch_watchdog` defaults to `DEFAULT_CRASH_WATCHDOG_DURATION` (3s) while `POST_UPDATE_LOCK_RETRY_MAX` is 5s, risking false `.app` bundle rollbacks during slower LaunchServices/Gatekeeper cold starts.
- **Concrete Fix:** Increase the default macOS `.app` relaunch confirmation budget (e.g., to `15s`) while retaining the 3s default for direct binary relaunches.

### DR-47 — PolicyReport namespace filter discards `Namespace`-targeted findings
- **Severity:** `LOW` | **Lens:** Live-Cluster K8s Correctness
- **Location:** `crates/clustivo-analysis/src/policy_reports.rs:124-126`
- **Root Cause:** `findings.retain(|f| f.target.as_ref().and_then(|t| t.namespace.as_deref()) == Some(req_ns))` drops findings targeting the `Namespace` object itself (`kind == "Namespace", name == req_ns, namespace == None`), inconsistent with `crates/clustivo-k8s/src/webhooks.rs:339-341, 365-367`.
- **Concrete Fix:** Also retain findings where `t.kind.kind.eq_ignore_ascii_case("Namespace") && t.name == req_ns`.

### DR-48 — Break-Glass auto-relock timer hardcodes `snapshot.read_only = true` on expiry
- **Severity:** `LOW` | **Lens:** Live-Cluster K8s Correctness
- **Location:** `crates/clustivo-core/src/real_ops.rs:4035-4037`
- **Root Cause:** On Break-Glass timer expiry, `entry.snapshot.read_only = true;` unconditionally marks the cached snapshot read-only even if the user later toggled `cluster_overrides[cid].read_only = false` during the window.
- **Concrete Fix:** Recompute `SafetyGuard::is_effective_read_only_with_break_glass(&cid_bg, &cfg, &bg_store, expired_now)` using the live `AppConfig` instead of hardcoding `true`.

### DR-49 — Process-global mutable `SNAPSHOT_ACTIVE_DIFF_IDX` static leaks state across cluster switches
- **Severity:** `LOW` | **Lens:** GUI State Hygiene
- **Location:** `crates/clustivo-gui/src/views/timeline.rs:19`
- **Root Cause:** Storing the active snapshot diff index in a process-global `AtomicUsize` instead of `GuiState` leaks selection indices across cluster switches and snapshot diff refreshes.
- **Concrete Fix:** Move `snapshot_active_diff_idx: Option<usize>` into `GuiState` and reset it on cluster switch and `DiffConfigSnapshots` updates.

### DR-50 — Minor CLI `--web-server` / `--daemon-socket` consistency gaps
- **Severity:** `LOW` | **Lens:** Headless `--no-default-features` CLI
- **Location:** `crates/clustivo-gui/src/cli.rs:902-932, 986-997`
- **Root Cause:** `run_web_server_foreground` skips `real.apply_session_overrides(None, web_cfg.read_only)` when falling back via `connect_cli_or_fallback_with_paths` (`:923`), unlike the `--daemon-socket` (`:919`) and `--no-daemon` (`:927`) paths; and the explicit `--daemon-socket` branches (`:908-921, :986-997`) bypass `cfg.daemon_enabled` and `CLUSTIVO_NO_DAEMON`.
- **Concrete Fix:** Route both paths through `connect_cli_or_fallback_with_paths` (which already honors `CLUSTIVO_DAEMON_SOCKET` set in `main.rs:284`) and enforce `web_cfg.read_only` uniformly on standalone fallback.

---

## Appendix — Cross-Reference to `v2-verifier` (`#273`) Failing `clustivo-gui` Tests

In `#273`, 7/8 workspace gates passed (`fmt`, `typos`, `taplo`, `clippy` workspace & headless, `nextest` headless 55/55, `cargo deny`), while `cargo nextest --workspace` reported 6 failures (741/747 passed), all inside `clustivo-gui`:
1. `state.rs:7953` (`r2_d1_gui_action_command_dispatches_and_update_deferral_gate`): missing `CoreCommand::StopLogStream` dispatch assertion.
2. `state.rs:8230` (`round2_d2_specialized_views_png_helm_trivy_wasm_traffic_and_settings`): missing `CoreCommand::RunTrivyScan { target_image: Some("nginx:1.27"), include_sbom: true, .. }` assertion.
3. `error_logs_view_audit.rs:268` (`shard_3_shell_entry_points_unread_badge_and_settings_card`): `nav-view-ErrorLogs` overflows `1280x800` at `y = 852` — **directly explained by `DR-39`** (`shell.rs:1930-1960` adding 11 insight items to the non-scrollable sidebar).
4. `round5_feature_coverage.rs:864` (`cov09_tray_toggle_quick_switcher_render_and_update_quit_close_bypass`): quick switcher text missing `"2 connected"` / `"3 port-forwards"`.
5. `round5_feature_coverage.rs:1518` (`cov21_helm_values_schema_form_edits_sync_yaml_into_install_and_upgrade`): `synced_yaml` missing `"service.type: LoadBalancer"`.
6. `round5_feature_coverage.rs:1395` (`cov19_synchronized_time_cursor_across_promql_timeline_and_logs`): missing `"Pinned @{cursor_ts}"` cursor indicator.

# Code Review Round 4 — `crates/clustivo-gui` & `crates/clustivo-i18n`

- **Commit:** `cfef143`
- **Scope:** Full adversarial audit of every file in `crates/clustivo-gui/` (`src/**`, `tests/**`, `build.rs`, `Cargo.toml`) and `crates/clustivo-i18n/` (`src/**`, `Cargo.toml`), cross-referenced against `AGENTS.md`, `docs/FEATURES.md`, `crates/clustivo-core`, and `crates/clustivo-types`.
- **Categories Audited:**
  1. Rune `GuiState` state-machine, lifecycle & `SafetyGuard` UI flows
  2. Unbounded memory & buffer growth
  3. Responsive layout (`960x620` & `1280x800`), 4 themes & visual polish
  4. Keyboard shortcuts, focus traps & `AccessKit` accessibility
  5. `clustivo-i18n` & multilingual UX (`EN` + `VI`)
  6. CLI, headless mode (`--no-default-features`) & updater UI flows

---

## Executive Summary

| Severity | Count | Findings |
|---|---:|---|
| **CRITICAL** | **3** | `GUI-01`, `GUI-02`, `GUI-03` |
| **HIGH** | **12** | `GUI-04`, `GUI-05`, `GUI-06`, `GUI-07`, `GUI-08`, `GUI-09`, `GUI-10`, `GUI-11`, `GUI-12`, `GUI-13`, `GUI-14`, `GUI-15` |
| **MEDIUM** | **9** | `GUI-16`, `GUI-17`, `GUI-18`, `GUI-19`, `GUI-20`, `GUI-21`, `GUI-22`, `GUI-23`, `GUI-24` |
| **LOW** | **3** | `GUI-25`, `GUI-26`, `GUI-27` |
| **Total** | **27** | 2 clean non-overlapping fix tracks |

### Verified Strong Controls (No Defect Found)
- **Panic hygiene:** Zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `unreachable!()` calls in non-test production code across `crates/clustivo-gui/src/` and `crates/clustivo-i18n/src/`.
- **i18n catalog integrity:** `crates/clustivo-i18n/src/tables.rs` contains 377 keys with 100% `EN`↔`VI` key parity and placeholder parity enforced by unit tests; zero invalid `tr()` / `tr_fmt()` / `tr_plural()` keys exist in `crates/clustivo-gui/src/`.
- **Secret edit-buffer zeroization:** `GuiWidgets::drop` (`crates/clustivo-gui/src/widgets.rs:192-198`) zeroizes `secret_edit_scratch`, `secret_new_val_edit`, and `settings_proxy_password_edit`; `AddNetworkProxyProfile` zeroizes the proxy password buffer after moving it into `RedactedSecret`.
- **Async task & backpressure discipline:** `GuiTaskManager` (`crates/clustivo-gui/src/task_manager.rs`) enforces per-session FIFO terminal input queues, drops `rx` before awaiting cancelled producers, and coalesces duplicate `TerminalFrameUpdated` / `MetricsUpdated` events within 60ms drain batches.
- **Export path sanitization:** `sanitize_export_filename` and `default_export_path` (`crates/clustivo-gui/src/state.rs:64-101`) strip path traversal, Windows drive prefixes, and path separators safely.

---

## CRITICAL Findings

### GUI-01 — Headless `--snapshot` permanently hangs against live clusters and can deadlock on bounded `mpsc::channel`
- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-gui/src/cli.rs:387-420` (`resolve_target_cluster`), `crates/clustivo-gui/src/cli.rs:430-505` (`run_headless_snapshot_with_backend`), `crates/clustivo-gui/src/cli.rs:517-580` (`run_headless_sanitize_with_backend`); cross-ref `crates/clustivo-core/src/real.rs:1217-1330`.
- **Root Cause:**
  1. `RealCoreBackend::execute(CoreCommand::WatchResourceKind)` enters an infinite streaming `loop` until `cancel.cancelled()`. `run_headless_snapshot_with_backend` awaits 6 sequential `WatchResourceKind` calls with a single `CancellationToken` that is never cancelled, and only drains `rx` *after* all 6 `execute` calls return. Against any real cluster, `--snapshot` hangs forever on the very first `WatchResourceKind` (`Node`).
  2. Because `rx` (`mpsc::channel(512)`) is never polled concurrently while `backend.execute(...)` runs, any cluster or sanitize run emitting >512 events deadlocks in `tx.send(...).await` inside `resolve_target_cluster`, `run_headless_snapshot_with_backend`, and `run_headless_sanitize_with_backend`. Existing tests passed only because they ran `--demo` (`MockCoreBackend`).
- **Impact / Repro:** Run `clustivo --snapshot out.json --kubeconfig ~/.kube/config` against any real Kubernetes cluster: the command hangs indefinitely without writing `out.json`.
- **Concrete Fix:** Spawn a concurrent collector task draining `rx` while commands execute. For each `WatchResourceKind` in `run_headless_snapshot_with_backend`, pass a child `CancellationToken` that the collector cancels immediately once the initial `CoreEvent::ResourceBatch { is_reset: true, .. }` for that kind arrives (with a bounded per-kind timeout). Drain `rx` concurrently in `resolve_target_cluster` and `run_headless_sanitize_with_backend` as well, and add a regression test with a mock backend that stays open until `cancel.cancelled()`.

### GUI-02 — Explicit `--kubeconfig <missing-path>` silently falls back to mock demo data (exit `0`), and CLI parser silently ignores invalid flags
- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-gui/src/cli.rs:55-146` (`CliArgs::parse_from`), `crates/clustivo-gui/src/cli.rs:212-227` (`has_available_kubeconfig`), `crates/clustivo-gui/src/cli.rs:377-385` (`build_headless_backend`), `crates/clustivo-gui/src/main.rs:167-186`.
- **Root Cause:**
  1. Both `build_headless_backend` (`cli.rs:378`) and GUI startup (`main.rs:169`) check `if cli.demo || !has_available_kubeconfig(cli.kubeconfig.as_ref())` and silently instantiate `MockCoreBackend`. When a user or CI pipeline explicitly passes `--kubeconfig /nonexistent/path` (without `--demo`), Clustivo exports fabricated `prod-us-east` mock resources and exits `0`.
  2. `CliArgs::parse_from` silently ignores unknown flags (`_ => {}`), missing flag values (`--snapshot`, `--sanitize`, `--manifest`, `--diff a.yaml`), and invalid `--theme` / `--lang` values, and provides no `--help` / `-h` output.
- **Impact / Repro:** `clustivo --snapshot out.json --kubeconfig /does/not/exist` writes fake mock data and returns exit code `0`; `clustivo --snpshot out.json` silently launches the GUI instead of failing fast.
- **Concrete Fix:** Change `CliArgs::parse_from` to return `Result<CliArgs, String>` (or a dedicated enum with `Help`), rejecting unknown flags, missing required arguments, and invalid `--theme`/`--lang` values with non-zero exit (`2`) and usage text on `stderr`. When `cli.kubeconfig.is_some()` and `!cli.demo` and the path does not exist, fail with a clear error on `stderr` and exit `1` instead of falling back to `MockCoreBackend`.

### GUI-03 — Argo CD `"Sync…"` button ignores the clicked Application and always targets `apps.first()` (or fabricated `argocd/payments-app`)
- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-gui/src/views/helm.rs:319`, `crates/clustivo-gui/src/views/helm.rs:415-425`, `crates/clustivo-gui/src/views/helm.rs:439-470`, `crates/clustivo-gui/src/state.rs:1359, 1661`, `crates/clustivo-gui/src/host.rs:3321-3355`.
- **Root Cause:** Every Argo CD `Application` card's `"Sync…"` button dispatches parameterless `GuiAction::OpenArgoSyncDialog`. `render_argo_sync_dialog` (`helm.rs:446-470`) unconditionally picks `apps.first()` — or fabricates `argocd/payments-app` if `apps` is empty — regardless of which Application row was clicked.
- **Impact / Repro:** Open Helm & GitOps -> GitOps Apps with >= 2 Argo CD Applications, click `"Sync…"` on the 2nd or 3rd Application, toggle `Prune` or `Force`, and confirm: Clustivo mutates the **1st** Application instead of the chosen one.
- **Concrete Fix:** Add `pub argo_sync_target: Option<ObjectKey>` to `GuiState`, carry the clicked `ObjectKey` in `GuiAction::OpenArgoSyncDialog(ObjectKey)` (or set it via a dedicated action before opening), render `render_argo_sync_dialog` strictly for `gui.argo_sync_target` (closing the dialog rather than fabricating `argocd/payments-app` if absent), and clear `argo_sync_target` on close, submit, and cluster switch.

---

## HIGH Findings

### GUI-04 — Global keyboard shortcut hijacking, modal leakage, terminal `Esc` swallow & Linux/Windows `Ctrl+K` collision
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/host.rs:5257-5560` (`handle_key_capture`), `crates/clustivo-gui/src/state.rs:1962-1968, 2710-2785` (`has_other_modal_open`, `request_mutation`), `crates/clustivo-gui/src/views/palette.rs:279-335, 446`.
- **Root Cause:** Five interacting defects in `handle_key_capture`:
  1. `Ctrl+Z` (`host.rs:5395`, Error Zoom) and `Ctrl+B` (`host.rs:5319`, Sidebar toggle) execute *before* `if tx.text_focused()` (`host.rs:5429`), breaking Undo (`Ctrl+Z`) inside the YAML `CodeEditor`, filter input, PromQL editor, AI prompt, and modals.
  2. Bare single-key vim/k9s shortcuts (`:`, `/`, `?`, `j`, `k`, `d`, `y`, `l`, `p`, `s`, `f`, `x`, `Enter`, `Ctrl+D`, `Ctrl+K`) at `host.rs:5429-5558` never check whether a modal (`confirm_modal`, `update_modal_open`, `shortcuts_help_open`, `argo_sync_dialog_open`, `ns_picker_open`) is open. Furthermore, opening `confirm_modal` never focuses `"confirm-typed-name-input"`, so typing a Production resource name while the confirmation modal is visible fires background vim shortcuts (`d`, `s`, `y`, `l`, `p`, `:`).
  3. `Esc` (`host.rs:5258-5295`) intercepts *before* raw TTY forwarding (`host.rs:5298`), preventing `Esc` from reaching `vim`/`less`/`htop` inside the embedded terminal, and omits `argo_sync_dialog_open`, `sidebar_flyout_group`, and `filter_suggest_open` from the dismissal cascade.
  4. Raw TTY forwarding (`host.rs:5298-5312`) checks `palette_mode`, `confirm_modal`, and `update_modal_open`, but omits `shortcuts_help_open`, `argo_sync_dialog_open`, and `ns_picker_open`, leaking keystrokes directly into live Pod shells while those overlays are open.
  5. `Ctrl+K` Force Delete (`host.rs:5548`) is unreachable on Linux & Windows because `mod+k` (`host.rs:5367`) matches `Ctrl+K` first for the Command Palette, yet `views/palette.rs:446` documents `Ctrl+K` as Force Delete.
- **Impact / Repro:** In YAML editor press `Ctrl+Z` -> toggles Error Zoom instead of undoing; open Prod delete modal without clicking the input and type `payments-api` -> triggers `p` (Port-Forward), `y` (YAML), `s` (Scale); open terminal running `vim` and press `Esc` -> closes bottom dock instead of exiting Insert mode.
- **Concrete Fix:** Add `GuiState::has_any_modal_open(&self)` covering `has_other_modal_open() || self.update_modal_open || self.ns_picker_open`. Move `Ctrl+Z` (or rebind Error Zoom to `Ctrl+Shift+Z`/`Alt+Z`) and `Ctrl+B` behind `!tx.text_focused()`; block all table/global single-key shortcuts whenever `has_any_modal_open()` is true; auto-focus `"confirm-typed-name-input"` when `confirm_modal` opens; include `argo_sync_dialog_open`, `sidebar_flyout_group`, and `filter_suggest_open` in `Esc` order while forwarding `Esc` to TTY when terminal is active and no modal/popover is open; guard TTY forwarding with `!gui.has_any_modal_open()`; rebind Force Delete to `Ctrl+Shift+D` across platforms and update `palette.rs:446`.

### GUI-05 — UTF-8 byte-length check in `encode_key_event_to_tty` wraps every Vietnamese/non-ASCII keystroke in bracketed-paste escapes
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/host.rs:5210-5252` (specifically line `5238`: `if s.len() > 1`).
- **Root Cause:** `s.len()` measures UTF-8 byte length rather than Unicode scalar count. Every 2- or 3-byte Vietnamese character (`ă`, `đ`, `ơ`, `ư`, `ế`) satisfies `s.len() > 1`, so single keystrokes are wrapped in `\x1b[200~...\x1b[201~` bracketed paste sequences.
- **Impact / Repro:** Typing Vietnamese (or any non-ASCII UTF-8 character) into an embedded Pod shell or Node Debug terminal injects spurious paste wrappers around every character, breaking shells/editors that do not expect bracketed paste per keystroke.
- **Concrete Fix:** Change `if s.len() > 1` at `host.rs:5238` to `if s.chars().count() > 1`, and add a unit test asserting multi-byte single characters (`"ế"`, `"đ"`) emit raw UTF-8 bytes without `\x1b[200~` while multi-character pastes (`"ls -la"`) keep bracketed paste wrapping.

### GUI-06 — Stale Inspector state leakage across resource switches, Back navigation, minimize/restore & closed-drawer secret retention
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/state.rs:2577-2620` (`open_inspector_local`), `crates/clustivo-gui/src/state.rs:2663-2694` (`restore_minimized_drawer`), `crates/clustivo-gui/src/host.rs:864-868` (`CloseInspector`), `crates/clustivo-gui/src/host.rs:934-950` (`InspectorNavigateBack`), `crates/clustivo-gui/src/host.rs:3497-3527` (`OpenTopologyNodeInNewTab`).
- **Root Cause:**
  1. `open_inspector_local` never clears `yaml`, `yaml_draft`, `triage`, `used_by`, `raw_json`, `diff_*`, `conflict_merge`, `ego_graph`, or `widgets.yaml_editor_edit`, and immediately invokes `sync_form_from_inspector_yaml()` — hydrating Resource B's Form editor with Resource A's stale YAML/JSON before Resource B's fetch completes.
  2. `InspectorNavigateBack` and `OpenTopologyNodeInNewTab` mutate `inspector.key` directly without calling `open_inspector_local`, leaking `decoded_secrets`, `secrets_revealed`, `secret_rows`, `triage`, `raw_json`, and `conflict_merge` across objects.
  3. `CloseInspector` sets `inspector.open = false` without clearing `decoded_secrets`, `secret_rows`, or `sa_kubeconfig_yaml` (retaining plaintext Secret values in memory after closing the drawer, violating `SEC-16`) and discards unsaved YAML drafts silently.
  4. `restore_minimized_drawer` fails to reset stale `raw_json`, `conflict_merge`, `drain_dialog`, `file_browser`, and `resource_form`.
- **Impact / Repro:** Inspect Secret A and click Reveal; navigate via Back or click Deployment B -> Secret A's decoded values / YAML / triage remain visible until async fetch overwrites them, and Deployment B's Form opens pre-populated with Secret A's YAML.
- **Concrete Fix:** Introduce `InspectorState::reset_for_key(key)` that clears all payload/triage/diff/form/file-browser/ego-graph fields and zeroizes `decoded_secrets`, `secret_rows`, and `sa_kubeconfig_yaml` before dispatching `FetchResourceFull`; route `open_inspector_local`, `InspectorNavigateBack`, `OpenTopologyNodeInNewTab`, and `restore_minimized_drawer` through it; clear & zeroize secrets on `CloseInspector` (and warn or prompt if `yaml_editing && yaml_draft != yaml`).

### GUI-07 — Cross-cluster & Ego-Graph state contamination (`TopologyReady`, `PromQlQueryReady`, `MutationCompleted`, `CoreEvent::Error` 409 hijack)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/state.rs:3957-3965` (`MutationCompleted`), `crates/clustivo-gui/src/state.rs:4080-4088` (`TopologyReady`), `crates/clustivo-gui/src/state.rs:4247-4252` (`PromQlQueryReady`), `crates/clustivo-gui/src/state.rs:4526-4573` (`CoreEvent::Error`).
- **Root Cause:**
  1. `CoreEvent::TopologyReady` writes an Inspector 1-hop EgoMap into `cs.topology` (clobbering the main Resource Map) AND writes any cluster's `TopologyReady` into `self.inspector.ego_graph` even if it came from a different cluster.
  2. `CoreEvent::PromQlQueryReady` writes results into `self.active_cluster` instead of the cluster that executed the query — switching clusters mid-query corrupts the newly selected cluster's PromQL panels.
  3. `CoreEvent::MutationCompleted` attributes audit entries to `self.active_cluster` with duplicated `target = &action` instead of the mutated cluster & resource key.
  4. `CoreEvent::Error` forces `inspector.tab = InspectorTab::Diff` and arms `conflict_merge` whenever *any* error message contains `"409"` or `"conflict"` (even Helm/Port-Forward errors or when the Inspector is closed), and never dispatches `FetchResourceFull` to populate `latest_live_yaml` with actual cluster state.
- **Impact / Repro:** Open Inspector -> Ego Map -> switch back to Resource Map view: the full cluster topology has been overwritten with a 1-hop subgraph. Run a slow PromQL query on cluster A, switch to cluster B -> cluster A's metric series appear under cluster B.
- **Concrete Fix:** Distinguish EgoMap vs full topology (`graph.ego_center.is_some()` or a dedicated `TaskSlot::EgoMapBuild` + cluster match check); track `pending_promql_cluster: Option<ClusterId>` (or include `cluster_id` in `PromQlQueryResult`) so results land in the originating cluster; trigger 409 conflict-merge only when an `ApplyYaml` mutation is pending for an open Inspector matching the same key, and immediately trigger `FetchResourceFull` to load true `latest_live_yaml`.

### GUI-08 — Incomplete cluster-switch, tab-switch, disconnect & k9s `:command` lifecycle (leaked watches & skipped RBAC/Control-Plane hydration)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/host.rs:594-698` (`SelectCluster`, `DisconnectCluster`), `crates/clustivo-gui/src/host.rs:1872-1910` (`ExecutePaletteSelected`/`ExecuteK9sCommand`), `crates/clustivo-gui/src/state.rs:2181-2206` (`select_workspace_tab`/`close_workspace_tab`), `crates/clustivo-gui/src/state.rs:3152-3175` (`:ctx`).
- **Root Cause:**
  1. `SelectCluster` only dispatches `ConnectCluster` + `WatchResourceKind`; it never runs `ProbeControlPlane`, `EvaluateRbac`, `InspectTlsCerts`, or `PollMetrics` (only startup `hydrate_cluster` does). Every second cluster switched to keeps `rbac_summary == None`, making RBAC permission checks optimistically `true` forever and leaving Pulse/TLS/Metrics blank.
  2. `DisconnectCluster` never cancels active `ResourceWatch`, `ActiveTableWatch`, `MetricsPoll`, `LogStream`, `Terminal`, or `PortForward` slots for that cluster, nor clears its cached tables.
  3. `ExecuteK9sCommand` / `ExecutePaletteSelected` spawns *every* follow-up command (including `WatchResourceKind` and `ConnectCluster`) in `(TaskSlot::CatalogWatch, SpawnPolicy::AlwaysRun)`, leaking an un-replaced watch task in `concurrent_tasks` on every `:po` / `:deploy` switch and skipping post-connect hydration on `:ctx`.
  4. `select_workspace_tab` updates `active_cluster` without syncing `selected_clusters` (causing table vs header split-brain), `close_workspace_tab` omits updating `active_cluster`/`selected_clusters`, and `SelectCluster` leaves stale `confirm_modal`, `selected_key`, and `hover_*_uid`.
- **Impact / Repro:** Switch from cluster 1 to cluster 2 -> RBAC buttons stay enabled even for read-only users, Pulse stays empty, and issuing `:po` / `:deploy` / `:svc` repeatedly accumulates concurrent watch tasks until disconnect.
- **Concrete Fix:** Route unconnected clusters in `SelectCluster` and `:ctx` through `hydrate_cluster` (or post-connect `ProbeControlPlane` + `EvaluateRbac` + `InspectTlsCerts` + `PollMetrics`), clearing `confirm_modal`, `selected_key`, `argo_sync_target`, and `hover_*_uid`; map each k9s follow-up command to its proper `TaskSlot` + `SpawnPolicy::CancelAndReplace`; cancel all per-cluster slots in `DisconnectCluster`; synchronize `selected_clusters` in `select_workspace_tab` and `close_workspace_tab`.

### GUI-09 — Unbounded memory growth across `GuiState` & `ClusterRuntimeState`
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/state.rs:2161, 2623, 3664-3705, 3732-3835, 4020, 4116-4122, 4288-4325, 4575-4586`, `crates/clustivo-gui/src/widgets.rs:102`.
- **Root Cause:** Multiple state collections grow indefinitely over long sessions:
  1. `CatalogUpdated` (`state.rs:3664-3686`) never prunes removed clusters from `self.clusters` (nor clears stale `active_cluster` / `selected_clusters`), and `ClusterStateChanged(Disconnected)` retains full `resources_by_kind` caches forever.
  2. Incremental `Event` batches (`state.rs:3732-3835`) append to `cs.timeline_entries` and `timeline_uid_index` with no cap, and `TimelineReady` (`state.rs:4116-4122`) overwrites `timeline_entries` without rebuilding `timeline_uid_index` (leaving stale indices).
  3. `logs.lines` caps count at `MAX_LOG_RING_LINES = 5_000` (`state.rs:4575`) but enforces **no byte cap** (`docs/FEATURES.md` `F-07.3` mandates a 64 MiB cap): 5,000 multi-MB JSON log lines can consume gigabytes of RAM.
  4. `ai_messages` (which pushes a *new* message entry per `TextDelta` token instead of appending to the last assistant message!), `ai_tool_notices`, `ai_pending_proposals`, `minimized_drawers` (each holding full YAML), `workspace_tabs`, stopped/errored `port_forwards`, `xray_collapsed`, `capacity_collapsed_ids`, and `widgets.toast_heights` all lack eviction bounds.
- **Impact / Repro:** Leave Clustivo streaming noisy logs/events or chat with the AI panel for an extended session: memory grows linearly without bound, and streaming AI responses render one chat bubble per token.
- **Concrete Fix:** Prune removed clusters in `CatalogUpdated` and clear heavy per-cluster caches on `Disconnected`; cap `timeline_entries` (e.g. `2_000`) and rebuild `timeline_uid_index` on `TimelineReady`; enforce a `64 MiB` tracked byte budget alongside `MAX_LOG_RING_LINES` in `apply_log_chunk`; merge consecutive `AiStreamEvent::TextDelta` chunks into the latest assistant message and cap `ai_messages` (`200`), `ai_tool_notices` (`100`), `minimized_drawers` (`12`), `workspace_tabs` (`20`), and stopped `port_forwards` (`50`); remove dismissed/expired toast IDs from `widgets.toast_heights`.

### GUI-10 — RBAC & `SafetyGuard` UI gate inconsistencies across views and `host.rs`
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/host.rs:1470-1525` (`StartQuickPortForward`), `host.rs:2465-2505` (`InsertYamlTemplate`, `ToggleSecretEditMode`), `host.rs:2626-2645` (`ReadContainerFile`), `host.rs:2940-2950` (`LaunchSavedPortForward`), `host.rs:3579-3595` (`LaunchKubeshark`), `host.rs:4087-4100` (`RunPluginAction`), `crates/clustivo-gui/src/views/table.rs:567`, `crates/clustivo-gui/src/views/inspector.rs:792, 2917, 3451`, `crates/clustivo-gui/src/views/terminal.rs:295-330`.
- **Root Cause:**
  - `StartQuickPortForward` and `LaunchSavedPortForward` do not check `RbacPerm::PortForward`.
  - `ReadContainerFile` does not check `RbacPerm::ExecPods` (despite using Pod exec under the hood).
  - `ToggleSecretEditMode` checks `is_read_only_effective` but omits `RbacPerm::MutateWorkloads`.
  - `RunPluginAction` and `LaunchKubeshark` execute directly without `gui.request_mutation(...)` (bypassing Prod confirmation gates).
  - `views/table.rs:567` and `views/inspector.rs:2917` pass `requires_write: false` for Exec/Attach buttons while `host.rs` enforces `requires_write: true`, creating clickable-but-silently-rejected buttons in Read-Only mode.
  - `views/inspector.rs:3451` leaves ServiceAccount Kubeconfig Export enabled in Read-Only mode (`TokenRequest` is a mutating API call), and `views/inspector.rs:792` (`Dry-Run Diff`) plus `InsertYamlTemplate` flip `yaml_editing = true` while Read-Only is active.
- **Impact / Repro:** Users without `PortForward` or `ExecPods` RBAC permissions still see active actions that fail against the API server; Read-Only users appear able to click Exec/Attach, SA Token export, or YAML templates before hitting contradictory lock behavior.
- **Concrete Fix:** Align all button-enabled predicates in `views/{table,inspector,terminal}.rs` with `host.rs` (`requires_write: true` for Exec/Attach/SA-Export/Form-Sync/Template-Insert); add `RbacPerm::PortForward` to quick & saved port-forward handlers, `RbacPerm::ExecPods` to `ReadContainerFile`, `RbacPerm::MutateWorkloads` to `ToggleSecretEditMode`, and route mutating `RunPluginAction` / `LaunchKubeshark` through `gui.request_mutation(...)`.

### GUI-11 — Broken core interactive workflows (Log `Prev` no-op, fake Log Regex, Main Topology Ego hops no-op, corrupted binary container download, Namespace switch stale non-table views)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/host.rs:706-722` (`SelectNamespace`), `host.rs:1209-1212` (`ToggleLogPrevious`), `host.rs:1594-1620` (`SetTopologyEgoHops`/`SelectTopologyEgoCenter`), `host.rs:2647-2662` (`DownloadContainerFile`), `host.rs:4953, 5014` (`enqueue_view_refresh`), `crates/clustivo-gui/src/state.rs:3093` (`:upgrade`), `crates/clustivo-gui/src/views/logs.rs:307, 668-689` (`matches_query`).
- **Root Cause:**
  1. `ToggleLogPrevious` flips `gui.logs.previous` without restarting `CoreCommand::StartLogStream`.
  2. `SetTopologyEgoHops` and `SelectTopologyEgoCenter` update state fields without dispatching `CoreCommand::BuildTopology`.
  3. `views/logs.rs::matches_query` never compiles or executes a regex for `LogSearchMode::Regex` or Exclude Regex — it only runs substring `.contains()` split on `|`.
  4. `DownloadContainerFile` writes raw Base64 ASCII text (`preview.bytes_base64.as_bytes()`) instead of Base64-decoding when `utf8_preview` is `None`, corrupting every downloaded binary container file.
  5. `SelectNamespace` (and `TogglePreviousNamespace`) only re-watches `active_kind` and never calls `enqueue_view_refresh`, leaving Topology, Helm, XRay, Reachability, Timeline, Pulse, and Security stuck on the old namespace.
  6. `enqueue_view_refresh` (`host.rs:4953, 5014`) and `:upgrade` (`state.rs:3093`) hardcode `hidden_kinds: Vec::new()`, `ego_center: None`, and `target_version: "1.34"`, silently discarding user selections.
- **Impact / Repro:** Click `Prev` in Logs -> live container logs remain unchanged; enter `err.*50[0-9]` in Regex log mode -> zero matches; download a `.tar.gz` or `.png` from Container File Browser -> saved file is corrupt Base64 text; change namespace while viewing Topology -> graph stays frozen on the previous namespace.
- **Concrete Fix:** Restart `StartLogStream` inside `ToggleLogPrevious`; dispatch `BuildTopology` in `SetTopologyEgoHops` & `SelectTopologyEgoCenter`; implement real regex matching (using `regex::RegexBuilder` with a graceful invalid-regex indicator) in `views/logs.rs`; Base64-decode `preview.bytes_base64` in `DownloadContainerFile`; invoke `enqueue_view_refresh` in `SelectNamespace` / `TogglePreviousNamespace`; pass active `topology_kind_bridging`, `topology_ego_*`, and `upgrade_target_version` in `enqueue_view_refresh` and `:upgrade`.

### GUI-12 — WCAG AAA High-Contrast & `StudioLight` Terminal readability failures
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/theme.rs:64-78, 136-232`, `crates/clustivo-gui/src/views/terminal.rs:27-60, 513-534`.
- **Root Cause:**
  1. `views/terminal.rs::ansi_256` hardcodes dark-theme RGB values `[226, 232, 240]` (ANSI 7) and `[255, 255, 255]` (ANSI 15) on `StudioLight`'s light `bg_deep = rgb(234, 238, 244)`, yielding contrast ratios of **1.06:1** and **1.16:1** (virtually invisible terminal text). Additionally, `cell.flags.bold` is ignored when rendering terminal spans.
  2. In `ThemeKind::HighContrast` (intended for WCAG AAA >= 7:1), `Theme::state_role` computes pill backgrounds via linear `bg.mix(fg, 0.16)`, raising background luminance so that contrast drops to **3.28:1** (`prod_lock`), **3.45:1** (`failed`), **3.91:1** (`terminating`), **4.48:1** (`info`), **4.64:1** (`running`), and **4.71:1** (`pending`) — failing WCAG AAA on every semantic role and failing WCAG AA on `failed`/`prod_lock`/`terminating`. (`AdaptiveDark` `failed` is also `3.13:1`; `StudioLight` `pending` is `3.52:1`.)
- **Impact / Repro:** Switch theme to `StudioLight` and open Terminal -> standard white/gray shell output vanishes against the light terminal background. Switch to `HighContrast` -> red/orange status badges fail even WCAG AA readability.
- **Concrete Fix:** Pass `theme.dark` into `ansi_256` with a dedicated high-contrast light-mode ANSI-16 palette (or keep terminal canvas dark with explicit theme tokens) and apply bold font weight (`700.0`) when `cell.flags.bold` is set. In `theme.rs`, tune `HighContrast` pill backgrounds (`stops.bg_deep` or `0.06` mix with brighter foregrounds) to satisfy >= 7.0:1 AAA across all `state_role` badges, tune `AdaptiveDark`/`StudioLight` to >= 4.5:1 AA, and lock this in with a contrast-ratio unit test in `theme.rs`.

### GUI-13 — Vietnamese `.to_ascii_uppercase()` mangling in Sidebar & widespread `clustivo-i18n` bypass (159 unused keys + >260 hardcoded English strings)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/shell.rs:1681, 1715` (`to_ascii_uppercase()`), `crates/clustivo-gui/src/state_models.rs:339-440` (`HeatmapGroupBy::label`, `HeatmapColorBy::label`, `SettingsSubTab::label`), `crates/clustivo-gui/src/main.rs:215, 224`, `crates/clustivo-gui/src/views/{settings.rs,inspector.rs,helm.rs,pulse.rs,capacity.rs,table.rs,timeline.rs,security.rs,topology.rs,port_forward.rs,logs.rs,terminal.rs,palette.rs,ai_panel.rs}`, `crates/clustivo-i18n/src/tables.rs`.
- **Root Cause:**
  1. `shell.rs:1681` and `shell.rs:1715` format sidebar section headers using `.to_ascii_uppercase()`, which only uppercases ASCII letters and leaves Vietnamese diacritics lowercase — mangling `"Khối lượng công việc"` into `"KHốI LượNG CôNG VIệC"` and `"Lưu trữ"` into `"LưU TRữ"`.
  2. 159 of 377 already-translated EN/VI keys in `crates/clustivo-i18n/src/tables.rs` are unused, while >260 user-facing strings across `views/*.rs` and `shell.rs` are hardcoded in English (notably `views/timeline.rs` has **0** `tr()` calls; `views/settings.rs` and `views/inspector.rs` each have >50 hardcoded English labels/buttons/empty states; `SettingsSubTab::label`, `HeatmapGroupBy::label`, and `HeatmapColorBy::label` return static English `&'static str`).
- **Impact / Repro:** Switch language to Vietnamese (`VI`): sidebar headers render broken mixed-case diacritics, and Settings, Timeline, Helm, Inspector, Pulse, Capacity, Security, and Logs remain largely untranslated in English.
- **Concrete Fix:** Replace `.to_ascii_uppercase()` with Unicode-aware `.to_uppercase()` at `shell.rs:1681, 1715`. Wire the 159 existing `clustivo-i18n` keys into `shell.rs` and `views/*.rs`, localize `SettingsSubTab`/`HeatmapGroupBy`/`HeatmapColorBy` via `Language`, and add missing EN/VI catalog keys for remaining user-facing labels.

### GUI-14 — Responsive layout overflow & clipping at `960x620` (unscrollable modals, Reachability Matrix, Hotbar, Inspector OpenAPI split & missing `.flex_wrap().shrink().min_w(0.0)`)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/views/palette.rs:414-540` (`shortcuts-help-modal`), `palette.rs:642-1040` (`auto-update-modal`), `crates/clustivo-gui/src/views/reachability.rs:101-195`, `crates/clustivo-gui/src/shell.rs:919-1075, 1361-1510, 2121-2210`, `crates/clustivo-gui/src/views/inspector.rs:64-155, 1580-1695`, plus `.flex_wrap()` rows in `shell.rs` and `views/{settings,inspector,capacity,reachability,security,timeline}.rs`.
- **Root Cause:**
  1. `shortcuts-help-modal` (`palette.rs:414-540`) has no `max_h` or scroll container; at `620px` height its bottom section clips off-screen. `auto-update-modal` (`palette.rs:642-1040`) sets `max_h(600.0)` with no outer scroll, clipping footer buttons in Vietnamese or at `1.3x` font scale.
  2. `views/reachability.rs:101-195` renders a workload matrix with fixed column widths and no horizontal scroll container, overflowing `960px` whenever >7 workloads exist.
  3. `shell.rs:919-1075` renders the left cluster hotbar without vertical scroll, clipping clusters beyond ~11 entries at `620px` height.
  4. `views/inspector.rs:1580-1695` places a fixed `w(230.0)` OpenAPI schema sidebar beside the YAML editor inside a `300-396px` drawer, squeezing the editor to `140-166px`. `shell.rs:1361-1510` omits truncation on long `ns:` pills in the toolbar, and `shell.rs:2121-2210` uses a fixed `28px` status bar that overflows with longer Vietnamese text.
  5. Across `shell.rs` and `views/*.rs`, 24 `.flex_wrap()` pill/toolbar containers omit `.min_w(0.0)` and 115 omit `.shrink()`, violating the `AGENTS.md` rule (`.flex_wrap().shrink().min_w(0.0)`).
- **Impact / Repro:** At `960x620` (especially in `VI` or `font_scale = 1.25`), modals clip their footer/close actions, the OpenAPI YAML split becomes unusable, and pill bars overflow narrow panes.
- **Concrete Fix:** Add `max_h(540.0)` + vertical scroll to `shortcuts-help-modal` and outer vertical scroll to `auto-update-modal`; wrap the Reachability matrix in horizontal+vertical scroll; add vertical scroll to the hotbar cluster list; truncate the toolbar `ns:` pill (`.truncate().shrink().min_w(0.0)`); stack the OpenAPI panel vertically (or hide behind a toggle) when drawer width < 520px; systematically add `.shrink().min_w(0.0)` to all `.flex_wrap()` rows and `.wrap().w_full().min_w(0.0)` / `.truncate().shrink().min_w(0.0)` to text nodes per `AGENTS.md`.

### GUI-15 — `count_for_kind` zeros all cluster-scoped kinds under a namespace filter & Node/Kind table sort columns silently fall back to `name`
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/state.rs:2399-2414` (`count_for_kind`), `crates/clustivo-gui/src/state.rs:2461-2550` (`filtered_resources`), `crates/clustivo-gui/src/views/table.rs:828, 915-926`; cross-ref `crates/clustivo-types/src/identity.rs:199-206`.
- **Root Cause:**
  1. `NamespaceScope::Named(_).matches(None)` returns `false`, and `count_for_kind` does not check `if kind.namespaced`. Selecting any named namespace shows badge count `0` in the sidebar for every cluster-scoped kind (`Node`, `Namespace`, `PersistentVolume`, `StorageClass`, `ClusterRole`, `IngressClass`).
  2. `views/table.rs:828, 915-926` marks `"node_cpu_bar"`, `"node_mem_bar"`, and `"kind"` columns `.sortable()`, but `filtered_resources` (`state.rs:2461-2550`) has no match arms for those keys — clicking those column headers silently sorts by `name` instead.
- **Impact / Repro:** Select namespace `default` -> sidebar shows `Nodes (0)` and `Namespaces (0)` despite nodes existing; click the `CPU` or `MEM` sort header on the Nodes table -> rows re-sort alphabetically by name instead of resource utilization.
- **Concrete Fix:** In `count_for_kind`, check `!kind.namespaced || self.namespace_scope.matches(r.key.namespace.as_deref())` (matching `filtered_resources`). Add `"node_cpu_bar"`, `"node_mem_bar"`, and `"kind"` sort arms to `filtered_resources` and cover both fixes with unit tests in `state.rs`.

---

## MEDIUM Findings

### GUI-16 — `AskAiAboutResource` fail-open unredacted YAML fallback & stale `raw_json` override while editing
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/host.rs:4400-4435`.
- **Root Cause:** `AskAiAboutResource` passes `gui.inspector.raw_json.as_ref()` to `format_resource_export` even when `gui.inspector.yaml_editing == true` (ignoring the user's in-progress YAML draft), and falls back via `.unwrap_or(raw_yaml)` to **unredacted** `raw_yaml` if `format_resource_export` fails to parse (e.g., malformed YAML draft on a Secret).
- **Impact / Repro:** Edit a Secret or manifest with a syntax error and click `"Ask AI"` -> the unredacted raw YAML buffer is sent directly into the AI prompt context; valid unsaved YAML edits are ignored in favor of stale `raw_json`.
- **Concrete Fix:** When `gui.inspector.yaml_editing` is true, pass `None` for `raw_json` so the active draft is sanitized, and change the error fallback from `.unwrap_or(raw_yaml)` to `.unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&raw_yaml))`.

### GUI-17 — Duplicate Rune element keys & post-deletion ID collisions
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/shell.rs:1694, 1786`, `crates/clustivo-gui/src/views/helm.rs:804, 838`, `crates/clustivo-gui/src/views/ai_panel.rs:202, 212`, `crates/clustivo-gui/src/host.rs:3497, 3861`.
- **Root Cause:**
  - `shell.rs:1694, 1786` key sidebar items by `nav-kind-{plural}` / `nav-crd-{plural}`, which collide whenever two CRDs share a plural across different API groups.
  - `views/helm.rs:804, 838` key chart rows by chart name alone, colliding when two Helm repos publish identically named charts.
  - `views/ai_panel.rs:202, 212` use static element keys inside a per-message loop, colliding once >1 message has code/action blocks.
  - `host.rs:3497` (`format!("tab-{}", len + 1)`) and `host.rs:3861` (`format!("proxy-{}", len + 1)`) reuse IDs after any non-final tab or proxy profile is deleted.
- **Impact / Repro:** Delete tab 1 of 2 and open a new tab -> duplicate `tab-2` ID breaks tab selection/closing; multiple AI responses or multi-repo Helm charts exhibit focus/click jitter.
- **Concrete Fix:** Include API group in nav keys (`nav-kind-{group}-{plural}`), repo name in Helm keys (`helm-chart-{repo}-{name}`), message index in AI panel keys, and monotonic `u64` counters on `GuiState` for workspace tab and proxy profile IDs.

### GUI-18 — Synchronous blocking `std::fs::read_to_string` on Rune UI thread & unvalidated FinOps pricing inputs
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/host.rs:4112-4140` (`ImportWorkspacePreset`), `crates/clustivo-gui/src/host.rs:4069-4085` (`SavePricingSheet`).
- **Root Cause:**
  1. `ImportWorkspacePreset` calls blocking `std::fs::read_to_string(&path)` directly on the Rune UI thread with no file-size guard; a large file or slow network mount freezes the UI thread.
  2. `SavePricingSheet` parses floats with `.parse::<f64>()` without checking `val.is_finite() && val >= 0.0`, allowing `NaN`, `inf`, or negative prices to corrupt FinOps cost tables and JSON serialization.
- **Impact / Repro:** Enter `-5` or `NaN` in FinOps pricing settings -> saved pricing sheet produces negative/NaN cluster costs; importing a preset on a stalled NFS/SMB share stalls GUI rendering.
- **Concrete Fix:** Offload preset file reads to a bounded background task (rejecting files > 1 MiB) and validate `v.is_finite() && v >= 0.0` for every pricing field in `SavePricingSheet`, surfacing a validation error toast on invalid input.

### GUI-19 — Bidirectional Form <-> YAML deletion loss, ignored Ingress `service_name` & YAML injection/corruption
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/state_models.rs:1327-1402, 1536-1680` (`apply_resource_form_to_yaml`).
- **Root Cause:**
  1. `if !form.env_pairs.is_empty()` and `if !form.selector_pairs.is_empty()` skip rewriting the YAML section when the user removes the last env var or selector, silently keeping the old entry in YAML.
  2. The Ingress form edits `service_name` in the UI, but `apply_resource_form_to_yaml` never writes `service_name` back to the manifest.
  3. Values containing `\`, `\n`, `#`, `[`, `{`, or leading/trailing spaces are interpolated into raw YAML strings without proper escaping/quoting, producing invalid or injected YAML.
- **Impact / Repro:** Remove the only environment variable in the Resource Form and click Apply -> the deleted env var remains in the applied YAML; enter an env value containing a newline or `#` -> YAML parse fails or injects unintended keys.
- **Concrete Fix:** Rewrite empty env/selector sections explicitly (removing stale entries or emitting `[]`/`{}`), persist Ingress `service_name` into `backend.service.name`, and serialize form edits through `serde_yaml` (or proper YAML double-quoted escaping) instead of string interpolation.

### GUI-20 — Command Palette selection invisible past item 14 & floating popovers lack click-outside dismissal
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/views/palette.rs:124`, `crates/clustivo-gui/src/host.rs:1859`, `crates/clustivo-gui/src/shell.rs:885, 1118, 1230`.
- **Root Cause:**
  1. `views/palette.rs:124` slices displayed results with `.take(14)`, whereas `host.rs:1859` lets `ArrowDown` advance `palette_selected_idx` across all 30+ matches — the highlight disappears below item 14 while `Enter` still executes the invisible off-screen item.
  2. Floating popovers (`hotbar-quick-menu`, `sidebar-flyout`, `ns-picker-popover`) at `shell.rs:885, 1118, 1230` have no click-outside backdrop to dismiss them, and `hotbar-quick-menu` pins at fixed `y = 70.0` regardless of which cluster row was clicked.
- **Impact / Repro:** Press `Ctrl+K` and hold `Down` 16 times -> no item appears highlighted, pressing `Enter` runs an unseen command; click a cluster quick-menu near the bottom of the hotbar -> menu floats at the top and cannot be dismissed by clicking the canvas.
- **Concrete Fix:** Render a windowed slice of palette items centered/scrolled around `palette_selected_idx` (or scroll the list container to keep the selected index visible); add a transparent click-outside backdrop for open popovers and anchor `hotbar-quick-menu` vertically to the clicked cluster index (clamped within viewport height).

### GUI-21 — Missing `AccessKit` roles and accessible labels on interactive controls & icon-only buttons
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/shell.rs:937` (`hotbar-brand`), `crates/clustivo-gui/src/views/inspector.rs:329, 2102`, `crates/clustivo-gui/src/views/reachability.rs:188`, `crates/clustivo-gui/src/views/rbac.rs:220`, `crates/clustivo-gui/src/views/topology.rs:993`, `crates/clustivo-gui/src/views/xray.rs:224`, plus icon-only glyph buttons (`"⧉"`, `"×"`, `"+"`, `"−"`, `"«"`, `"»"`).
- **Root Cause:** Multiple clickable cards/cells/glyph buttons attach `.on_click(...)` without `.a11y_role(Role::Button)` or localized `.a11y_label(...)`. Screen readers announce raw Unicode symbols (`"⧉"`, `"«"`) or unlabeled generic containers.
- **Impact / Repro:** Inspect the accessibility tree with an `AccessKit` consumer or keyboard/screen-reader audit -> sidebar collapse, inspector minimize/close, zoom +/-, reachability cells, RBAC rows, and XRay nodes lack descriptive labels or button roles.
- **Concrete Fix:** Attach `.a11y_role(Role::Button)` and localized `.a11y_label(tr(lang, ...))` to every interactive clickable container and glyph-only button, and assert non-empty accessible labels for interactive elements in `tests/shell_audit.rs`.

### GUI-22 — Fabricated/placeholder operational metrics & improperly scoped resource controls
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/views/fleet.rs:189`, `crates/clustivo-gui/src/views/topology.rs:536, 736`, `crates/clustivo-gui/src/views/terminal.rs:176`, `crates/clustivo-gui/src/views/inspector.rs:3514`.
- **Root Cause:**
  1. `views/fleet.rs:189` displays fabricated Popeye scores (`92%` / `74%`) when a cluster has not been scanned or is disconnected.
  2. `views/topology.rs:536` renders a hardcoded `ProgressCircle::new(0.88)` and a non-interactive `"scale ±"` badge, and `topology.rs:736` hardcodes `pane = [920.0, 500.0]` regardless of actual viewport width/height.
  3. `views/terminal.rs:176` (`+ Node Debug`) silently targets `nodes.first()` (or fabricated `"node-1"`) with no node picker.
  4. `views/inspector.rs:3514` renders Deployment/CronJob/Pod mutation buttons on non-applicable kinds (`ConfigMap`, `Secret`, `Node`, `Service`).
- **Impact / Repro:** Operators see misleading `92%` health / `88%` progress gauges on unscanned clusters, trigger Node Debug on an unintended node, or see `"Rollout Restart"` / `"Trigger Job"` controls on a `ConfigMap`.
- **Concrete Fix:** Display `"—"` (unscanned) in Fleet until a real Popeye scan exists; derive Topology's health indicator from real node/workload health (or omit placeholder `0.88`) and use live viewport bounds; disable `+ Node Debug` when no node is selected (or open a node selector); gate Inspector action buttons strictly by `key.kind`.

### GUI-23 — Visual layout audit test coverage gaps (zero bounding-box overflow assertions, zero `VI` / font-scale / modal coverage)
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/tests/visual_layout_audit.rs:24-75`, `crates/clustivo-gui/tests/shell_audit.rs`.
- **Root Cause:** `visual_layout_audit.rs` mounts scenes and checks that rendering does not panic, but never asserts that child bounding boxes stay within the `960x620` viewport (horizontal/vertical overflow), never tests `Language::Vi` or `font_scale = 1.3`, and omits `confirm_modal`, `shortcuts_help_modal`, `argo_sync_dialog`, floating popovers, `audit-dock-view`, and Inspector `Yaml` / `Secrets` / `Files` / `Actions` / `EgoMap` tabs at `960x620`.
- **Impact / Repro:** All layout regressions in `GUI-14` passed CI green because the visual audit never verified bounds containment or Vietnamese text expansion.
- **Concrete Fix:** Add sharded parallel-safe layout tests (each well under `30s` per `AGENTS.md`) asserting bounding-box containment inside `960x620` across `EN` + `VI`, `font_scale = 1.25`, all 4 themes, every modal/popover, and all Inspector tabs.

### GUI-24 — IPv6 Port-Forward URL malformation & log timestamp timezone stripping / unchecked arithmetic
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/views/port_forward.rs:247`, `crates/clustivo-gui/src/state_models.rs:1713-1767` (`parse_log_timestamp_epoch_ms`).
- **Root Cause:**
  1. `views/port_forward.rs:247` formats `"http://{}:{}", pf.local_bind, pf.local_port`, producing invalid `http://::1:8080` (missing `[...]` brackets) whenever `local_bind` is an IPv6 address.
  2. `state_models.rs:1713-1767` strips `+HH:MM` / `-HH:MM` RFC 3339 timezone offsets without adjusting epoch milliseconds (skewing Time-Cursor Sync between Logs and Events by hours) and uses unchecked `i64` multiplication on parsed timestamp fields.
- **Impact / Repro:** Start a port-forward bound to `::1` and click Open URL -> OS/browser fails to open malformed URL `http://::1:8080`; view logs with non-UTC RFC 3339 timestamps -> Time-Cursor Sync jumps to the wrong window.
- **Concrete Fix:** Bracket IPv6 hosts in `port_forward.rs` (`if host.contains(':') && !host.starts_with('[') { format!("[{host}]") }`). Parse RFC 3339 offsets properly (e.g., via `chrono::DateTime::parse_from_rfc3339` or checked offset math) in `parse_log_timestamp_epoch_ms` with unit tests for `+07:00`, `-05:00`, `Z`, and overflow inputs.

---

## LOW Findings

### GUI-25 — Settings Updates tab UX polish (raw seconds age & hidden Cancel during verification)
- **Severity:** `LOW`
- **Location:** `crates/clustivo-gui/src/views/settings.rs:1353-1460`.
- **Root Cause:** The last-checked timestamp formats raw seconds (`"{}s ago"`, displaying `"36000s ago"` after 10 hours instead of `format_age`), and `is_downloading` checks only `UpdateState::Downloading` while omitting `UpdateState::Verifying`, hiding the Cancel/progress affordance during SHA-256 verification.
- **Impact / Repro:** Leave the app open for several hours and open Settings -> Updates: displays awkward `"28800s ago"`.
- **Concrete Fix:** Format elapsed seconds using `clustivo_i18n::format_age` (or localized relative duration) and include `UpdateState::Verifying` in the active transfer/cancel state predicate.

### GUI-26 — `--screenshot <unknown-scene>` silently renders the default scene and exits `0`
- **Severity:** `LOW`
- **Location:** `crates/clustivo-gui/src/main.rs:89-125`, `crates/clustivo-gui/src/preview.rs:758-1015` (`apply_scene_preset`).
- **Root Cause:** `apply_scene_preset` has a catch-all `_ => { state.active_view = ActiveView::Workloads; }`, and `main.rs` never validates `--screenshot <scene>` against the known scene list before rendering.
- **Impact / Repro:** A typo like `clustivo --screenshot worklods out.png` silently writes a default Workloads PNG and exits `0`, masking broken screenshot scripts/CI jobs.
- **Concrete Fix:** Validate `scene_id` against `PREVIEW_SCENES` (or return `Result<(), String>` from `apply_scene_preset`), printing valid scene IDs to `stderr` and exiting `2` on unknown scene names.

### GUI-27 — `clustivo-i18n` ellipsis inconsistency (`...` vs `…`) & raw `{:?}` enum variants in UI chips
- **Severity:** `LOW`
- **Location:** `crates/clustivo-i18n/src/tables.rs:590`, `crates/clustivo-gui/src/views/{settings.rs:602,828; promql.rs:372; security.rs:314; capacity.rs:288,407}`.
- **Root Cause:** Some catalog entries mix ASCII `"..."` with typographic `"…"` (`tables.rs:590`), and several view chips interpolate Rust enum Debug representations via `format!("{:?}", variant)` directly into user-visible badges (exposing unlocalized PascalCase identifiers like `ClusterAdmin`, `ReadOnly`, `HttpProxy`).
- **Impact / Repro:** Users in both EN and VI see raw Rust enum names in Settings, PromQL, Security, and Capacity chips.
- **Concrete Fix:** Standardize ellipsis style across `tables.rs` and replace all user-visible `{:?}` enum formatting with localized label helpers backed by `clustivo-i18n`.

---

## Parallel Fix Partition (2 Non-Overlapping Tracks)

Both tracks own strictly disjoint file sets so two fix workers can execute in parallel with zero merge conflicts.

### Track A — Core GUI State, Host/Shortcuts, Memory, CLI & `clustivo-i18n` Catalog
- **Owned Files (exact list):**
  - `crates/clustivo-gui/src/cli.rs`
  - `crates/clustivo-gui/src/main.rs`
  - `crates/clustivo-gui/src/preview.rs`
  - `crates/clustivo-gui/src/state.rs`
  - `crates/clustivo-gui/src/state_models.rs`
  - `crates/clustivo-gui/src/host.rs`
  - `crates/clustivo-gui/src/task_manager.rs`
  - `crates/clustivo-gui/src/widgets.rs`
  - `crates/clustivo-i18n/src/lib.rs`
  - `crates/clustivo-i18n/src/format.rs`
  - `crates/clustivo-i18n/src/tables.rs`
- **Assigned Findings:**
  - `GUI-01` (headless `--snapshot`/`--sanitize` concurrent `rx` drain & child-token cancellation)
  - `GUI-02` (strict CLI parser + fail-closed explicit `--kubeconfig`)
  - `GUI-03` (state/host half: add `argo_sync_target: Option<ObjectKey>` + `GuiAction::OpenArgoSyncDialogFor(ObjectKey)` keeping `OpenArgoSyncDialog` or coordinating signature)
  - `GUI-04` (host keyboard capture, `has_any_modal_open()`, confirm input auto-focus, TTY `Esc`/modal guard, `Ctrl+Shift+D` Force Delete)
  - `GUI-05` (`encode_key_event_to_tty` `s.chars().count() > 1`)
  - `GUI-06` (`InspectorState::reset_for_key`, secret zeroization on close/switch)
  - `GUI-07` (`TopologyReady` ego vs full split, `PromQlQueryReady` cluster targeting, `MutationCompleted`, scoped 409 conflict merge)
  - `GUI-08` (cluster-switch hydration, `DisconnectCluster` slot cancellation, k9s `TaskSlot` mapping, tab `selected_clusters` sync)
  - `GUI-09` (cluster pruning, timeline cap & index rebuild, 64 MiB log byte cap, AI `TextDelta` coalescing & caps, `toast_heights` eviction)
  - `GUI-10` (host-side RBAC & `request_mutation` gates)
  - `GUI-11` (host/state half: `ToggleLogPrevious`, `BuildTopology` on ego changes, Base64 decode in `DownloadContainerFile`, `enqueue_view_refresh` on namespace switch & live state params)
  - `GUI-13` (catalog half: localized `SettingsSubTab`/`HeatmapGroupBy`/`HeatmapColorBy` helpers + any missing EN/VI keys in `tables.rs` + `main.rs` updater title)
  - `GUI-15` (`count_for_kind` cluster-scoped guard + `filtered_resources` sort arms)
  - `GUI-16` (`AskAiAboutResource` fail-closed redaction & active draft)
  - `GUI-17` (monotonic tab & proxy ID counters in `host.rs`/`state.rs`)
  - `GUI-18` (async bounded preset import + finite non-negative pricing validation)
  - `GUI-19` (Form <-> YAML deletion, Ingress `service_name`, safe YAML escaping)
  - `GUI-24` (state_models half: RFC 3339 offset + checked math in `parse_log_timestamp_epoch_ms`)
  - `GUI-26` (`--screenshot` unknown scene validation)
  - `GUI-27` (`tables.rs` ellipsis normalization)

### Track B — Theme, Shell, Views, AccessKit, i18n Wiring & Visual Layout Tests
- **Owned Files (exact list):**
  - `crates/clustivo-gui/src/theme.rs`
  - `crates/clustivo-gui/src/shell.rs`
  - `crates/clustivo-gui/src/views/*.rs` (all 24 view modules)
  - `crates/clustivo-gui/tests/shell_audit.rs`
  - `crates/clustivo-gui/tests/visual_layout_audit.rs`
- **Assigned Findings:**
  - `GUI-03` (view half: `views/helm.rs` pass clicked `ObjectKey` and render dialog strictly for `gui.argo_sync_target`)
  - `GUI-04` (view half: `views/palette.rs` update Force Delete shortcut text to `Ctrl+Shift+D`)
  - `GUI-10` (view half: align `requires_write` / RBAC button disable predicates in `views/{table,inspector,terminal}.rs`)
  - `GUI-11` (view half: real regex matching & invalid-regex indicator in `views/logs.rs`)
  - `GUI-12` (WCAG AAA `HighContrast` & AA `AdaptiveDark`/`StudioLight` `theme.rs` tokens + light-mode `ansi_256` & bold weight in `views/terminal.rs` + contrast unit tests)
  - `GUI-13` (view/shell half: `.to_uppercase()` in `shell.rs:1681, 1715` + wire all 159 existing `clustivo-i18n` keys across `shell.rs` & `views/*.rs`)
  - `GUI-14` (`960x620` modal scrolling, Reachability horizontal scroll, hotbar scroll, toolbar `ns:` truncation, OpenAPI responsive stacking, `.flex_wrap().shrink().min_w(0.0)` sweep)
  - `GUI-17` (view/shell half: unique group+plural nav keys, repo+chart Helm keys, per-message AI panel keys)
  - `GUI-20` (Command Palette sliding viewport window + popover click-outside backdrop & dynamic hotbar menu anchor)
  - `GUI-21` (`AccessKit` roles & localized labels on all interactive controls & glyph buttons)
  - `GUI-22` (remove fabricated Fleet/Topology placeholder metrics, live Topology pane bounds, Node Debug selector, kind-scoped Inspector actions)
  - `GUI-23` (sharded `960x620` bounding-box overflow assertions across `EN`/`VI`, `font_scale`, 4 themes, modals, popovers & Inspector tabs)
  - `GUI-24` (view half: IPv6 bracket formatting in `views/port_forward.rs`)
  - `GUI-25` (Settings Updates `format_age` & `UpdateState::Verifying` cancel affordance)
  - `GUI-27` (view half: replace user-visible `{:?}` enum variants with localized labels)

### Interface Boundary Note (Zero-Conflict Handoff)
- To keep Track A and Track B strictly conflict-free if executed concurrently:
  1. **Argo Sync (`GUI-03`):** Track A adds `pub argo_sync_target: Option<ObjectKey>` and `GuiAction::OpenArgoSyncDialogFor(ObjectKey)` (keeping legacy `OpenArgoSyncDialog` temporarily), then Track B switches `views/helm.rs` to dispatch `OpenArgoSyncDialogFor(app.key.clone())` and read `gui.argo_sync_target` (or Track A lands first in <5 minutes before Track B wires `views/helm.rs`).
  2. **New i18n keys (`GUI-13` / `GUI-27`):** Track B can immediately wire the **159 already-existing** keys in `crates/clustivo-i18n/src/tables.rs` with zero dependency on Track A; any net-new keys added by Track A in `tables.rs` can be wired in a tiny follow-up pass once Track A merges.

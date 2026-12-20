# Deep Feature Correctness, Completeness & Upgrade Audit — Part 1 (Pillars 1–5)

> **Baseline Commit:** `2dfdb52` (`HEAD`)
> **Audit Scope:** Pillars 1–5 (`F-01.1`–`F-01.14`, `F-02.1`–`F-02.7`, `F-03.1`–`F-03.7`, `F-04.1`–`F-04.7`, `F-05.1`–`F-05.8`) — **43 individual features** (14 + 7 + 7 + 7 + 8; zero grouping or skipping)
> **Methodology:** Line-by-line source verification across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui` (`src/` & `tests/`) against acceptance criteria in [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md).

---

## Executive Summary

### Verdict Breakdown by Pillar

| Pillar | Feature Range | Total | `COMPLETE & VERIFIED` | `WORKS WITH GAPS / BUGS` | `DEFERRED` | Concrete `BUG`s | Concrete `GAP`s |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pillar 1:** Cluster Catalog, Multi-Cluster, Cloud Wizards & Network | `F-01.1`–`F-01.14` | 14 | 2 | 12 | 0 | 11 | 27 |
| **Pillar 2:** Dual Navigation Shell, Command Mode & Hotkeys | `F-02.1`–`F-02.7` | 7 | 1 | 5 | 1 | 4 | 12 |
| **Pillar 3:** Virtualized 100k+ Tables & Property Filter DSL | `F-03.1`–`F-03.7` | 7 | 2 | 5 | 0 | 3 | 9 |
| **Pillar 4:** Workloads, Worst-Pod Health & Node Intelligence | `F-04.1`–`F-04.7` | 7 | 1 | 6 | 0 | 4 | 11 |
| **Pillar 5:** Networking, Storage, Secrets, CRDs & Operators | `F-05.1`–`F-05.8` | 8 | 1 | 7 | 0 | 10 | 11 |
| **Total (Pillars 1–5)** | **`F-01.1`–`F-05.8`** | **43** | **7** | **35** | **1** | **32** | **70** |

> **Headline Finding:** Clustivo's Layer 1/Layer 2 core engines (`clustivo-k8s`, `clustivo-analysis`, `clustivo-core`) are remarkably deep, clean, and well-tested. However, line-by-line tracing exposed **32 concrete bugs** (many of them silent key-casing mismatches between `projection.rs` and `clustivo-gui` views that only manifest against **live clusters** rather than mock fixtures) and **70 functional/UX gaps** between [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) and the GUI/wiring layer.

### Top 10 Highest-ROI Quick-Win Upgrades Across Pillars 1–5

| Rank | Feature(s) | Upgrade | Effort | Crates Touched | Impact |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **1** | `F-04.4`, `F-05.1`, `F-05.2` | **Unify `extra_columns` key casing & live Service endpoint indexing:** Fix `"Conditions"` vs `"conditions"` (`table.rs:770`), `"ClusterIP"` vs `"clusterIP"` (`table.rs:1086`), `"Capacity"` vs `"capacity"` (`inspector.rs:3554`), `"Message"` vs `"message"` (`inspector.rs:2747`), and cross-index `EndpointSlice`/`Endpoints` into Service `ready_ratio` in `RealCoreBackend`. | `[Quick Win - S]` | `clustivo-k8s`, `clustivo-core`, `clustivo-gui` | Fixes 5 silent live-cluster data-display bugs immediately. |
| **2** | `F-01.1` | **Fix `catalog_for_config` to merge extra paths + add Settings UI:** Switch `KubeconfigCatalog::from_paths` to `with_extra_paths` for user-configured `kubeconfig_paths` (keeping `from_paths` only for explicit `--kubeconfig` CLI flag) and add a path add/remove editor in Settings. | `[Quick Win - S]` | `clustivo-core`, `clustivo-gui` | Stops custom kubeconfig folders from silently hiding `~/.kube/config`. |
| **3** | `F-01.2` | **Fix duplicated/mislabeled auth badges in Catalog:** Render `entry.auth_provider` directly in `catalog.rs:212-218` instead of unconditionally prefixing `"Exec plugin: "`. | `[Quick Win - S]` | `clustivo-gui` | Eliminates `"Exec plugin: Exec plugin: aws (EKS)"` and `"Exec plugin: Client Cert"`. |
| **4** | `F-05.4` | **Complete `"Used By"` reverse reference scanner:** Extend `real_helpers.rs:354` `compute_used_by_refs` to inspect `ServiceAccount`, `envFrom`, `env.valueFrom`, `initContainers`, `imagePullSecrets`, `projected` volumes, and `Ingress.spec.tls`, plus render an `Orphan` pill when empty. | `[Quick Win - S]` | `clustivo-core`, `clustivo-gui` | Eliminates false-negative "unused" reports on env-mounted Secrets/ConfigMaps. |
| **5** | `F-05.8` | **Forward `MutatingAdmissionPolicy` + bindings in `handle_inspect_webhooks`:** Extend `webhook_objs` in `real_ops.rs:2412-2420` with `mutating_admission_policies` and `mutating_admission_policy_bindings` already fetched by `fetch_admission_webhooks`. | `[Quick Win - S]` | `clustivo-core` | Unlocks K8s 1.32–1.34 `MutatingAdmissionPolicy` live inspection in 4 lines. |
| **6** | `F-04.7` | **Stop hardcoding `v1beta1` for DRA `ResourceSlice` in Pulse:** Aggregate all `resource.k8s.io/*/ResourceSlice` entries in `pulse.rs:264` instead of only `"resource.k8s.io/v1beta1/ResourceSlice"`. | `[Quick Win - S]` | `clustivo-gui` | Fixes `0 DRA ResourceSlices` bug on Kubernetes 1.34 GA clusters. |
| **7** | `F-01.9` | **Fix `socks5h://` classification & make discovered `~/.ssh/config` hosts clickable:** Match `socks5://` and `socks5h://` in `host.rs:4297` and turn `~/.ssh/config` host pills in `settings.rs:716` into 1-click "Add SSH Bastion Profile" buttons. | `[Quick Win - S]` | `clustivo-gui` | Makes SSH bastion profiles actually usable from the GUI. |
| **8** | `F-04.2` | **Include `CronJob` in derived worst-pod health & table columns:** Extend `real.rs:845-910` (`refresh_derived_pod_health`) to traverse `CronJob -> Job -> Pod` and add `CronJob` to `table.rs:892`. | `[Quick Win - S]` | `clustivo-core`, `clustivo-gui` | Brings CronJobs to full worst-pod health parity with Deployments/Jobs. |
| **9** | `F-05.6` | **Replace broken `RolloutRestart` fallback in `RunOperatorQuickAction`:** Map `renew` (cert-manager), `sync` (ESO), `pause`/`resume` (KEDA), and `restart` (KubeVirt) to real CRD annotation/spec patches in `host.rs:5276-5304`. | `[Quick Win - S]` | `clustivo-gui`, `clustivo-core` | Fixes guaranteed API failure when clicking non-start/stop operator quick actions. |
| **10** | `F-03.1`, `F-03.7` | **Fix `watch.rs:396` no-op `managedFields` strip & unify JSONPath CSV export:** Remove `managedFields` under `summary_json["metadata"]` (not top-level) and reuse `clustivo_analysis::export_jsonpath_csv` in `host.rs:2572`. | `[Quick Win - S]` | `clustivo-k8s`, `clustivo-gui` | Cuts watch memory overhead and fixes unescaped CSV exports. |

---

## Pillar 1 — Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles (`F-01.1`–`F-01.14`)

### `F-01.1` — Multi-File Kubeconfig Discovery & Live Watch

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/kubeconfig.rs:124-289` (`KubeconfigCatalog`, `discover_files`, `load_resolved_contexts`, `start_watcher`, `KubeconfigWatcher`), `crates/clustivo-platform/src/os_utils.rs` (`split_kubeconfig_env`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_helpers.rs:42-48` (`catalog_for_config`), `crates/clustivo-core/src/real.rs:474-579` (`start_kubeconfig_watcher`, debounced `run_kubeconfig_watcher_loop`), `crates/clustivo-core/src/real.rs:1132-1170` (`handle_reload_kubeconfigs`), `crates/clustivo-core/src/real.rs:3929` (`watch_kubeconfig_catalog`).
   - **GUI View / Action:** `crates/clustivo-gui/src/host.rs` (`spawn_initial_hydration` dispatches `ReloadKubeconfigs` + catalog watcher), `crates/clustivo-gui/src/views/catalog.rs:344` (empty state references Settings kubeconfig paths).
   - **Verified Tests:** `crates/clustivo-k8s/src/kubeconfig.rs:1106` (`catalog_loads_multiple_files_read_only`), `crates/clustivo-k8s/tests/fakekube_integration.rs:25` (`kubeconfig_load_connect_discovery_and_legacy_fallback`), `crates/clustivo-core/tests/real_backend_e2e.rs:799` (`real_backend_e2e_round1_auto_prod_watcher_mutations_sqlite_v2_and_mcp`).
3. **Correctness & Edge-Case Audit:**
   - Read-only ingestion is strictly upheld (never writes to source kubeconfig files), `$KUBECONFIG` splitting is OS-aware, and `notify` watcher debounces rapid editor renames over 120 ms without pinning one-shot command channels.
   - **`BUG-01.1-1`** (`crates/clustivo-core/src/real_helpers.rs:42-48`): When `config.kubeconfig_paths` is non-empty, `catalog_for_config` calls `KubeconfigCatalog::from_paths(paths)` (setting `include_env_defaults: false`), **dropping** `~/.kube/config` and `$KUBECONFIG` instead of merging them with `KubeconfigCatalog::with_extra_paths(paths)`. Adding any extra folder in `config.toml` silently hides the user's default kubeconfig.
   - **`GAP-01.1-1`** (`crates/clustivo-gui/src/views/settings.rs` vs `crates/clustivo-gui/src/views/catalog.rs:344`): The Catalog empty state instructs users to `"add a kubeconfig path in Settings"`, but `settings.rs` has **no UI control** to view, add, or remove `config.kubeconfig_paths`.
   - **`GAP-01.1-2`** (`crates/clustivo-core/src/real.rs:2032-2055`): `handle_save_config` does not restart `kubeconfig_watcher` or trigger a catalog reload when `config.kubeconfig_paths` changes at runtime.
   - **`GAP-01.1-3`** (`crates/clustivo-k8s/src/kubeconfig.rs:167-180`): Directory scanning reads every regular file non-recursively (including `.DS_Store`, `*.bak`, or binary files, generating spurious warn logs) and cannot watch newly created parent directories.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Split `explicit_cli_kubeconfig` (hermetic `from_paths`) from `config.kubeconfig_paths` (merged `with_extra_paths`) and restart the watcher on `SaveConfig` when paths change (`clustivo-core`, `clustivo-k8s`).
   - `[Quick Win - S]` Add a "Kubeconfig Files & Folders" manager card (with native file/folder picker + reload button) in Settings › General or Network (`clustivo-gui`).
   - `[Medium - M]` Filter directory scans cleanly (skip hidden/backup files, optional recursive watch) and surface per-file parse warnings inline in the Catalog header (`clustivo-k8s`, `clustivo-gui`).

---

### `F-01.2` — Catalog Folders, Tags & Auth Security Badges

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/kubeconfig.rs:36-74, 344-450` (`DetectedAuthProvider`, `detect_auth_provider`, `insecure_skip_tls_verify`), `crates/clustivo-types/src/config.rs:106-118` (`ClusterUserSettings`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:1148-1157` (applies `display_name` override and `read_only` flag onto `ClusterCatalogEntry`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/catalog.rs:29-349` (folder filter chips, environment badges, auth/TLS/RO/local-dev badges).
   - **Verified Tests:** `crates/clustivo-k8s/src/kubeconfig.rs:990` (`parses_multi_context_kubeconfig_and_detects_cloud_exec_plugins`), `crates/clustivo-gui/tests/shell_audit.rs:130` (`catalog_fleet_and_updater_inspector_scenes_render_cleanly_at_wide_and_narrow`).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-01.2-1`** (`crates/clustivo-gui/src/views/catalog.rs:212-218`): `entry.auth_provider` already contains formatted strings from `DetectedAuthProvider::display_badge()` (`"Exec plugin: aws (EKS)"`, `"Client Cert"`, `"Bearer Token"`, `"Basic Auth"`). `catalog.rs:215` unconditionally wraps it with `format!("{}: {auth}", tr(lang, "catalog.exec_plugin_badge"))`, rendering **`"Exec plugin: Exec plugin: aws (EKS)"`** for exec plugins and **falsely labeling static certs/tokens** as **`"Exec plugin: Client Cert"`** / **`"Exec plugin: Bearer Token"`**!
   - **`GAP-01.2-1`** (`crates/clustivo-gui/src/views/catalog.rs`, `crates/clustivo-gui/src/views/settings.rs`): There is **no GUI editor** to set a cluster's custom `display_name`, `folder`, `environment` (`Dev`/`Staging`/`Prod`), `accent_hex` color, or custom icon—users can only edit those fields by hand in `config.toml` (and `ClusterUserSettings` has no `icon` field at all).
   - **`GAP-01.2-2`** (`crates/clustivo-gui/src/views/catalog.rs:29-37, 94-112`): Folders are collected as a flat `BTreeSet<String>` rather than supporting nested folder hierarchies (e.g., `Payments / EU / Prod`) with tree navigation.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Render `entry.auth_provider` verbatim in `catalog.rs:212-218` with distinct styling for exec plugins vs static auth (`clustivo-gui`).
   - `[Medium - M]` Add an inline "Edit Cluster Metadata" popover/drawer on each Catalog card to configure display name, nested folder path, `Dev`/`Staging`/`Prod` tag, accent color swatch, and custom icon glyph persisted via `SaveConfig` (`clustivo-types`, `clustivo-gui`).
   - `[Medium - M]` Render nested folder paths (`a/b/c`) as a collapsible folder tree with per-folder cluster health rollups (`clustivo-gui`).

---

### `F-01.3` — Fault-Isolated Simultaneous Multi-Cluster Pool

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/pool.rs:344-620` (`ClusterPool` using `DashMap<ClusterId, Arc<ClusterSession>>`, per-cluster `connect_epochs` + `connect_cancels`, `ClusterSession::shutdown_async`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:89-116, 1182-1231` (per-cluster `ShardedClusterSnapshot` map `CONC-14`, independent `handle_connect_cluster`, `cleanup_cluster_resources`), `crates/clustivo-gui/src/task_manager.rs` (per-cluster `TaskSlot::ClusterConnect(ClusterId)`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/catalog.rs:306-322`, `crates/clustivo-gui/src/shell.rs:1060-1085` (independent connection dots per Hotbar cluster).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:1618` (`multi_cluster_pool_isolates_401_and_unreachable_failures_from_healthy_cluster`), `crates/clustivo-k8s/tests/concurrency_regressions.rs:1025` (`pool_disconnect_during_in_flight_connect_does_not_resurrect_session`).
3. **Correctness & Edge-Case Audit:**
   - Verified end-to-end: each cluster owns an isolated `kube::Client`, `DiscoveryCache`, `WatchManager`, `RbacEvaluator`, `PortForwardManager`, `CancellationToken`, and optional `SshTunnelHandle`. A 401/unreachable failure on one cluster transitions only that cluster's state without blocking other connected sessions. Disconnect-during-connect race is guarded cleanly by monotonic `connect_epochs`.
   - Minor note: `ApiRateLimiter` is currently shared pool-wide (tracked under `F-01.12`), so a heavily throttled cluster could consume shared burst tokens from another cluster under extreme QPS.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Isolate `ApiRateLimiter` per `ClusterSession` so a noisy cluster can never starve another cluster's API budget (`clustivo-k8s`).
   - `[Medium - M]` Expose per-cluster session telemetry (active watches, API latency p95, reconnect count, memory footprint) in a Cluster Diagnostics popover (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-01.4` — Simultaneous Multi-Cluster & Multi-Namespace Merged Tables

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-types/src/identity.rs` (`NamespaceScope::All | Named | Multiple`), `crates/clustivo-core/src/real.rs:2261` (`handle_watch_resource_kind` fanning out across `cluster_ids: Vec<ClusterId>`).
   - **GUI State & View:** `crates/clustivo-gui/src/state.rs:1801, 2777, 3826-3842` (`selected_clusters`, `active_table_clusters`, `toggle_multi_cluster`), `crates/clustivo-gui/src/host.rs:837` (`GuiAction::ToggleMultiCluster`), `crates/clustivo-gui/src/views/table.rs:48, 839-856, 1029-1035` (auto-adds `Cluster` and `Namespace` columns when `multi_cluster`), `crates/clustivo-gui/src/shell.rs:1352-1450` (Namespace Picker popover).
   - **Verified Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:251` (`cov02_multi_cluster_multi_namespace_merged_table_and_property_filter_dsl`).
3. **Correctness & Edge-Case Audit:**
   - Multi-cluster merged tables work live (Shift-clicking Hotbar clusters appends to `selected_clusters`, starts parallel `WatchResourceKind`, and merges rows into one sortable virtualized table).
   - **`GAP-01.4-1`** (`crates/clustivo-gui/src/shell.rs:1403-1430`): The Namespace Picker popover only renders single-select `Button`s dispatching `NamespaceScope::Named(ns)` or `NamespaceScope::All`. There are **no multi-select checkboxes** in the UI to construct `NamespaceScope::Multiple(Vec<String>)`, making multi-namespace merging unreachable via GUI!
   - **`GAP-01.4-2`** (`crates/clustivo-gui/src/views/table.rs:1029-1035`): The `cluster` column renders a uniform neutral `chip_pill(&rec.key.cluster_id.0)` (showing raw `cluster_id` slug with FNV hash instead of display name, and not color-coded by cluster accent/environment), and the `namespace` column renders plain muted text instead of a color-coded Namespace chip.
   - **`GAP-01.4-3`** (`crates/clustivo-gui/src/shell.rs:1375-1380`): The Namespace Picker only lists namespaces from `active_cluster_state()`, not the union of namespaces across all clusters in `selected_clusters`.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add checkboxes (or Ctrl/Cmd-click multi-toggle) in `mount_namespace_picker_popover` to toggle `NamespaceScope::Multiple` and merge namespaces across all `selected_clusters` (`clustivo-gui`).
   - `[Quick Win - S]` Render deterministic color-coded Cluster (using `cluster_display_name` + `accent_hex`/env tint) and Namespace chips in `table.rs:1029-1035` (`clustivo-gui`).

---

### `F-01.5` — Cluster Hotbar (Pinned Rail)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Config & State:** `crates/clustivo-types/src/config.rs:514` (`hotbar_cluster_ids`), `crates/clustivo-gui/src/state.rs` (`hotbar_clusters`, `TogglePinHotbar`, `ToggleHotbarMenu`).
   - **GUI View / Action:** `crates/clustivo-gui/src/shell.rs:980-1346` (`render_hotbar`, `mount_hotbar_quick_menu`), `crates/clustivo-gui/src/host.rs:6206-6216` (`Cmd/Ctrl+1..9` Hotbar quick-switch).
   - **Verified Tests:** `crates/clustivo-gui/tests/shell_audit.rs:21` (`workloads_inspector_scene_renders_tree_and_png_via_cpu_painter`).
3. **Correctness & Edge-Case Audit:**
   - Left-edge rail with initials, connection status dots, Prod/RO/LocalDev indicators, `Cmd/Ctrl+1..9` switching, and right-click (`on_secondary_press`) quick menu exposing Connect, Disconnect, Read-Only toggle, Pin/Unpin, and Settings all work cleanly.
   - **`BUG-01.5-1`** (`crates/clustivo-gui/src/shell.rs:1070-1075`): Spec states **Shift-click opens in a split pane**, but `render_hotbar` wires `tx.mods().shift` to `GuiAction::ToggleMultiCluster(cid)` (toggling merged table membership) instead of opening the cluster in a split pane.
   - **`GAP-01.5-1`** (`crates/clustivo-types/src/config.rs:514`, `crates/clustivo-gui/src/shell.rs:980-1105`): Hotbar pins **clusters only** (`Vec<ClusterId>`), with no support for pinning favorite `(cluster, namespace, view)` shortcuts or drag-reordering pinned entries.
   - **`GAP-01.5-2`** (`crates/clustivo-gui/src/shell.rs:1244-1277`): `mount_hotbar_quick_menu` always shows both `Connect` and `Disconnect` buttons (never `Sign in again` when `SignInNeeded`), and clicking `Pin/Unpin` does not close the menu.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Support `Alt+Click` (or explicit merged checkbox) for `ToggleMultiCluster` and restore `Shift+Click` to open the cluster in a split pane, plus show contextual Connect/Disconnect/Reauth in the Hotbar menu (`clustivo-gui`).
   - `[Medium - M]` Generalize `hotbar_items` to support pinned `(cluster, namespace, view/kind)` bookmarks with drag-to-reorder persistence (`clustivo-types`, `clustivo-gui`).

---

### `F-01.6` — Instant Context/Namespace Switcher + Previous Toggle (`-`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **State & Command Mode:** `crates/clustivo-gui/src/state.rs:1800-1803, 3427-3437, 3655-3724, 3810-3858` (`previous_cluster`, `previous_namespace_scope`, `:ns -`, `:ctx -`, `toggle_previous_namespace`).
   - **GUI View / Action:** `crates/clustivo-gui/src/shell.rs:1352-1450` (`mount_namespace_picker_popover` with live search & Previous Namespace button), `crates/clustivo-gui/src/host.rs:905` (`GuiAction::TogglePreviousNamespace`).
   - **Verified Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:361` (`cov04_k9s_ctx_dash_toggles_previous_context_with_unwatch_and_watch`), `crates/clustivo-gui/tests/shell_audit.rs:164` (`icon_rail_toggle_and_raw_tty_key_encoding_and_prev_namespace_rewatch`).
3. **Correctness & Edge-Case Audit:**
   - `:ctx <name>`, `:ctx -`, `:ns <name>`, `:ns all`, `:ns -`, and the searchable toolbar Namespace Picker popover all work and re-subscribe watches cleanly.
   - **`GAP-01.6-1`** (`crates/clustivo-gui/src/host.rs:6226-6306`): There is **no 1-key `-` shortcut** bound in `handle_key_capture` (contrary to `"1-key toggle back to previous context or namespace"`).
   - **`GAP-01.6-2`** (`crates/clustivo-gui/src/shell.rs:1460-1560`, `crates/clustivo-gui/src/state.rs:1343`): The toolbar has a searchable Namespace combobox/popover, but **no toolbar Context combobox** and no `GuiAction::TogglePreviousContext` button/action outside typing `:ctx -`.
   - **`GAP-01.6-3`** (`crates/clustivo-gui/src/shell.rs:1405`): Namespace Picker filter uses plain `.contains()` substring matching rather than fuzzy matching.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Bind bare `-` (and `Shift+-` / `_` for previous context) in `handle_key_capture` when `!tx.text_focused()`, add `GuiAction::TogglePreviousContext`, and make the toolbar cluster title clickable to open a fuzzy Context switcher popover (`clustivo-gui`).
   - `[Quick Win - S]` Upgrade the Namespace Picker search filter to use the same fuzzy scorer as the Command Palette with keyboard Up/Down/Enter navigation (`clustivo-gui`).

---

### `F-01.7` — Per-Cluster Read-Only Mode & Prod Confirmation Guardrails

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Safety Engine:** `crates/clustivo-core/src/safety.rs:1-375` (`SafetyGuard`, `MutationAction`, `ConfirmationLevel`, `is_effective_read_only`, `apply_auto_prod_defaults`, `check_command`, `check_mutation_action`, `record_mutation_audit`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:2199` (`SafetyGuard::check_command(&cmd, &current_cfg)?` at top of `execute_inner`), `crates/clustivo-core/src/plugins.rs:274-315` (read-only & prod gate on plugins), `crates/clustivo-gui/src/cli.rs` (`--read-only` flag).
   - **GUI View / Action:** `crates/clustivo-gui/src/shell.rs:124-132` (3 px crimson Prod top accent bar), `crates/clustivo-gui/src/views/palette.rs:311-443` (`mount_confirm_modal` requiring typed target name), `crates/clustivo-gui/src/state.rs:3162-3310` (`request_mutation`).
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:99, 209, 308, 1078, 3234, 3282, 3575, 3763, 3813, 3852`, `crates/clustivo-core/tests/real_backend_e2e.rs:641, 1214`.
3. **Correctness & Edge-Case Audit:**
   - Excellent defense-in-depth: global `--read-only`, per-cluster read-only, automatic Production read-only inference, typed confirmation on Prod deletes/drains/`NodeDebugShell`/`HelmUninstall`/`ApplyYaml(force_conflicts)` and universal typed confirmation on `ForceDelete`/`ForceFinalize`, plus full SQLite redacted audit trail.
   - **`BUG-01.7-1`** (`crates/clustivo-core/src/safety.rs:80-137` vs `crates/clustivo-types/src/command.rs:607-654`): `CoreCommand::is_cluster_mutation` marks `RunPluginAction`, `DeleteOrphanedResources`, `ResizePodInPlace`, and `UpdatePvcVolumeAttributesClass` as cluster mutations, **but `MutationAction::from_command` omits all 4** (falling into `_ => None`). While `RunPluginAction` currently performs its own manual check in `plugins.rs:274` and the F-20 commands currently return `Unsupported`, `SafetyGuard::check_command` and `SafetyGuard::classify_command` silently return `Ok(())` / `SafeRead` for them—a latent bypass risk as Wave 3 implements F-20 handlers.
   - **`BUG-01.7-2`** (`crates/clustivo-core/src/safety.rs:283-296`): For `ApplyYaml { force_conflicts: true }` in Production when `confirmation_name` is `None`, `expected` evaluates to `Some(cluster_id.as_str())` instead of `yaml_name_owned` (even when `metadata.name` is cleanly extracted), causing the error prompt to ask the user to type the hashed `cluster_id` rather than the resource name.
   - **`GAP-01.7-1`** (`crates/clustivo-gui/src/shell.rs:1532-1547`): Clicking the toolbar `"🔒 RO"` pill toggles `ToggleGlobalReadOnly`, which can confuse operators when the active cluster is locked via *per-cluster* read-only (clicking `"🔒 RO"` turns *on* global RO instead of unlocking the cluster!).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add explicit `MutationAction` variants for `RunPluginAction`, `DeleteOrphanedResources`, `ResizePodInPlace`, and `UpdatePvcVolumeAttributesClass` in `safety.rs:80` and add a compile-time/unit invariant test asserting every `CoreCommand::is_cluster_mutation() == true` maps to `Some(MutationAction)` (`clustivo-core`).
   - `[Quick Win - S]` Prefer `yaml_name_owned.as_deref().or(Some(cluster_id.as_str()))` for `ApplyYaml(force_conflicts)` confirmation prompt and distinguish Global RO vs Cluster RO on the toolbar lock button (`clustivo-core`, `clustivo-gui`).

---

### `F-01.8` — Exec-Plugin Auth, Cert Resilience & SSO Re-Auth Flow

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/kubeconfig.rs:475-875` (`wait_for_interactive_exec_plugin` with 15-min `MAX_INTERACTIVE_EXEC_WAIT`, live stdout/stderr streaming & credential scrubbing), `crates/clustivo-k8s/src/error.rs` (`SignInRequired`, `parse_device_code_hint`, `detect_encrypted_client_key`, `parse_pem_ca_bundle`), `crates/clustivo-k8s/src/network.rs:116-207` (`validate_client_key_not_encrypted_with_base_dir`, `apply_tls_override_to_kube_config`), `crates/clustivo-gui/src/main.rs:25-125` (macOS login-shell `PATH` hydration + Windows `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1`).
   - **Real Backend Handler:** `crates/clustivo-k8s/src/pool.rs:549-572`, `crates/clustivo-core/src/real.rs:1965-2029` (`handle_reauth_cluster`).
   - **GUI View / Action:** `crates/clustivo-gui/src/shell.rs:552-637` (`render_sign_in_banner` with stderr quote, copyable device code, Open Sign-in Page, and 1-click Sign in again), `crates/clustivo-gui/src/views/settings.rs:777-868` (per-cluster CA bundle path override).
   - **Verified Tests:** `crates/clustivo-k8s/src/kubeconfig.rs:1077, 1140-1490`, `crates/clustivo-k8s/tests/fakekube_integration.rs:943` (`exec_plugin_device_code_sso_parser_captures_live_stderr_on_timeout`), `crates/clustivo-core/src/real.rs:4029-4150`.
3. **Correctness & Edge-Case Audit:**
   - Very thorough engineering: live non-deadlocking pipe streaming (>128 lines tested), grandchild-safe cancel, encrypted client key detection with `openssl pkey` guidance, per-cluster CA override, token scrubbing, Windows `CREATE_NO_WINDOW`, and macOS Finder `PATH` hydration.
   - **`BUG-01.8-1`** (`crates/clustivo-k8s/src/pool.rs:549-572` & `crates/clustivo-core/src/real.rs:2002-2007`): On every `connect_with_profile_cancellable`, `pool.rs:552` spawns the exec plugin for a 15-second preflight (`|_| {}` empty callback), discards the returned `token`, and then `kube::Client` spawns the exec plugin a **second** time on the first API request. Worse, `handle_reauth_cluster` runs the exec plugin (15-min window), and on success calls `handle_connect_cluster` which runs it a **second** time (15s preflight) and `kube::Client` runs it a **third** time! For rate-limited SSO plugins or single-use interactive auth prompts, double/triple invocation degrades UX and can trigger duplicate browser/MFA prompts.
   - **`GAP-01.8-1`** (`crates/clustivo-k8s/src/network.rs:160-207`): `SSL_CERT_FILE` / `SSL_CERT_DIR` corporate MITM CA env vars are not explicitly loaded/merged into `kube_config.root_cert` when a kubeconfig already embeds a cluster CA (so corporate TLS proxies intercepting K8s endpoints require setting per-cluster `ca_bundle_path` manually).
   - **`GAP-01.8-2`** (`crates/clustivo-gui/src/views/settings.rs:777-805`): The custom CA bundle path card targets only `active_cluster` (or first cluster), with no cluster selector dropdown to configure CA overrides for disconnected clusters that failed TLS verification before becoming active.
4. **Upgrade Opportunities:**
   - `[Medium - M]` Cache the short-lived `ExecCredential` token/expiration returned by `wait_for_interactive_exec_plugin` and inject it into `kube::Config` (or skip the redundant 15s preflight immediately after `handle_reauth_cluster` succeeds) to eliminate double/triple exec-plugin spawns (`clustivo-k8s`, `clustivo-core`).
   - `[Quick Win - S]` Honor `SSL_CERT_FILE` / `SSL_CERT_DIR` in `apply_tls_override_to_kube_config` when `merge_with_existing_roots` is enabled, and add a cluster selector on the CA Bundle Settings card (`clustivo-k8s`, `clustivo-gui`).

---

### `F-01.9` — Reusable Proxy & SSH Bastion / Coder Network Profiles

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/network.rs:1-600` (`ResolvedNetworkEndpoint`, `SshTunnelSpec`, `SshTunnelHandle`, `wait_until_ready`, `matches_no_proxy`), `crates/clustivo-platform/src/ssh_config.rs:1-555` (`parse_ssh_config_hosts` following `Include`, VS Code Remote-SSH, and Coder aliases).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:942-969` (`resolve_network_profile_and_secret` via `KeychainBackend`), `crates/clustivo-k8s/src/pool.rs:585-625` (spawns & attaches `SshTunnelHandle` onto `ClusterSession`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/settings.rs:514-730` (Proxy profile creation, per-cluster assignment, `~/.ssh/config` scan), `crates/clustivo-gui/src/host.rs:4294-4360` (`AddNetworkProxyProfile`, `AssignClusterNetworkProfile`).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:767` (`ssh_bastion_tunnel_lifecycle_and_rate_limiter_integration`), `crates/clustivo-core/tests/safety_and_mock.rs:3192` (`mock_store_network_profile_secret_validates_and_redacts`), `crates/clustivo-gui/src/state.rs:7253` (keychain secret dispatch test).
3. **Correctness & Edge-Case Audit:**
   - Backend proxy/SSH plumbing (`-N -D`, `--` flag-injection guard, `ExitOnForwardFailure=yes`, 8 KiB stderr ring, TCP readiness probe, CIDR/IPv6 `NO_PROXY`, keychain storage) is solid.
   - **`BUG-01.9-1`** (`crates/clustivo-gui/src/host.rs:4297-4306`): `AddNetworkProxyProfile` checks only `url.trim().starts_with("socks5://")`. Passing `socks5h://127.0.0.1:1080` misclassifies it as `NetworkTransport::HttpProxy`!
   - **`GAP-01.9-1`** (`crates/clustivo-gui/src/views/settings.rs:540-585, 688-724`):
     1. Discovered `~/.ssh/config` hosts render as **non-interactive `chip_pill`s** (capped at 12)—there is **no UI to create an `SshBastion` profile** from the picker or manually!
     2. Proxy profile creation hardcodes `name: "Custom Proxy"` (`settings.rs:575`), provides **no username input**, **no `NO_PROXY` editor**, and **no Edit/Delete button** for existing profiles.
   - **`GAP-01.9-2`** (`crates/clustivo-k8s/src/network.rs:348-369`): `SshTunnelSpec::spawn_with_path` sets `stdin(Stdio::null())` and has no `SSH_ASKPASS` bridge or interactive prompt channel, so passphrase-protected SSH keys, MFA prompts, and unknown host-key confirmations fail instead of prompting the user. There is also no background auto-reconnect supervisor if the OpenSSH tunnel drops mid-session.
   - **`GAP-01.9-3`** (`crates/clustivo-core/src/real.rs`): Verify propagation—K8s API, logs, exec, port-forwards, and in-cluster Prometheus proxy inherit `ClusterSession`'s `kube::Client` (which uses the profile's `proxy_url`), but external `helm` CLI invocations and local PTY terminals do not automatically inject `HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` from the cluster's assigned `NetworkProfile`!
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix `socks5h://` detection in `host.rs:4297`, turn `~/.ssh/config` host pills into 1-click "Create SSH Bastion Profile" buttons with editable local SOCKS port, and add Name/Username/`NO_PROXY`/Delete controls in Settings › Network (`clustivo-gui`).
   - `[Medium - M]` Inject the cluster's active proxy/SSH SOCKS URI into `HelmCli` and local PTY terminal environments (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`), redacting credentials safely (`clustivo-core`, `clustivo-helm`, `clustivo-terminal`).
   - `[Major - L]` Implement an `SshTunnelSupervisor` with exponential backoff auto-reconnect on tunnel drop plus a secure `SSH_ASKPASS` IPC bridge for interactive passphrase/MFA/host-key confirmation modals (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-01.10` — Guided Cloud Import Wizards (AWS EKS, Azure AKS, GCP GKE)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-core/src/cloud_wizards.rs:1-438` (`validate_cloud_cli_token`, `discover_cloud_clusters`, `parse_eks_clusters_json`, `parse_aks_clusters_json`, `parse_gke_clusters_json`, `build_import_command_args`, `import_cloud_cluster_non_destructive`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs` (`handle_discover_cloud_clusters`, `handle_import_cloud_cluster`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/settings.rs:883-975` (`render_cloud`), `crates/clustivo-gui/src/host.rs:4407-4425` (`DiscoverCloudClusters`, `ImportCloudCluster`).
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2212` (`layer2_cloud_wizards_parsers_and_isolated_import_args`), `crates/clustivo-core/tests/safety_and_mock.rs:3405` (`cloud_import_rejects_leading_dash_cluster_name`).
3. **Correctness & Edge-Case Audit:**
   - Strong security hygiene: strict flag-injection allowlist (`SEC-03`), `0o700`/`0o600` private permissions (`SEC-19`), zero cloud credentials stored, and isolated `<config_dir>/cloud-kubeconfigs/` files (never mutating `~/.kube/config`).
   - **`BUG-01.10-1`** (`crates/clustivo-core/src/cloud_wizards.rs:101-106, 322-335`):
     1. In `discover_cloud_clusters`, passing a GCP region filter appends `--zone={r}`, which fails or drops regional clusters (e.g. `us-central1`).
     2. In `build_import_command_args`, GKE import **always** passes `--region <cluster.region>` to `gcloud container clusters get-credentials`. For any **zonal** GKE cluster (e.g. `location: "us-central1-a"`), `gcloud` rejects `--region us-central1-a` and requires `--zone` (or `--location`)!
   - **`BUG-01.10-2`** (`crates/clustivo-core/src/cloud_wizards.rs:145, 198, 257`): `already_imported` checks `existing_contexts.iter().any(|c| c.contains(name))`—a substring match where a cluster named `prod` falsely matches `prod-canary`!
   - **`GAP-01.10-1`** (`crates/clustivo-core/src/cloud_wizards.rs`, `crates/clustivo-gui/src/views/settings.rs:883-975`): Missing all three cloud-specific guided workflow features from the spec:
     1. **AWS EKS:** No IAM Identity Center SSO profile picker, no multi-region scan, and no `aws eks describe-cluster` (so `version` and `endpoint` are always `None`).
     2. **Azure AKS:** No `az account list` subscription picker and no `kubelogin` detection/conversion step.
     3. **GCP GKE:** No `gcloud config configurations` / account selector, no `gke-gcloud-auth-plugin` presence check + 1-click install prompt, and no `--force <account>` account pinning.
     4. **GUI:** `settings.rs:883-975` has no region/profile input and doesn't render `already_imported`, `version`, or `import_command_hint`.
   - **`GAP-01.10-2`** (`crates/clustivo-core/src/real_ops.rs` + `real_helpers.rs:42`): Importing writes into `<config_dir>/cloud-kubeconfigs/<provider>-<name>.yaml`—verify that `cloud-kubeconfigs` directory is added to `config.kubeconfig_paths` without hiding `~/.kube/config` (blocked by `BUG-01.1-1`!).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix GKE `--location` (or detect zonal `a-z` suffix -> `--zone` vs `--region`), replace substring `already_imported` with exact/delimited matching, and add Region/Profile input + imported badge in `settings.rs:883` (`clustivo-core`, `clustivo-gui`).
   - `[Medium - M]` Add multi-step Cloud Wizard discovery for AWS SSO profiles + multi-region EKS scan, Azure subscriptions + `kubelogin` check, and GKE configurations + `gke-gcloud-auth-plugin` check/install prompt (`clustivo-core`, `clustivo-gui`).

---

### `F-01.11` — Multi-Cluster Fleet Overview Dashboard

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **GUI View / Action:** `crates/clustivo-gui/src/views/fleet.rs:1-447` (KPI strip, health cards with K8s version, Control Plane status, Node/Pod readiness, Popeye score ring, quick jumps to Pulse/Sanitizer), `crates/clustivo-gui/src/host.rs:3468-3482` (`GuiAction::RefreshFleet`).
   - **Verified Tests:** `crates/clustivo-gui/tests/shell_audit.rs:130` (`catalog_fleet_and_updater_inspector_scenes_render_cleanly_at_wide_and_narrow`), `crates/clustivo-gui/tests/visual_layout_audit.rs:444` (`audit_shard_10_helm_catalog_and_gitops_fleet`).
3. **Correctness & Edge-Case Audit:**
   - Clean responsive card grid with KPI summary strip, Popeye ring, Pod readiness bar, and Prod/RO/LocalDev badges.
   - **`BUG-01.11-1`** (`crates/clustivo-gui/src/host.rs:3468-3482`): `RefreshFleet` iterates **all** clusters in `gui.cluster_order`—including **disconnected** clusters—and dispatches `ProbeControlPlane` (which errors on disconnected clusters), **never dispatches `RunSanitizer`** (so Popeye rings stay `—` until you manually visit Sanitizer per cluster!), and reuses `TaskSlot::ClusterConnect(cid)` which can collide with an in-flight connect.
   - **`BUG-01.11-2`** (`crates/clustivo-gui/src/views/fleet.rs:372-390`): Every card's action button is hardcoded to `"Connect"` (`GuiAction::ConnectCluster`), even when the cluster is already `Connected` (should show `"Disconnect"`) or `SignInNeeded` (should show `"Sign in again"`).
   - **`GAP-01.11-1`** (`crates/clustivo-gui/src/views/fleet.rs:42-50, 178-183`): `"Active Warnings"` only counts degraded/warning Pods—it ignores `NotReady` Nodes, Warning Events, and unhealthy Control Plane status when computing both `warn_pods` and `healthy_clusters`.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Scope `RefreshFleet` to `Connected` clusters only, dispatch both `ProbeControlPlane` and `RunSanitizer` on a dedicated `TaskSlot::FleetRefresh(cid)`, and make the Fleet card button state-aware (`Connect` / `Disconnect` / `Sign in again`) (`clustivo-gui`).
   - `[Quick Win - S]` Include `NotReady` Nodes, Warning Events, and degraded Control Plane status in the Fleet card warning count and add a Filter/Sort bar (by health, environment, folder) (`clustivo-gui`).

---

### `F-01.12` — Client-Side API Rate-Limit (QPS/Burst), Idle Pause & Concurrency Caps

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/network.rs:219-325` (`ApiRateLimiter` async token bucket), `crates/clustivo-k8s/src/watch.rs:32, 319-364` (`MAX_CONCURRENT_NAMESPACE_LISTS = 16`, `list_namespaces_fallback` using `Semaphore(16)` + `JoinSet`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:197-200, 232-234` (wires `AppConfig.api_qps`/`api_burst` into `ClusterPool::with_rate_limit` / `set_rate_limit`).
   - **GUI Idle Pause & Quit Watchdog:** `crates/clustivo-gui/src/host.rs:6370-6435` (`apply_visibility_transition` cancelling `WAKE_AGE_TICK`, `WAKE_TOAST_PRUNE`, `WAKE_YAML_VALIDATE`, `WAKE_UPDATE_CHECK` when `!visible`; `poll_app_state` early-return when `!state.visible`), `crates/clustivo-gui/src/host.rs:6412-6421` (1.5s exit watchdog) & `main.rs:463` (`rt.shutdown_timeout(1s)`).
   - **Verified Tests:** `crates/clustivo-k8s/tests/concurrency_regressions.rs:1296` (`list_namespaces_fallback_caps_peak_in_flight_concurrency_at_16`), `crates/clustivo-k8s/tests/fakekube_integration.rs:767` (`ssh_bastion_tunnel_lifecycle_and_rate_limiter_integration`).
3. **Correctness & Edge-Case Audit:**
   - Token-bucket rate limiter, 16-concurrency namespace-list cap, GUI wake cancellation on hidden/minimized windows, and graceful quit watchdog are all cleanly implemented and verified.
   - **`GAP-01.12-1`** (`crates/clustivo-k8s/src/pool.rs:351`, `crates/clustivo-types/src/config.rs:106, 519`): Spec requires **per-cluster** QPS/burst limits, but `AppConfig` only defines a single global `api_qps` / `api_burst`, and `ClusterPool` shares one `Arc<ApiRateLimiter>` across all connected sessions.
   - **`GAP-01.12-2`** (`crates/clustivo-gui/src/views/settings.rs`): There is **no UI control** in Settings to inspect or adjust `api_qps` or `api_burst`.
   - **`GAP-01.12-3`** (`crates/clustivo-gui/src/host.rs:6370-6430`): `apply_visibility_transition` pauses GUI wake timers when minimized, but does **not** throttle or pause background backend metrics/control-plane polling or hidden-tab watches.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add optional `api_qps` / `api_burst` overrides to `ClusterUserSettings`, allocate one `ApiRateLimiter` per `ClusterSession`, and expose QPS/Burst inputs in Settings › Network (`clustivo-types`, `clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Medium - M]` Pause non-essential background metrics/polling tasks when `visible == false` or a tab is backgrounded, resuming cleanly on focus (`clustivo-gui`).

---

### `F-01.13` — Application Projects (Cross-Namespace / Multi-Cluster Grouping)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTO & Persistence:** `crates/clustivo-types/src/ops.rs` (`AppProject`, `AppProjectSelector`), `crates/clustivo-platform/src/store.rs` (`save_app_project`, `list_app_projects`, `delete_app_project` in SQLite).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:948-965` (feeds project namespaces into `configured_fallback_namespaces`), `crates/clustivo-core/src/real_ops.rs` (`SaveAppProject`, `ListAppProjects`, `DeleteAppProject`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/catalog.rs:351-479` (create/list/delete cards), `crates/clustivo-gui/src/host.rs:3411-3467` (`GuiAction::CreateAppProject`, `DeleteAppProject`).
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:1173` (`mock_backend_all_round_1_commands_and_sqlite_v2_persistence`).
3. **Correctness & Edge-Case Audit:**
   - Zero-CRD SQLite persistence works end-to-end, and project namespaces cleverly enrich partial-RBAC fallback namespace discovery.
   - **`GAP-01.13-1`** (`crates/clustivo-gui/src/host.rs:3411-3459`): `CreateAppProject` hardcodes a **single** `AppProjectSelector` locked to `(gui.active_cluster, gui.selected_single_namespace())` with `label_selector: None`. Users **cannot** add multiple clusters, multiple namespaces, or label selectors to a project in the GUI!
   - **`GAP-01.13-2`** (`crates/clustivo-gui/src/views/catalog.rs:437-478`): Rendered project cards only have a `"Remove"` button—there is **no `"Open Project"` button** and **no Project workspace filter/scope** anywhere in the table, Pulse, or Topology views to actually inspect a Project's grouped resources!
4. **Upgrade Opportunities:**
   - `[Medium - M]` Add a Project Scope switcher (`Open Project` button on Catalog cards + toolbar/Hotbar chip) that applies the project's multi-cluster `selected_clusters`, `NamespaceScope::Multiple`, and `-l` label selector across Tables, Pulse, and Topology (`clustivo-gui`).
   - `[Medium - M]` Add a multi-selector editor in the Project card/modal allowing users to attach multiple `(cluster, namespaces[], label_selector)` pairs (`clustivo-gui`).

---

### `F-01.14` — Local Dev Cluster Detection Badges

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/local_dev.rs:1-264` (`detect_local_dev_cluster`, `detect_local_dev_clusters`, `detect_local_dev_from_signals` covering `vCluster`, `k3d`, `kind`, `OrbStack`, `Colima`, `Rancher Desktop`, `Docker Desktop`, `minikube`, plus loopback `k3s` & `MicroK8s`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs` (`ListLocalDevClusters` invoking `detect_local_dev_clusters`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/catalog.rs:228-238`, `crates/clustivo-gui/src/views/fleet.rs:228-230`, `crates/clustivo-gui/src/shell.rs:1049-1056` (`L` badge on Hotbar).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1025` (`local_dev_detector_recognizes_all_8_distros_and_ignores_cloud`), `crates/clustivo-analysis/tests/round3_domain_fixes.rs:1625`.
3. **Correctness & Edge-Case Audit:**
   - Clean, deterministic, multi-signal detection (context name, API URL, node names, node labels, kubelet versions) with proper precedence (`vCluster` checked first so vClusters hosted on kind/k3d badge accurately). No bugs found.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add `Talos` (`talos-` / loopback) and `Lima` / `k0s` detection heuristics and display distinct distro-colored badges on the Hotbar instead of generic `L` (`clustivo-analysis`, `clustivo-gui`).

---

## Pillar 2 — Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette (`F-02.1`–`F-02.7`)

### `F-02.1` — Unified 3-Pane IDE Shell + 64 px Collapsible Icon Rail

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **GUI Shell:** `crates/clustivo-gui/src/shell.rs:30-245` (`render_shell` with `SplitView`, Hotbar, Sidebar/64px Icon Rail, Toolbar, Multi-Tab Strip, Split Panes, Bottom Dock, Right Inspector Drawer), `crates/clustivo-gui/src/shell.rs:820-975` (`render_icon_rail` + `icon-rail-kinds-flyout-btn`), `crates/clustivo-gui/src/shell.rs:1456-1645` (`build_toolbar`), `crates/clustivo-gui/src/shell.rs:1764-1870` (open-tab dot indicators).
   - **State:** `crates/clustivo-gui/src/state.rs` (`workspace_tabs`, `active_tab_id`, `split_pane_open`, `split_secondary_view`, `sidebar_icon_rail`, `strip_distro_version`).
   - **Verified Tests:** `crates/clustivo-gui/tests/shell_audit.rs:21, 94, 164`, `crates/clustivo-gui/tests/visual_layout_audit.rs:536-680` (960×620 narrow containment across 4 themes and EN/VI).
3. **Correctness & Edge-Case Audit:**
   - Core 3-pane shell, 64 px icon rail toggle (`Cmd/Ctrl+B`), open-tab dot indicators on sidebar items, and clean distro-stripped cluster version badge (`v1.34`) are solid and visually verified at 960×620.
   - **`GAP-02.1-1`** (`crates/clustivo-gui/src/shell.rs:80-115, 771-785`): Split workspace only supports **2 panes** (not up to 3 side-by-side panes persisted via `DockLayout`), and the secondary pane can only show 5 hardcoded views (`Pulse`, `Topology`, `Timeline`, `Fleet`, `Catalog`)—you cannot place two resource tables (e.g., Pods + Events or two clusters) side-by-side.
   - **`GAP-02.1-2`** (`crates/clustivo-gui/src/shell.rs:930-975`): Icon rail flyout is mouse-click only (not keyboard-navigable with arrow keys/Enter), only provides a single `K8S` flyout truncated to `.take(16)` kinds, and lacks flyouts for Networking/Storage/CRDs.
   - **`GAP-02.1-3`** (`crates/clustivo-gui/src/shell.rs:1498-1504`): The toolbar version badge renders `strip_distro_version(ver)` via `chip_pill` with **no hover tooltip** showing the full upstream/distro version string (e.g., `v1.34.2+k3s1`).
   - **`GAP-02.1-4`** (`crates/clustivo-gui/src/shell.rs:180-210`): Double-clicking the sidebar divider to reset width is not explicitly wired (relies on `SplitView` defaults without persisted width/reset).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Wrap the toolbar distro-stripped version pill in a `Tooltip` showing the full `server_version`, and remove the `.take(16)` cap in the icon rail flyout with per-category flyout groups + Up/Down/Enter keyboard nav (`clustivo-gui`).
   - `[Major - L]` Replace the boolean `split_pane_open` with a `DockLayout`-backed 1–3 pane split model where any workspace tab (including resource tables on different clusters/kinds) can occupy any pane (`clustivo-gui`).

---

### `F-02.2` — k9s-Style Command Mode (`:`) & Custom Aliases

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Paths & Config:** `crates/clustivo-platform/src/paths.rs:138` (`aliases_toml_path`), `crates/clustivo-types/src/config.rs:517, 548-564` (`AppConfig.aliases` defaults).
   - **Command Parser:** `crates/clustivo-gui/src/state.rs:3314-3760` (`execute_k9s_command` supporting `:po`, `:dp`, `:sts`, `:ds`, `:svc`, `:ing`, `:cm`, `:sec`, `:no`, `:ns`, `:ctx`, `:ev`, `:helm`, `:xray`, `:topo`/`:map`, `:pulse`, `:popeye`/`:san`, `:cap`, `:pf`, `:rbac`, `:reach`/`:net`, `:timeline`, `:all`/`:ketall`, `:webhooks`, `:operators`, `:errors`, `:ro`, plus fallback matching discovered CRDs/kinds by plural, kind, or `short_names` such as `:gw`/`:gtw`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/palette.rs:95-295` (`PaletteMode::K9sCommand`), `crates/clustivo-gui/src/host.rs:6228-6231` (`:` trigger).
   - **Verified Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:361`, `crates/clustivo-gui/src/state.rs` unit tests.
3. **Correctness & Edge-Case Audit:**
   - Fast, ergonomic k9s command mode with broad built-in coverage and dynamic CRD/short-name resolution (`:gw` resolves via `well_known_short_names` when Gateway API is discovered).
   - **`GAP-02.2-1`** (`crates/clustivo-platform/src/paths.rs:138`): `StandardPaths::aliases_toml_path()` is defined, **but nothing in `clustivo-platform`, `clustivo-core`, or `clustivo-gui` ever reads or writes `aliases.toml`!** Custom aliases exist only in `AppConfig.aliases` (`config.toml`), with **no per-cluster aliases** and **no Settings UI** to add/edit/delete aliases.
   - **`GAP-02.2-2`** (`crates/clustivo-gui/src/state.rs:3314-3740`): Built-in `AppConfig::default().aliases` omits `:gw`, `:cj`, `:pvc`, `:pv`, `:hpa`, `:pdb`, `:netpol`, `:sa`, `:ing`/`:rs` (though discovered kinds resolve via fallback, they do not work offline/before discovery completes). Also `:po <ns>` namespace argument syntax (common k9s muscle memory like `:po kube-system`) is ignored for all resource commands except `:ns` and `:ctx`.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Implement atomic `load_aliases_or_default` / `save_aliases_atomic` for `aliases.toml` (supporting global + per-cluster tables) and expose an Aliases card next to Keymaps in Settings (`clustivo-platform`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Support optional second namespace argument on resource commands (e.g. `:po kube-system` switches kind to Pods AND scopes namespace to `kube-system`) (`clustivo-gui`).

---

### `F-02.3` — Global Fuzzy Command Palette (`Cmd/Ctrl+K`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Matcher & Item Builder:** `crates/clustivo-gui/src/state.rs:3871-4205` (`palette_items`, `fuzzy_match_score`), `crates/clustivo-gui/src/views/palette.rs:76-295` (`palette_visible_range`, `mount_command_palette`).
   - **GUI Action:** `crates/clustivo-gui/src/host.rs:6120-6159` (`mod+k` / `mod+p` toggle, Up/Down/Enter navigation).
   - **Verified Tests:** `crates/clustivo-gui/tests/shell_audit.rs:68` (`command_palette_overlay_scene_renders_modal_and_png`), `crates/clustivo-gui/tests/visual_layout_audit.rs:297`.
3. **Correctness & Edge-Case Audit:**
   - Searches commands, clusters, namespaces, live cached resources, open workspace tabs, and actions with sliding viewport window (`GUI-20`) and responsive keyboard navigation.
   - **`BUG-02.3-1`** (`crates/clustivo-gui/src/state.rs:4177`): The `"Toggle Error Zoom"` palette item displays `shortcut: Some("Ctrl+Z".to_owned())` instead of `"Ctrl+Shift+Z"` / `"Alt+Z"`, contradicting `F-02.4`/`F-03.4` and the `?` cheat sheet.
   - **`GAP-02.3-1`** (`crates/clustivo-gui/src/state.rs:4190-4205`): Uses a custom lightweight `fuzzy_match_score` rather than `nucleo-matcher` (no typo tolerance / word-boundary bonus / Unicode normalization / match-character highlighting).
   - **`GAP-02.3-2`** (`crates/clustivo-gui/src/views/palette.rs:135-190`): Palette rows display text `chip_pill(&item.badge)` only—no per-kind icons and no live cluster connection status dots (Connected/Error/SignInNeeded) on cluster items.
   - **`GAP-02.3-3`** (`crates/clustivo-gui/src/state.rs:4077-4097`): Cached resource search only inspects `active_cluster_state()` (not all connected clusters) and hard-caps iteration at `.take(128)` per kind, missing objects in large clusters.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix the Error Zoom shortcut badge to `"Ctrl+Shift+Z"`, add live connection status dots on cluster rows, and search across all connected clusters before applying a top-K heap cap (`clustivo-gui`).
   - `[Medium - M]` Integrate `nucleo-matcher` with matched-substring highlighting and recent-command MRU boosting (`clustivo-gui`).

---

### `F-02.4` — Vim/k9s Hotkeys, Custom Keymaps & Live Cheat Sheet (`?`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Persistence:** `crates/clustivo-platform/src/paths.rs:143` (`keymaps.toml`), `crates/clustivo-platform/src/store.rs:1686-1755` (`KeymapsFile`, `load_keymaps_or_default`, `save_keymaps_atomic`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs` (`SaveKeymaps`, `LoadKeymaps`).
   - **GUI Keyboard Capture & UI:** `crates/clustivo-gui/src/host.rs:5992-6355` (`handle_key_capture`), `crates/clustivo-gui/src/views/palette.rs:446-580` (`mount_shortcuts_modal`), `crates/clustivo-gui/src/views/settings.rs:978-1036` (Settings › Keymaps).
   - **Verified Tests:** `crates/clustivo-core/tests/real_backend_e2e.rs:1214`, `crates/clustivo-gui/tests/visual_layout_audit.rs:572`.
3. **Correctness & Edge-Case Audit:**
   - Text-input suppression (`if tx.text_focused() { return false; }`), modal suppression (`has_any_modal_open()`), `Ctrl+Shift+D` force-delete separation from `Ctrl+K`, and `Ctrl+Shift+Z` / `Alt+Z` Error Zoom separation from text Undo are well-engineered.
   - **`BUG-02.4-1`** (`crates/clustivo-gui/src/host.rs:6077-6118`): Custom keymaps loaded from `keymaps.toml` ONLY dispatch **6 hardcoded action names** (`open_palette`, `toggle_sidebar`, `toggle_dock`, `toggle_error_zoom`, `focus_filter`, `check_updates`). Any other action name (e.g., `open_logs`, `delete_resource`, `exec_shell`, `open_yaml`, `port_forward`) is silently accepted by Settings, saved to `keymaps.toml`, and **ignored forever** (`_ => {}`)!
   - **`BUG-02.4-2`** (`crates/clustivo-gui/src/host.rs:6226-6306`): Single-key mnemonic **`e` (edit resource YAML)** specified in `F-02.4` is **completely missing** from `match text_char` (only `d`, `y`, `l`, `p`, `s`, `f`, `x`, `j`, `k`, `:`, `/`, `?` are bound).
   - **`GAP-02.4-1`** (`crates/clustivo-gui/src/views/settings.rs:985-1035`): Settings › Keymaps uses raw text inputs (`TextInput` for action + chord) instead of a `ShortcutRecorder` widget, does not validate action names against an allowlist, does not detect conflicting chords, and does not even list existing saved keymaps in Settings (they are only visible inside the `?` modal!).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Bind bare `e` to open Inspector YAML in edit mode (`InspectorTab::Yaml` + `ToggleYamlEdit`) and expand `host.rs:6088` custom keymap dispatch to a typed `KeymapAction` enum covering all 20+ table/shell actions with validation (`clustivo-types`, `clustivo-gui`).
   - `[Medium - M]` Build an interactive `ShortcutRecorder` + searchable Keymap Table with conflict detection and Reset-to-Default inside Settings › Keymaps (`clustivo-gui`).

---

### `F-02.5` — Developer & Operator Persona Presets

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Config:** `crates/clustivo-types/src/config.rs:176-184` (`SidebarPersona::Operator | Developer`).
   - **GUI View / Action:** `crates/clustivo-gui/src/shell.rs:1656-1838` (persona switcher bar in sidebar dynamically reordering both insight views and resource categories without hiding any view from `:` command mode), `crates/clustivo-gui/src/views/settings.rs:180-226` (Settings › General persona buttons), `crates/clustivo-gui/src/host.rs` (`SetSidebarPersona` persisting via `SaveConfig`).
   - **Verified Tests:** `crates/clustivo-gui/tests/visual_layout_audit.rs:406` (`audit_shard_9_ai_panel_and_settings`).
3. **Correctness & Edge-Case Audit:**
   - Clean, instant sidebar reorganization between *Developer* (Pulse, Topology, Helm, Timeline, Workloads/Networking/Config first) and *Operator* (Catalog, Fleet, Pulse, Topology, NodeTopology, Heatmap, Sanitizer, Upgrade, Security, Capacity, RBAC, Reachability, Cluster/Storage prioritized), persisted atomically in `config.toml`, while `:` command mode and `Cmd/Ctrl+K` remain unrestricted.
   - Minor note: Developer persona sidebar doesn't show a direct "Port-Forwards" or "Logs" sidebar shortcut (they live in the Bottom Dock bar).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add direct "Logs" and "Port-Forwards" quick-open entries in the Developer persona sidebar that focus the Bottom Dock tabs in one click (`clustivo-gui`).

---

### `F-02.6` — Independent Per-Cluster Workspace State & Multi-Window

1. **Status Verdict:** `DEFERRED` *(M2 secondary OS window tear-out explicitly deferred post-v0.1.0; M1 per-cluster SQLite state persistence implemented with gaps)*
2. **End-to-End Code Trace:**
   - **Persistence:** `crates/clustivo-platform/src/store.rs` (`save_ui_workspace_state` / `load_ui_workspace_state` in SQLite `kv_state`), `crates/clustivo-gui/src/state_models.rs:2345-2365` (`PersistedUiWorkspaceState`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:2559-2593` (`handle_save_ui_workspace_state`, `handle_load_ui_workspace_state`).
   - **GUI State & Host:** `crates/clustivo-gui/src/state.rs:2348-2435` (`export_workspace_state_json`, `restore_workspace_state_json`), `crates/clustivo-gui/src/host.rs:466, 748, 814, 5585`.
   - **Verified Tests:** `crates/clustivo-gui/src/state.rs:6850-6925` (round-trip persistence & cluster switch dispatch tests), `crates/clustivo-core/tests/real_backend_e2e.rs:1214`.
3. **Correctness & Edge-Case Audit:**
   - **Deferred scope:** Secondary OS window tear-out ("drag tabs out into secondary OS windows") is explicitly deferred post-v0.1.0 per [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) §3 & §3.2 (`rune` multi-window drag-out not yet wired).
   - **`GAP-02.6-1`** (`crates/clustivo-gui/src/state.rs:2372-2435`): Even for M1 per-cluster workspace persistence, `PersistedUiWorkspaceState` **omits**:
     1. Active `namespace_scope` per cluster,
     2. Split-pane state (`split_pane_open`, `split_secondary_view`),
     3. Inspector drawer state (`open`, active tab, pinned state),
     4. Resized widths of non-core columns (`node_cpu_bar`, `node_mem_bar`, `svc_endpoints`, `ip`, `extra:*`, `label:*`) because `export_workspace_state_json` iterates only 11 hardcoded column IDs (`state.rs:2353-2365`).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Extend `PersistedUiWorkspaceState` (backward-compatible via `#[serde(default)]`) to persist `namespace_scope`, `split_pane_open`/`split_secondary_view`, `bottom_dock_open`/`height`, and all dynamic column widths per cluster (`clustivo-gui`).
   - `[Major - L]` Implement multi-window tab tear-out via Rune secondary windows sharing the single `Arc<dyn CoreBackend>` / User-Space Daemon session (`clustivo-gui`).

---

### `F-02.7` — System Tray Quick-Switcher Overlay (`OverlayHandle`) & macOS Dock Reopen

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **GUI Host & Overlay:** `crates/clustivo-gui/src/host.rs:132-196` (`TrayQuickSwitcherState`, `view_tray_quick_switcher`), `crates/clustivo-gui/src/host.rs:338-355` (`sync_tray_overlay`), `crates/clustivo-gui/src/host.rs:6360-6369` (`evaluate_close_request`), `crates/clustivo-gui/src/host.rs:6593-6617` (`on_reopen`, `on_close_request`, `on_quit`, `app.overlay(...)`).
   - **Settings Toggle:** `crates/clustivo-gui/src/views/settings.rs:275-287` (`ToggleTrayEnabled`).
   - **Verified Tests:** `crates/clustivo-gui/src/host.rs` unit tests for `evaluate_close_request` and `apply_visibility_transition`.
3. **Correctness & Edge-Case Audit:**
   - `App::on_reopen` cleanly restores window visibility on macOS Dock clicks; `on_close_request` respects `tray_enabled` vs `quitting_for_update`; `on_quit` runs `shutdown_blocking()`.
   - **`BUG-02.7-1`** (`crates/clustivo-gui/src/host.rs:6597-6617`): Although `tray_overlay` is pre-warmed via `app.overlay(...)` and synced via `sync_tray_overlay()`, **there is no OS system tray icon registered, and `tray_overlay` is never shown or toggled anywhere in the codebase!** When `tray_enabled` is enabled, closing the window simply calls `tx.minimize()` (minimizing to taskbar/Dock rather than hiding to tray).
   - **`GAP-02.7-1`** (`crates/clustivo-gui/src/host.rs:143-196`): `view_tray_quick_switcher` renders static text only (active cluster name, connected count, port-forward count)—it has no clickable cluster-switch buttons, no per-cluster health dots, and no quick-open links for active port-forwards.
4. **Upgrade Opportunities:**
   - `[Medium - M]` Register a cross-platform tray icon (`rune` tray / `tray-icon` integration) wired to toggle `tray_overlay`, hide window cleanly on minimize-to-tray, and restore on click (`clustivo-gui`).
   - `[Quick Win - S]` Upgrade `view_tray_quick_switcher` into an interactive list of pinned/connected clusters (with health dots & 1-click focus) plus active port-forward URLs with Open-in-Browser buttons (`clustivo-gui`).

---

## Pillar 3 — Virtualized 100k+ Row Tables & Property Filter DSL (`F-03.1`–`F-03.7`)

### `F-03.1` — High-Throughput Virtualized Informer Tables

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Watch & Projection Engine:** `crates/clustivo-k8s/src/watch.rs:30, 376-520` (`INITIAL_CHUNK_SIZE = 2_000`, `WatchManager`, `run_reflector_loop` with delta-only reconnect diffing and silent `410 Gone` recovery), `crates/clustivo-k8s/src/projection.rs:21-106` (`project_dynamic_object`, `build_thin_summary_json`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_helpers.rs:50-80` (`ShardedClusterSnapshot` O(1) UID index `CONC-14`), `crates/clustivo-core/src/real.rs:835-845` (`update_snapshot_batch`).
   - **GUI Table & Age Ticker:** `crates/clustivo-gui/src/views/table.rs:808-1155` (virtualized `rune_kit::Table`), `crates/clustivo-gui/src/host.rs:6492` (`WAKE_AGE_TICK`).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:87` (`reflector_watch_streams_initial_snapshot_crd_columns_live_deltas_and_halts_on_401`), `crates/clustivo-k8s/tests/concurrency_regressions.rs:609, 1121` (`watch_manager_410_gone_recovers_silently_with_chunked_deltas_and_no_error_event`).
3. **Correctness & Edge-Case Audit:**
   - Chunked 2,000-row initial streaming, reconnect delta-only diffing (skipping unchanged `resourceVersion`s), O(1) UID index updates, and virtualized `rune_kit::Table` rendering are solid.
   - **`BUG-03.1-1`** (`crates/clustivo-k8s/src/watch.rs:394-403`): Inside `WatcherEvent::InitApply`, `watch.rs` executes:
     `if let Some(meta) = rec.summary_json.as_mut().and_then(Value::as_object_mut) { meta.remove("managedFields"); }`
     Because `managedFields` resides at `summary_json["metadata"]["managedFields"]` (not top-level!), this removal is a **no-op** (and isn't even attempted on `WatcherEvent::Apply`).
   - **`GAP-03.1-1`** (`crates/clustivo-k8s/src/projection.rs:647-700`): `build_thin_summary_json` strips Secret `.data`/`.stringData`, **but clones the entire `obj.data` verbatim** for all non-Secret resources (retaining large ConfigMap bodies, Pod specs, and `last-applied-configuration` annotations in RAM across 100k rows rather than keeping a thin list projection and fetching full spec on inspect).
   - **`GAP-03.1-2`** (`crates/clustivo-gui/src/host.rs:6492`): `WAKE_AGE_TICK` wakes every **5 seconds** (`Duration::from_secs(5)`), so sub-minute Pod ages jump in 5-second increments rather than ticking smoothly every 1s when sub-minute resources are visible.
   - **`GAP-03.1-3`** (`crates/clustivo-gui/src/views/table.rs:815-822`): Row ID is `r.record.key.uid.0`, which changes on Pod replacement (new UID), and no sort-stability pinning prevents row jump during active rolling updates.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix `watch.rs:396` to strip `metadata.managedFields` inside `build_thin_summary_json` for both `InitApply` and `Apply`, and adapt `WAKE_AGE_TICK` to 1s when any visible row has age `< 60s` (`clustivo-k8s`, `clustivo-gui`).
   - `[Medium - M]` Add a true thin-projection mode for >5k cached objects (evicting bulky ConfigMap `data` / `last-applied-configuration` from `summary_json` while retaining fields required by analysis/triage, fetching full object on Inspector open) (`clustivo-k8s`).

---

### `F-03.2` — Column-Aware Property Filter DSL

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Parser & Evaluator:** `crates/clustivo-types/src/filter.rs:1-800+` (`ColumnFilterExpr::parse`, `evaluate`, `FilterOp` covering `=`, `!=`, `:`, `!:`, `~`, `!~`, `>`, `>=`, `<`, `<=`, `AND`/`OR`/parentheses, `-l` equality & set-based label selectors `in`/`notin`, K8s CPU/Memory quantities, duration parser, bounded thread-local regex cache).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/table.rs:64-90, 250-384` (unified filter input, invalid syntax banner, removable tokenized chips `tokenize_filter_chips`, live column + distinct-value autocomplete popover), `crates/clustivo-gui/src/host.rs:6233-6239` (`/` shortcut).
   - **Verified Tests:** `crates/clustivo-types/src/filter.rs` unit test suite, `crates/clustivo-gui/tests/round5_feature_coverage.rs:251` (`cov02_multi_cluster_multi_namespace_merged_table_and_property_filter_dsl`).
3. **Correctness & Edge-Case Audit:**
   - Thorough, well-tested DSL covering all visible and hidden columns (`label.*`, `annotation.*`, `extra_columns`, `restarts`, `age`, `cpu`, `mem`, `ip`, `node`, `status`, `-l`). Safe against regex DoS (`size_limit(1 << 20)` + 128-entry cache) and deep nesting (`MAX_FILTER_DEPTH = 64`).
   - Minor note: `-l app=api` is evaluated client-side on cached records (not pushed down as a server-side `ListParams::labels` query on live informer watches), which is fast for watched tables but worth clarifying in docs/upgrade path.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Show inline autocomplete dropdown automatically while typing column prefixes (`status `, `node `, `-l `) rather than requiring clicking the `"Suggest"` button (`clustivo-gui`).
   - `[Medium - M]` Offer a `"Push -l to API Server"` toggle on very large namespaces so `-l` label selectors narrow the server-side `WatchManager` informer stream directly (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-03.3` — Smart Name-Cell Hidden-Match Chips

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Evaluator:** `crates/clustivo-types/src/filter.rs:125-210` (`ColumnFilterExpr::evaluate` returning `Some(Vec<(String, String)>)` of hidden-column `(col, val)` matches).
   - **GUI View:** `crates/clustivo-gui/src/views/table.rs:1012-1028` (renders up to 2 `chip_pill`s and a `+extra` chip beside `rec.key.name`).
   - **Verified Tests:** `crates/clustivo-types/src/filter.rs` hidden-match tests, `crates/clustivo-gui/tests/round5_feature_coverage.rs:251`.
3. **Correctness & Edge-Case Audit:**
   - Backend hidden-match detection is exact and deduplicated (`push_unique_chip`).
   - **`BUG-03.3-1`** (`crates/clustivo-gui/src/views/table.rs:1012-1028`):
     1. `text(rec.key.name.clone())` is given `.truncate().shrink().min_w(0.0)` alongside up to two unshrinking `chip_pill`s (`{c_name}:{c_val}`). As column width narrows, **the resource Name truncates** while match chips stay fixed—inverting the spec (`"without truncating the Name, collapsing excess chips into +N"`).
     2. The `+{extra}` overflow chip has **no hover `Tooltip`** listing the collapsed hidden matches!
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Compute available chip budget from the Name column's actual width minus `name.len() * char_w`, collapse excess chips dynamically into `+N` before truncating Name, and attach a `Tooltip` showing all matched hidden `column: value` pairs (`clustivo-gui`).

---

### `F-03.4` — Error Zoom Toggle (`Ctrl+Shift+Z` / `Alt+Z`)

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **GUI Keybind & Controls:** `crates/clustivo-gui/src/host.rs:6191-6198` (`ctrl+shift+z` / `alt+z`, gated behind `!tx.text_focused()` so text Undo `Ctrl+Z` is preserved), `crates/clustivo-gui/src/shell.rs:1550-1564` (toolbar pill), `crates/clustivo-gui/src/views/table.rs:124-137` (table toolbar button).
   - **Filter Logic:** `crates/clustivo-gui/src/state.rs` (`filtered_resources` excluding `HealthLevel::Healthy` when `error_zoom == true`).
   - **Verified Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:251`, `crates/clustivo-gui/src/state.rs` keybind & filter tests.
3. **Correctness & Edge-Case Audit:**
   - Works cleanly across all resource tables without hijacking `Ctrl+Z` inside focused text inputs.
   - Minor stale UI copy (already flagged in `BUG-02.3-1`): `crates/clustivo-gui/src/views/table.rs:733` empty state still mentions `"disabling Error Zoom (Ctrl+Z)"` instead of `Ctrl+Shift+Z / Alt+Z`.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Update stale copy in `table.rs:733` and `state.rs:4177` to `"Ctrl+Shift+Z / Alt+Z"` and add a live degraded-item count badge on the toolbar Error Zoom pill (`clustivo-gui`).

---

### `F-03.5` — Column Resize, Auto-Fit, Sorting & Custom Label Columns

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Config & State:** `crates/clustivo-types/src/config.rs:523` (`custom_label_columns: BTreeMap<String, Vec<String>>`), `crates/clustivo-gui/src/state.rs:1890, 2348-2435` (`persisted_column_widths`, `custom_label_columns_for_active_kind`), `crates/clustivo-gui/src/host.rs:5305-5368` (`AutoFitTableColumns`, `ResetTableColumnWidths`).
   - **GUI View:** `crates/clustivo-gui/src/views/table.rs:150-217, 278-315, 938-950, 999-1005, 1138-1152` (Auto-Fit button, Reset Cols button, Custom Label Column add/remove bar, `.on_sort`).
   - **Verified Tests:** `crates/clustivo-gui/src/state.rs:6850-6870` (persisted column width round-trip).
3. **Correctness & Edge-Case Audit:**
   - Auto-fit button, Reset Cols button, single-column sorting, and per-GVK custom label columns persisted in `config.toml` work end-to-end.
   - **`GAP-03.5-1`** (`crates/clustivo-gui/src/views/table.rs:820-975, 1138-1152`): `rune_kit::Table` has **no `.on_resize(...)` callback wired**, so manual drag-resized column widths are never automatically saved to SQLite until an unrelated action triggers `enqueue_save_workspace_state` (and double-clicking / pressing Enter on a column border to auto-fit is absent).
   - **`GAP-03.5-2`** (`crates/clustivo-gui/src/views/table.rs:1138-1152`): Sorting is **single-column only** (`GuiAction::SetSort { column, dir }`)—no Shift-click multi-column secondary sort.
   - **`GAP-03.5-3`** (`crates/clustivo-gui/src/views/table.rs:290-315, 999-1005`): Custom columns only query `rec.labels.get(lbl_key)`—promoting **annotations** (e.g. `annotation:app.kubernetes.io/commit`) is not supported, and `AutoFitTableColumns` (`host.rs:5305`) only auto-fits 4 hardcoded columns (`name`, `namespace`, `status`, `node`).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Support `ann:<key>` / `annotation:<key>` alongside label keys in `custom_label_columns`, and expand `AutoFitTableColumns` to measure all currently visible columns (`clustivo-gui`).
   - `[Medium - M]` Wire `Table::on_resize` + border double-click auto-fit + Shift-click multi-column sort stack (`Vec<(String, TableSortDir)>`) persisted per GVK (`clustivo-gui`).

---

### `F-03.6` — Exhaustive "All Resources" Sweep (`:all` / `ketall`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-k8s/src/discovery.rs:731-855` (`sweep_all_resources` with `MAX_SWEEP_CONCURRENCY = 8`, `403`/`404`/`405`/`422` partial-RBAC tolerance, `since_seconds` cutoff, `exclude_kinds`, `label_selector`), `crates/clustivo-analysis/src/sweep.rs:25-135` (in-memory snapshot sweep).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:72-79` (`handle_sweep_all_resources`).
   - **GUI View / Action:** `crates/clustivo-gui/src/state.rs:3599-3614` (`:all` / `:ketall`), `crates/clustivo-gui/src/views/table.rs:94-109, 385-456` (`:all` toggle, time-window buttons `All Time`/`15m`/`1h`/`24h`, exclude kind chips).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1372` (`sweep_all_filters_by_kind_namespace_labels_time_and_truncates`), `crates/clustivo-k8s/tests/fakekube_integration.rs:1402`.
3. **Correctness & Edge-Case Audit:**
   - Live cluster `:all` sweep runs cleanly across every discovered listable API resource (core + CRDs) with bounded concurrency, partial-RBAC resilience, and safe cap truncation.
   - **`GAP-03.6-1`** (`crates/clustivo-gui/src/views/table.rs:385-456`, `crates/clustivo-gui/src/state.rs:3608`): The backend `SweepAllFilter` supports server-side `label_selector`, **but the GUI `:all` toolbar exposes no label-selector input** (`label_selector: None` is always passed!). Users also cannot add custom exclude kinds beyond the 4 hardcoded pills (`Event`, `EndpointSlice`, `ReplicaSet`, `Lease`).
   - **`GAP-03.6-2`** (`crates/clustivo-k8s/src/discovery.rs:795`, `crates/clustivo-analysis/src/sweep.rs:92`): The time-window filter (`15m`/`1h`/`24h`) compares only `rec.created_at_epoch_ms >= cutoff` (object creation time), omitting recently **updated** resources (e.g., via newest `managedFields[*].time`).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add a `-l` server-side label selector input and custom kind-exclusion chips (plus a truncation warning badge when `res.truncated == true`) to the `:all` bar in `table.rs:385` (`clustivo-gui`).
   - `[Quick Win - S]` Extract `last_updated_epoch_ms` from `managedFields[*].time` during projection so the `:all` time window matches both `"created/updated in last 15m / 1h / 24h"` (`clustivo-types`, `clustivo-k8s`, `clustivo-analysis`).

---

### `F-03.7` — Ad-Hoc RFC 9535 JSONPath Query & Export Bar

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/sweep.rs:145-590` (pure-Rust RFC 9535 parser & evaluator with `MAX_JSONPATH_DEPTH = 64` and `MAX_JSONPATH_RESULTS = 50_000`, `run_jsonpath_query`, `export_jsonpath_csv`, `export_jsonpath_json`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:81-106` (`handle_run_jsonpath_query`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/table.rs:458-555, 955-961, 1090-1097` (JSONPath input bar, inline preview chips, dynamic `JSONPath` table column, CSV/JSON export buttons), `crates/clustivo-gui/src/host.rs:2572-2603` (`GuiAction::ExportJsonPath`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1445` (`jsonpath_rfc9535_eval_projection_and_exports`).
3. **Correctness & Edge-Case Audit:**
   - The pure-Rust RFC 9535 JSONPath evaluator is clean, zero-dependency, depth- and result-bounded, and Secret payloads are already redacted in `summary_json` so JSONPath cannot leak Secret values.
   - **`BUG-03.7-1`** (`crates/clustivo-gui/src/host.rs:2572-2590`): `GuiAction::ExportJsonPath { csv: true }` re-implements CSV generation inline instead of calling `clustivo_analysis::export_jsonpath_csv(&res)`. Its manual formatter **omits the `kind` column**, **fails to quote/escape `cluster`, `namespace`, and `name`**, and **does not sanitize embedded newlines** in values!
   - **`GAP-03.7-1`** (`crates/clustivo-core/src/real_ops.rs:81-106`): `CoreCommand::RunJsonPathQuery` accepts only a single `cluster_id: ClusterId`—when viewing a multi-cluster merged table, JSONPath queries run against `active_cluster` only, leaving rows from other connected clusters showing `"—"` in the `JSONPath` column.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Replace the inline CSV builder in `host.rs:2572` with `clustivo_analysis::export_jsonpath_csv(&res)` (with RFC 4180 + spreadsheet formula-injection escaping) (`clustivo-analysis`, `clustivo-gui`).
   - `[Quick Win - S]` Extend `RunJsonPathQuery` to accept `cluster_ids: Vec<ClusterId>` so multi-cluster tables evaluate JSONPath across all selected clusters, plus add saved JSONPath snippet presets (`clustivo-types`, `clustivo-core`, `clustivo-gui`).

---

## Pillar 4 — Workloads, Derived Worst-Pod Health & Node Intelligence (`F-04.1`–`F-04.7`)

### `F-04.1` — Full Core Workload Coverage

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Discovery & Categorization:** `crates/clustivo-k8s/src/discovery.rs:185-260, 465-535` (all 15 core workload/cluster kinds: `Node`, `Namespace`, `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `ReplicationController`, `HorizontalPodAutoscaler`, `PodDisruptionBudget`, `PriorityClass`, `LimitRange`, `ResourceQuota`).
   - **Projection:** `crates/clustivo-k8s/src/projection.rs:703-720, 770-1350` (dedicated projections for Pod, Node, Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob, Namespace, plus generic condition/phase fallback).
   - **GUI Navigation & Table:** `crates/clustivo-gui/src/shell.rs:1810-1870`, `crates/clustivo-gui/src/views/table.rs:860-935`.
   - **Verified Tests:** `crates/clustivo-k8s/src/discovery.rs:880` (`classifies_core_gateway_dra_and_custom_categories`), `crates/clustivo-k8s/src/projection.rs:1410`, `crates/clustivo-core/tests/real_backend_e2e.rs:211`.
3. **Correctness & Edge-Case Audit:**
   - All 15 core workload kinds are discovered dynamically, categorized cleanly in the sidebar, watched via live reflectors, and rendered in the virtualized table.
   - Minor edge cases: (a) On `403` discovery fallback (`discovery.rs:185-256`), `ReplicationController` and `PriorityClass` are omitted from `BUILTINS`; (b) `HorizontalPodAutoscaler`, `PodDisruptionBudget`, and `CronJob` don't have specialized column sets in `table.rs:862-935` (relying on dynamic `extra_columns`, which works for `CronJob` Schedule).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add `ReplicationController` and `PriorityClass` to `seed_builtin_fallback`, and add tailored table columns for `CronJob` (`Schedule`, `Suspend`), `HPA` (`Targets`, `Min/Max/Replicas`), and `PDB` (`MinAvailable`, `AllowedDisruptions`) (`clustivo-k8s`, `clustivo-gui`).

---

### `F-04.2` — Derived Worst-Pod Workload Status + Hover Breakdown Card

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/triage.rs:219-330` (`derive_workload_status` matching direct/transitive `ownerReferences` + label selectors), `crates/clustivo-k8s/src/projection.rs:110-178` (`compute_derived_pod_health`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:845-940` (`refresh_derived_pod_health` recomputing worst-pod rollups on Pod/Workload watch batches).
   - **GUI View:** `crates/clustivo-gui/src/views/table.rs:738-773, 1043-1058` (`workload-hover-breakdown-card` mounted on Status pill hover), `crates/clustivo-gui/src/views/inspector.rs:531-565` (Derived Worst-Pod Health card in Overview).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:612`, `crates/clustivo-k8s/src/projection.rs:1505` (`computes_derived_pod_health_compact_label`).
3. **Correctness & Edge-Case Audit:**
   - Compact worst-state rollout (`CrashLoopBackOff (2) +1`, `OOMKilled (1)`, `ImagePullBackOff (3)`), transitive `Deployment -> ReplicaSet -> Pod` traversal, and zero-clone namespace scoping in `real.rs:845` work great for Deployments, StatefulSets, DaemonSets, ReplicaSets, and Jobs.
   - **`BUG-04.2-1`** (`crates/clustivo-core/src/real.rs:847-853, 899-905` & `crates/clustivo-gui/src/views/table.rs:892`): `refresh_derived_pod_health` explicitly handles `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, and `Job`, **but completely skips `CronJob`!** (`CronJob -> Job -> Pod` transitive ownership is never collected or rolled up, and `table.rs:892` omits `CronJob` from workload columns.)
   - **`GAP-04.2-1`** (`crates/clustivo-gui/src/views/table.rs:738-773`): The workload hover breakdown card renders state counts and total restarts, **but omits last termination/eviction reasons** (e.g., `OOMKilled exit 137`, `Evicted: ephemeral-storage`) specified in `F-04.2`.
   - **`GAP-04.2-2`** (`crates/clustivo-core/src/real.rs:860`): If a user watches `Deployments` before `Pods` have ever been watched in that cluster, `snapshot.resources_by_kind.get("/v1/Pod")` is absent and `derived_pod_health` remains `None` until Pods are visited.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Extend `refresh_derived_pod_health` to map `CronJob -> Job -> Pod` (and include `CronJob` in `table.rs:892`), and add top termination/eviction reasons to `DerivedPodHealth` and the `HoverCard` (`clustivo-types`, `clustivo-analysis`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Keep a lightweight cluster-wide Pod watch active whenever any workload view is open so `derived_pod_health` is always live on first visit (`clustivo-gui`).

---

### `F-04.3` — 1-Click Workload & Pod Lifecycle Actions

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Mutation Engine:** `crates/clustivo-k8s/src/mutations.rs:242-674, 1795-1825` (`scale_workload`, `rollout_restart`, `rollout_pause`, `rollout_resume`, `rollout_rollback`, `trigger_cronjob`, `suspend_job_or_cronjob`, `evict_pod`, `delete_resource`, `force_finalize`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:3049-3086`, `crates/clustivo-core/src/real_ops.rs:108-245`.
   - **GUI View / Action:** `crates/clustivo-gui/src/views/inspector.rs:3658-3920` (kind-scoped lifecycle buttons gated by `SafetyGuard` & RBAC `GUI-22`), `crates/clustivo-gui/src/views/table.rs:580-725` (row action strip).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:205, 1109` (`m2_m3_mutations_rollout_cronjob_evict_pvc_ingressclass_taints_multidoc_sa_and_files`), `crates/clustivo-core/tests/safety_and_mock.rs:491, 1173`.
3. **Correctness & Edge-Case Audit:**
   - All M1 and M2 mutations (Scale, Restart, Delete, Force Delete, Force Finalize, Logs, Previous Logs, Exec, Attach, Port-Forward, Pause/Resume, Rollback, Trigger CronJob, Suspend/Resume, Evict Pod with PDB 429 preservation) are implemented cleanly end-to-end with RFC 6902 rollback JSON Patch (`DOM-26` RFC 1123 CronJob name sanitization, kind-scoped UI buttons).
   - **`GAP-04.3-1`** (`crates/clustivo-gui/src/views/inspector.rs:3791-3806`): Clicking **Rollout Rollback** dispatches `RolloutRollback { key, to_revision: None }` directly through the confirmation modal—there is **no revision picker** and **no revision YAML diff preview** (`F-04.3` specifies `"Rollout Rollback (with revision diff)"`).
   - **`GAP-04.3-2`** (`crates/clustivo-k8s/src/mutations.rs:344-350` vs `crates/clustivo-gui/src/views/inspector.rs:3664, 3790`): The GUI renders the `"Rollback"` button for `Deployment`, `StatefulSet`, and `DaemonSet` (`supports_rollout`), **but `mutations.rs:344` explicitly rejects anything other than `Deployment`!** Clicking Rollback on a StatefulSet or DaemonSet always errors (`"rollout rollback only supports Deployments"`).
4. **Upgrade Opportunities:**
   - `[Medium - M]` Add a Rollback Revision Picker modal showing owned `ReplicaSet`/`ControllerRevision` history with an embedded `DiffView` against the active template before confirming (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Support `StatefulSet` and `DaemonSet` rollbacks via `apps/v1` `ControllerRevision` in `mutations.rs:344` (or hide the Rollback button on non-Deployments until implemented) (`clustivo-k8s`, `clustivo-gui`).

---

### `F-04.4` — Node Allocatable Bars, Conditions, Disk & GPU Metrics

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Projection & Metrics Engine:** `crates/clustivo-k8s/src/projection.rs:1012-1070` (`project_node` extracting Ready/NotReady/Unknown, `*Pressure` flags, `SchedulingDisabled`, allocatable CPU/Mem), `crates/clustivo-k8s/src/metrics.rs:332-480` (`fetch_kubelet_node_stats`, `query_dcgm_gpu_utilization`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:1291-1375` (`handle_fetch_kubelet_node_stats` combining kubelet `stats/summary` + DCGM GPU metrics).
   - **GUI View:** `crates/clustivo-gui/src/views/table.rs:766-798, 908-922, 1066-1090, 1170-1208` (Node allocatable bars amber ≥80% / red ≥95% & condition HoverCard), `crates/clustivo-gui/src/views/promql.rs:431-530` (kubelet disk & DCGM GPU cards).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:1402`, `crates/clustivo-k8s/tests/f20_k8s_integration.rs:713`, `crates/clustivo-core/tests/real_backend_e2e.rs:1214`, `crates/clustivo-gui/src/views/promql.rs:737`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-04.4-1`** (`crates/clustivo-gui/src/views/table.rs:770` vs `crates/clustivo-k8s/src/projection.rs:1043`): **Silent live-cluster casing bug!** `project_node` writes `record.extra_columns.insert("Conditions", pressure_flags.join(","))` (capital `C`), while `table.rs:770` reads `rec.extra_columns.get("conditions")` (lowercase `c`). Because `BTreeMap<String, String>` is case-sensitive, **Node pressure conditions (`MemoryPressure`, `DiskPressure`, `PIDPressure`) NEVER render in the Node Condition HoverCard on live clusters!**
   - **`BUG-04.4-2`** (`crates/clustivo-gui/src/views/table.rs:1066-1089`): When `Metrics Server` is absent (`rec.cpu_usage_m == None` / `rec.mem_usage_bytes == None`), the Node table renders `0m (0%)` / `0 B (0%)` in healthy green instead of `"N/A"` or falling back to requested/allocatable ratio!
   - **`GAP-04.4-1`** (`crates/clustivo-gui/src/views/promql.rs:431-530` vs `views/table.rs` & `views/inspector.rs`): Kubelet root-filesystem disk usage and DCGM GPU utilization are surfaced **only inside the PromQL › Node Stats sub-tab**, NOT on the Nodes table or inside a Node's Inspector Drawer Overview, and per-Pod GPU utilization (DCGM with allocated-GPU fallback) is not rendered on Pod rows or Pod Inspector.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix `"Conditions"` vs `"conditions"` lookup in `table.rs:770` (checking both cases + `status.conditions` messages/transitions), and render `"N/A"` (or requested % labeled `req`) when live usage metrics are absent (`clustivo-gui`).
   - `[Medium - M]` Auto-fetch kubelet stats when opening a Node in the Inspector Drawer and display inline RootFS Disk bar, DCGM GPU utilization / VRAM bar (with allocated-GPU fallback), and graceful RBAC notice (`clustivo-gui`).

---

### `F-04.5` — Virtual Node Pool Grouping

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/node_topology.rs:285-299` (`detect_node_pool` checking `eks.amazonaws.com/nodegroup`, `karpenter.sh/nodepool`, `cloud.google.com/gke-nodepool`, `kubernetes.azure.com/agentpool`, `node.clustivo.io/pool`), `crates/clustivo-analysis/src/capacity.rs:365-555` (`append_cluster_capacity` aggregating CPU/Mem/Pod/GPU by `CapacityRowLevel::NodePool`).
   - **GUI View:** `crates/clustivo-gui/src/views/capacity.rs:212-360` (collapsible `Cluster -> NodePool -> Node -> Pod -> Container` tree).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1078`.
3. **Correctness & Edge-Case Audit:**
   - Cloud autoscaler node-pool label detection and capacity rollups work cleanly in the Capacity Matrix.
   - **`GAP-04.5-1`** (`crates/clustivo-analysis/src/node_topology.rs:285-299`, `crates/clustivo-analysis/src/capacity.rs:400-445`):
     1. `detect_node_pool` ignores `agentpool` (unprefixed AKS label cited in spec alongside `kubernetes.azure.com/agentpool`), and does **not** support grouping/sub-grouping by **capacity type (`spot`/`on-demand`)**, **architecture (`kubernetes.io/arch`)**, or **availability zone (`topology.kubernetes.io/zone`)**.
     2. Node Pool rows do **not** compute or display **kubelet version skew badges** when nodes in a pool run mismatched kubelet versions.
   - **`GAP-04.5-2`** (`crates/clustivo-gui/src/views/table.rs`, `crates/clustivo-gui/src/views/topology.rs:872`): Virtual Node Pool grouping is **only visible in the Capacity Matrix view**—neither the Nodes table (`:no`) nor `Nodes › Topology` (`render_node_topology`) exposes a `"Group by Node Pool / Zone / Arch / Capacity Type"` toggle!
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add `agentpool` fallback, extract spot/on-demand (`eks.amazonaws.com/capacityType`, `karpenter.sh/capacity-type`, `cloud.google.com/gke-preemptible`), `arch`, `zone`, and kubelet version skew metadata per Node Pool (`clustivo-types`, `clustivo-analysis`).
   - `[Medium - M]` Add a `"Group by: None | Pool | Zone | Arch | Spot/On-Demand"` pill bar on the Nodes (`:no`) table and wire `render_node_topology` to consume `build_node_topology` (`clustivo-gui`).

---

### `F-04.6` — Node Operations (Cordon, Uncordon, Drain, Taints/Labels)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Mutation Engine:** `crates/clustivo-k8s/src/mutations.rs:1441-1792` (`patch_node_taints_labels`, `cordon_node`, `uncordon_node`, two-phase `drain_node` / `drain_node_with_force` checking mirror pods, terminated pods, DaemonSets, `emptyDir`, standalone pods, and PDB HTTP `429` dry-run/live).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:661-754`, `crates/clustivo-core/src/real_ops.rs:325-430`.
   - **GUI View / Action:** `crates/clustivo-gui/src/views/inspector.rs:3191-3545` (Cordon, Uncordon, Drain dialog w/ `ignore_daemonsets`, `delete_emptydir_data`, grace period, PDB Preview & Execute, plus inline Taint & Label editor), `crates/clustivo-gui/src/host.rs:3070-3120`.
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:205, 1109`, `crates/clustivo-gui/src/state.rs:7029` (node taint/label patch test).
3. **Correctness & Edge-Case Audit:**
   - Excellent two-phase drain safety: preflight validates all pods before cordoning/evicting, dry-run eviction surfaces real PDB `429` blocks, Prod drain requires typed node-name confirmation, and Taints/Labels support batch add/remove cleanly.
   - **`GAP-04.6-1`** (`crates/clustivo-k8s/src/mutations.rs:1735-1790`, `crates/clustivo-core/src/real_ops.rs:355-395`): `drain_node` awaits all pod evictions sequentially and emits only a single final `CoreEvent::DrainCompleted(report)` at the end—there is **no live per-pod eviction progress stream** while draining a node with dozens of pods (`F-04.6`: `"and live eviction progress"`).
   - **`GAP-04.6-2`** (`crates/clustivo-gui/src/views/inspector.rs:3260-3345`, `crates/clustivo-types/src/ops.rs`): Although `drain_node_with_force` exists in `mutations.rs:1572`, `DrainOptions` and the GUI Drain dialog expose no `--force` toggle for unmanaged standalone pods, and `node_labels.iter().take(12)` (`inspector.rs:3470`) truncates node labels without a "show all" toggle.
4. **Upgrade Opportunities:**
   - `[Medium - M]` Add a `CoreEvent::DrainProgress { node_name, evicted, total, current_pod, status }` progress channel during `drain_node` and render a live progress bar + per-pod log inside the Inspector Drain card (`clustivo-types`, `clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Add an opt-in `--force` (evict unmanaged pods) checkbox to `DrainOptions` and the Drain dialog, plus remove the 12-label display cap with a collapsible label search (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).

---

### `F-04.7` — Dynamic Resource Allocation (DRA) & Accelerators

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Discovery & Categorization:** `crates/clustivo-k8s/src/discovery.rs:905` (`classify_resource_category("resource.k8s.io", ..) => ResourceCategory::Dra`).
   - **Analysis Engine:** `crates/clustivo-analysis/src/node_topology.rs:116-130, 326-375` (`ResourceSlice` device counting per node, `nvidia.com/gpu` / `amd.com/gpu` / `google.com/tpu` allocatable & requested accounting), `crates/clustivo-analysis/src/capacity.rs:424-540` (`gpu_count` aggregation).
   - **GUI Views:** `crates/clustivo-gui/src/shell.rs:1822, 1832` (`"DRA & Accelerators"` sidebar group), `crates/clustivo-gui/src/views/pulse.rs:251-330` (GPU & DRA ResourceSlice KPI tile), `crates/clustivo-gui/src/views/capacity.rs:349` (GPU count badge).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1057`, `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:279`.
3. **Correctness & Edge-Case Audit:**
   - `ResourceCategory::Dra` cleanly surfaces `ResourceClaims`, `ResourceClaimTemplates`, `DeviceClasses`, and `ResourceSlices` in the sidebar whenever the cluster serves `resource.k8s.io/*`.
   - **`BUG-04.7-1`** (`crates/clustivo-gui/src/views/pulse.rs:264`): Pulse computes `dra_slices` by looking up **only** `cs.resources_by_kind.get("resource.k8s.io/v1beta1/ResourceSlice")`! On Kubernetes 1.34+ (where DRA graduated to GA `resource.k8s.io/v1`) or 1.33 (`v1beta2`), `pulse.rs:264` **always displays `0 DRA ResourceSlices`**!
   - **`GAP-04.7-1`** (`crates/clustivo-k8s/src/projection.rs:703-725`, `crates/clustivo-gui/src/views/table.rs:862-935`): There is **no specialized projection or table columns** for `ResourceSlice` (showing `Driver`, `Node`, `Pool`, `Device Count`, `Attributes/Capacity`) or `ResourceClaim` (`DeviceClass`, `Allocation State`, `ReservedFor`).
   - **`GAP-04.7-2`** (`crates/clustivo-gui/src/views/topology.rs:872-1168`): `render_node_topology` bypasses `build_node_topology`, so neither GPU inventory (`gpu_allocatable`/`gpu_requested`) nor DRA slices/devices are rendered on Node Topology cards.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Replace the hardcoded `"resource.k8s.io/v1beta1/ResourceSlice"` key in `pulse.rs:264` with a version-agnostic scan over `k.starts_with("resource.k8s.io/") && k.ends_with("/ResourceSlice")` (`clustivo-gui`).
   - `[Quick Win - S]` Add dedicated `project_resource_slice` & `project_resource_claim` projections in `projection.rs` exposing `Driver`, `Node`, `Pool`, `Devices`, and `Capacity/Attributes` columns natively in the table (`clustivo-k8s`, `clustivo-gui`).
   - `[Medium - M]` Add a dedicated Accelerators & DRA summary strip inside Node Topology and Capacity Matrix showing per-vendor GPU/TPU allocation (`nvidia.com/gpu`, `amd.com/gpu`, `google.com/tpu`) and DRA device pools (`clustivo-gui`).

---

## Pillar 5 — Core, Networking, Storage, Config/Secrets, RBAC & Dynamic CRDs (`F-05.1`–`F-05.8`)

### `F-05.1` — Core Networking & Gateway API First-Class Views

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Discovery & Categorization:** `crates/clustivo-k8s/src/discovery.rs:512-526, 880-910` (promotes `gateway.networking.k8s.io` — `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TCPRoute`, `TLSRoute`, `ReferenceGrant` — directly into `ResourceCategory::Networking`, alongside `Service`, `Endpoints`, `EndpointSlice`, `Ingress`, `IngressClass`, `NetworkPolicy`).
   - **Projection & Mutation Engine:** `crates/clustivo-k8s/src/projection.rs:1246-1265` (`project_service`), `crates/clustivo-k8s/src/mutations.rs:1375-1439` (`set_default_ingress_class`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:3094` (`handle_set_default_ingress_class`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/table.rs:922-934, 1081-1114` (Service `ip` & `svc_endpoints` columns), `crates/clustivo-gui/src/views/inspector.rs:3637-3656` (`SetDefaultIngressClass` action on `IngressClass`).
   - **Verified Tests:** `crates/clustivo-k8s/src/discovery.rs:880`, `crates/clustivo-k8s/tests/fakekube_integration.rs:1109`.
3. **Correctness & Edge-Case Audit:**
   - Gateway API resources are cleanly promoted under Networking when present, and `set_default_ingress_class` atomically clears prior default annotations before setting the new default.
   - **`BUG-05.1-1`** (`crates/clustivo-gui/src/views/table.rs:1086` vs `crates/clustivo-k8s/src/projection.rs:1258`): **Silent live-cluster casing bug!** `project_service` inserts `"ClusterIP"` (PascalCase) into `record.extra_columns`, while `table.rs:1086` looks up `rec.extra_columns.get("clusterIP")` (camelCase). On live clusters, **the Service IP column ALWAYS renders `"—"`**!
   - **`BUG-05.1-2`** (`crates/clustivo-gui/src/views/table.rs:1091-1114` vs `crates/clustivo-k8s/src/projection.rs:1246-1265`): Neither `project_service` nor `RealCoreBackend` ever populates `record.ready_ratio` or `record.extra_columns["endpoints"]` for `Service` objects by correlating `EndpointSlice`/`Endpoints`. When both are `None`, `table.rs:1111` falls through to `else { Cell::text("ready").muted() }`, so **Services with 0 ready endpoints or unmatched selectors are NEVER flagged in the live Services table — they falsely display `"ready"`!**
   - **`BUG-05.1-3`** (`crates/clustivo-gui/src/views/inspector.rs:2747` vs `crates/clustivo-k8s/src/projection.rs:1338`): While auditing Networking/Core Inspector views, `render_events` reads `ev.extra_columns.get("message")` (lowercase), whereas `project_event` inserts `"Message"` (capitalized)—causing Inspector event cards on live clusters to show the Event object name instead of its message.
   - **`GAP-05.1-1`** (`crates/clustivo-k8s/src/projection.rs`): No dedicated projections for `Ingress` (hosts/paths/class), `Gateway` (listeners/addresses/programmed), or `HTTPRoute` (parentRefs/hostnames/backends).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix `"ClusterIP"`/`"clusterIP"` (`table.rs:1086`) and `"Message"`/`"message"` (`inspector.rs:2747`) key lookups, and cross-index `EndpointSlice`/`Endpoints` into Service `ready_ratio` inside `RealCoreBackend::update_snapshot_batch` (falling back to `"unknown"` rather than `"ready"` when EndpointSlices aren't watched yet) (`clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Add dedicated `project_ingress` and `project_gateway_api` projections in `projection.rs` surfacing Hosts, Class, Listeners, and Accepted/Programmed status in Networking tables (`clustivo-k8s`).

---

### `F-05.2` — Storage & Safe PVC Resize

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Projection & Mutation Engine:** `crates/clustivo-k8s/src/projection.rs:1267-1290` (`project_pv_pvc`), `crates/clustivo-k8s/src/mutations.rs:676-788` (`resize_pvc` verifying positive growth + `StorageClass.allowVolumeExpansion == true`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:245-265` (`handle_resize_pvc`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/inspector.rs:3548-3604` (`inspector-pvc-resize-card`), `crates/clustivo-gui/src/host.rs:3120-3142` (`SubmitPvcResize`).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:1109` (`m2_m3_mutations_rollout_cronjob_evict_pvc_ingressclass_taints_multidoc_sa_and_files`).
3. **Correctness & Edge-Case Audit:**
   - Backend `resize_pvc` properly prevents shrinking and checks the backing (or default) `StorageClass.allowVolumeExpansion`.
   - **`BUG-05.2-1`** (`crates/clustivo-gui/src/views/inspector.rs:3554-3560` vs `crates/clustivo-k8s/src/projection.rs:1286`): **Silent live-cluster casing bug!** `project_pv_pvc` inserts `"Capacity"` (capital `C`) into `extra_columns`, while `inspector.rs:3554` looks up `r.extra_columns.get("capacity").or_else(|| r.extra_columns.get("storage"))` (lowercase). On live clusters, the PVC Resize Dialog **ALWAYS displays `"Current Capacity: —"`**!
   - **`BUG-05.2-2`** (`crates/clustivo-k8s/src/mutations.rs:677-788`, `crates/clustivo-gui/src/views/inspector.rs:3548-3604`): Neither `resize_pvc` nor the PVC Resize UI checks whether `pvc.status.phase == "Bound"`! Submitting a resize on an **Unbound/Pending** PVC does not show the required explicit pre-check explanation (`F-05.2`: `"displaying current capacity, requested size, StorageClass.allowVolumeExpansion check, and explicit explanation if expansion is unsupported or PVC is unbound"`).
   - **`GAP-05.2-1`** (`crates/clustivo-k8s/src/projection.rs:1267-1290`, `crates/clustivo-gui/src/views/inspector.rs:3548-3604`): `project_pv_pvc` does not project `reclaimPolicy`, `accessModes`, `storageClassName`, or `mountedBy` Pods; and the Resize Dialog doesn't surface `requested size` vs `bound capacity` or pre-disable resizing with an inline explanation when `allowVolumeExpansion == false`.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Fix `"Capacity"` lookup in `inspector.rs:3554`, add an explicit `Bound` phase check in `mutations.rs:695`, and pre-display `Requested`, `Capacity`, `StorageClass` + `allowVolumeExpansion` badge (disabling submit with an inline reason if unbound or non-expandable) (`clustivo-k8s`, `clustivo-gui`).
   - `[Quick Win - S]` Enrich `project_pv_pvc` with `AccessModes`, `StorageClass`, `ReclaimPolicy`, and cross-link `Mounted By` Pods in the Storage table (`clustivo-k8s`, `clustivo-gui`).

---

### `F-05.3` — In-Place Secret Decode, Reveal & Edit

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Projection & Mutation Engine:** `crates/clustivo-k8s/src/projection.rs:647-700` (strips `.data`/`.stringData` from cache; retains only `dataKeys` + public X.509 certs), `crates/clustivo-k8s/src/mutations.rs:1827-1865` (`reveal_secret`, `patch_secret_data`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real.rs:756-795`, `crates/clustivo-core/src/real_ops.rs` (`handle_patch_secret_data_cmd`), `crates/clustivo-core/src/safety.rs:568-585` (redacted audit record).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/inspector.rs:2775-3005` (`render_secrets`: reveal toggle, UTF-8/Base64 toggle, add key, trash + undo delete, copy with 30s auto-clear clipboard), `crates/clustivo-gui/src/host.rs:6288-6291` (`x` shortcut), `crates/clustivo-gui/src/host.rs:2935` (`SaveSecretEdits`).
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:205`, `crates/clustivo-core/tests/safety_and_mock.rs:617, 1135`, `crates/clustivo-gui/src/state.rs:7626` (cleared on minimize).
3. **Correctness & Edge-Case Audit:**
   - Strong security posture: Secret values are never cached in list projections, never persisted in SQLite audit logs, auto-cleared from inspector on drawer switch/minimize, and copied with a 30s auto-clear timer.
   - **`BUG-05.3-1`** (`crates/clustivo-gui/src/views/inspector.rs:2902-2958`): In Edit Mode, existing keys in `gui.inspector.secret_rows` render their values as **non-editable `text(row_item.value.clone())`** with only a trash/undo button. Users **cannot inline-edit an existing key's value** without manually re-typing its exact key name into the `"Add Key"` input!
   - **`BUG-05.3-2`** (`crates/clustivo-gui/src/views/inspector.rs:2812`): Secret Edit checks `RbacPerm::MutateWorkloads` (which evaluates Deployment/Pod verbs) instead of Secret `patch`/`update` RBAC—so an operator who can patch Secrets but not Deployments gets falsely locked out (and vice versa).
   - **`GAP-05.3-1`** (`crates/clustivo-gui/src/views/inspector.rs:2820-2995`):
     1. Read mode only offers a single global `"Reveal Secret"` button—there is **no per-key eye reveal icon**.
     2. Saving Secret edits dispatches `PatchSecretData` directly through the confirmation modal with **no key-level diff preview** (`F-05.3`: `"plus per-key trash icon with instant undo before save and diff preview"`).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Bind an inline `TextInput` (or `"Edit"` button that populates the key/value editor) per row in `inspector.rs:2902`, add a dedicated `RbacPerm::MutateSecrets` permission check, and add per-key eye reveal toggles (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).
   - `[Quick Win - S]` Show a clean key-level diff preview (`+ added`, `~ modified`, `- deleted`, with optional value mask toggle) inside the Secret save confirmation dialog before calling `PatchSecretData` (`clustivo-gui`).

---

### `F-05.4` — TLS Certificate Expiry Inspector & "Used By" Reverse Refs

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **X.509 & cert-manager Engine:** `crates/clustivo-analysis/src/tls.rs:1-837` (pure-Rust DER/PEM X.509 parser extracting Subject/Issuer DN, DNS/IP/URI SANs, NotBefore/NotAfter, chain length, self-signed flag, <30d warning, + `cert-manager.io` `Certificate`/`Issuer`/`ClusterIssuer` correlation), `crates/clustivo-k8s/src/projection.rs:585-690` (`extract_public_cert_payload` preserving public PEM/DER certificates in `summary_json["publicCerts"]` without caching `tls.key`).
   - **Reverse Refs Engine:** `crates/clustivo-core/src/real_helpers.rs:354-397` (`compute_used_by_refs`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:1482-1505` (`handle_inspect_tls_certs`).
   - **GUI View:** `crates/clustivo-gui/src/views/inspector.rs:374-428, 495-525, 692-735` (`render_tls_cert_card`, `used_by` clickable reverse links with Back navigation).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:456, 511`, `crates/clustivo-core/tests/real_backend_e2e.rs:2101` (`dom12_live_projected_tls_secret_inspect_and_sanitizer_e2e`), `crates/clustivo-gui/src/state.rs:6989`.
3. **Correctness & Edge-Case Audit:**
   - The pure-Rust X.509 PEM/DER parser + safe `publicCerts` projection (zero `tls.key` caching!) + `cert-manager` correlation is standout work.
   - **`BUG-05.4-1`** (`crates/clustivo-core/src/real_helpers.rs:354-397`): `compute_used_by_refs` has **two major omissions**:
     1. It returns `Vec::new()` immediately for **`ServiceAccount`** (`if !matches!(kind, "ConfigMap" | "Secret" | "PersistentVolumeClaim")`), completely ignoring `Pod.spec.serviceAccountName`, `RoleBinding`, and `ClusterRoleBinding` subjects!
     2. Even for `ConfigMap` and `Secret`, it **ONLY scans `pod.spec.volumes[*]`** (`configMap.name` / `secret.secretName`). It misses `spec.containers[*].envFrom`, `spec.containers[*].env[*].valueFrom`, `spec.initContainers[*]`, `spec.imagePullSecrets`, `spec.volumes[*].projected.sources[*]`, and `Ingress.spec.tls[*].secretName`! Consequently, most env-injected Secrets/ConfigMaps and TLS Secrets falsely report `"No resources reference this object"`.
   - **`GAP-05.4-1`** (`crates/clustivo-gui/src/views/table.rs`, `crates/clustivo-gui/src/views/inspector.rs:692-735`): No **`Orphan` badge** is displayed on unused ConfigMaps, Secrets, PVCs, or ServiceAccounts in tables or the Inspector Overview.
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Expand `compute_used_by_refs` (move to `clustivo-analysis` for pure unit-testability) to cover `ServiceAccount` (`Pod.spec.serviceAccountName`, `RoleBinding`/`ClusterRoleBinding`), Pod `envFrom`/`env.valueFrom`/`initContainers`/`imagePullSecrets`/`projected` volumes, and `Ingress.spec.tls` (`clustivo-analysis`, `clustivo-core`).
   - `[Quick Win - S]` Display an `Orphan` pill in `inspector.rs:693` and in ConfigMap/Secret/PVC/SA table rows when `used_by` is empty (excluding `default` SA and `kube-root-ca.crt`), plus a cluster-wide "Expiring Certs (<30d)" tile on Pulse (`clustivo-gui`).

---

### `F-05.5` — Aggregated Dynamic CRD Browser (`domain › api-group › Kind`)

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Discovery & Printer Columns Engine:** `crates/clustivo-k8s/src/discovery.rs:70-180, 610-725` (`Discovery::run_aggregated` with legacy `Discovery::run` and `403` fallback, paginated `limit=50` CRD fetch + `extract_printer_columns_from_crd`, multi-version indexing `DOM-27`), `crates/clustivo-k8s/src/projection.rs:90-105, 196-395` (`eval_simple_jsonpath` supporting `[*]`, negative indices, `[?(@.type=='Ready')]` filters, date relative age).
   - **GUI Sidebar Tree & Table:** `crates/clustivo-gui/src/shell.rs:1872-1968` (collapsible `domain › api-group › Kind` CRD tree with live item count badges), `crates/clustivo-gui/src/views/table.rs:55-62, 938-947, 991-998` (native dynamic CRD `additionalPrinterColumns` rendering).
   - **Verified Tests:** `crates/clustivo-k8s/src/discovery.rs:913, 941, 987`, `crates/clustivo-k8s/src/projection.rs:1456`, `crates/clustivo-k8s/tests/fakekube_integration.rs:87`.
3. **Correctness & Edge-Case Audit:**
   - Works end-to-end against live clusters including aggregated discovery, legacy fallback, paginated CRD loading, printer-column JSONPath evaluation, and hierarchical sidebar grouping.
   - Minor note: `table.rs:59` caps dynamic `additionalPrinterColumns` at `4` columns (`collect_dynamic_extra_columns(&rec_refs, 4)`) and ignores CRD `priority` ordering (priority `0` columns should take precedence over priority `1` columns).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Sort CRD `additionalPrinterColumns` by `priority == 0` first and add a sidebar CRD search filter box when clusters have >20 CRDs (`clustivo-k8s`, `clustivo-gui`).
   - `[Medium - M]` Add a live background CRD object count refresher (or lazy count-on-expand per domain) so sidebar CRD badges populate even before clicking into each Kind (`clustivo-k8s`, `clustivo-core`).

---

### `F-05.6` — Ecosystem Operator Micro-Views (Auto-Activated)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Analysis Engine:** `crates/clustivo-analysis/src/operators.rs:1-1129` (`detect_operators`, `extract_operator_summary` for all 8 operators: `cert-manager`, `KEDA`, `Karpenter`, `CloudNativePG`, `External Secrets Operator`, `KubeVirt`, `OLM`, `Prometheus Operator`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:2539-2557` (`handle_inspect_operators`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/table.rs:1326-1430` (`render_operators_microview_strip`), `crates/clustivo-gui/src/host.rs:5276-5304` (`GuiAction::RunOperatorQuickAction`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round2_webhooks_operators.rs:507, 531` (`all_eight_ecosystem_operators_are_detected_and_summarized`), `crates/clustivo-gui/tests/shell_audit.rs:206`.
3. **Correctness & Edge-Case Audit:**
   - The `clustivo-analysis` operator detection & tailored status extraction across all 8 ecosystems is comprehensive and well-tested.
   - **`BUG-05.6-1`** (`crates/clustivo-gui/src/host.rs:5276-5304`): Look at `GuiAction::RunOperatorQuickAction`:
     - Only `"start"` and `"stop"` (KubeVirt `VirtualMachine` `spec.running`) build an actual CRD patch.
     - **EVERY OTHER operator quick action** emitted by `operators.rs`—including `"renew"` (cert-manager `Certificate`), `"restart"` (KubeVirt VM), `"pause"`/`"resume"` (KEDA `ScaledObject`), `"sync"`/`"refresh"` (ESO `ExternalSecret`), `"backup"` (CNPG `Cluster`)—falls into `_ => ConfirmActionKind::RolloutRestart { key }`! Because `rollout_restart` patches `/spec/template/metadata/annotations`, **every non-start/stop operator quick action fails or corrupts CRDs on a live cluster!**
   - **`GAP-05.6-1`** (`crates/clustivo-core/src/real_ops.rs:2539-2557`): `handle_inspect_operators` only scans already-cached records in `self.snapshot_or_empty(&cluster_id)`. On a live cluster where the user has not manually clicked into each operator CRD kind first, `detect_operators` detects the CRDs from `discovered_kinds` but reports **`0 resources`** for every installed operator!
   - **`GAP-05.6-2`** (`crates/clustivo-gui/src/host.rs`): `CoreCommand::InspectOperators` is not automatically triggered on post-connect hydration—the user must manually click the `"Operators"` toolbar button (`table.rs:170`) to activate the strip!
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Replace the broken `_ => RolloutRestart` fallback in `host.rs:5276-5304` with proper CRD-specific patches (`cert-manager` renew annotation / trigger, KEDA `autoscaling.keda.sh/paused`, ESO `force-sync` annotation, KubeVirt VM subresource restart) (`clustivo-gui`, `clustivo-k8s`).
   - `[Medium - M]` Have `handle_inspect_operators` live-list discovered operator CRD resources (bounded concurrency, partial-RBAC tolerant) and auto-trigger `InspectOperators` once after cluster discovery completes (`clustivo-core`, `clustivo-gui`).

---

### `F-05.7` — Opt-In Container & Mounted PVC File Browser

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Exec & Sanitization Engine:** `crates/clustivo-k8s/src/mutations.rs:2025-2280` (`sanitize_container_path` rejecting `..`, `\`, control chars, relative paths; `list_container_files` via `ls -la -- <path>`; `read_container_file` via `cat -- <path>` with `MAX_CONTAINER_FILE_READ_BYTES` cap, timeout, and binary-safe base64 encoding; `parse_ls_la_output`).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:471-522` (`handle_list_container_files`, `handle_read_container_file`).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/inspector.rs:2491-2692` (`render_file_browser` gated by `RbacPerm::ExecPods`, directory drill-down, UTF-8 preview & Download File), `crates/clustivo-gui/src/host.rs:2954-3025`.
   - **Verified Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:1109` (`m2_m3_mutations_rollout_cronjob_evict_pvc_ingressclass_taints_multidoc_sa_and_files`).
3. **Correctness & Edge-Case Audit:**
   - Path sanitization, `--` option-injection prevention, bounded reads, execution timeouts, binary-safe base64 payloads, and `ExecPods` RBAC gating are cleanly implemented.
   - **`GAP-05.7-1`** (`crates/clustivo-gui/src/views/inspector.rs:2491-2565`):
     1. There is **no container switcher dropdown** for multi-container Pods inside the Files tab.
     2. There are **no mounted PVC / volume quick-jump chips** (extracting `spec.containers[*].volumeMounts[*].mountPath` for PVC-backed volumes so operators can click straight into a mounted PVC path without memorizing its mountPath).
   - **`GAP-05.7-2`** (`crates/clustivo-k8s/src/mutations.rs:2089, 2245`): Running `ls -la -- <path>` fails inside distroless containers (no `ls` binary) and breaks `parse_ls_la_output` on BusyBox/Alpine variants that emit different column counts or ISO dates with fewer than 9 whitespace tokens.
   - **`GAP-05.7-3`** (`crates/clustivo-core/src/safety.rs:80-137`, `crates/clustivo-gui/src/views/inspector.rs:2500`): `ListContainerFiles` and `ReadContainerFile` invoke Pod `exec`, yet are **not blocked in Read-Only mode** (`is_mutation: false` in `inspector.rs:2500` and omitted from `SafetyGuard`), creating a policy inconsistency with `F-01.7` blocking `PodExec` in read-only mode (and note: browsing `/var/run/secrets` via `ReadContainerFile` can read mounted tokens if exec is permitted).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Add a container selector pill bar and auto-extracted mounted PVC `mountPath` quick-jump chips at the top of `render_file_browser`, plus honor `SafetyGuard` read-only mode (or a dedicated `"Allow Read-Only File Browse"` setting) (`clustivo-gui`, `clustivo-core`).
   - `[Medium - M]` Improve `list_container_files` parser compatibility (handle ISO-8601 `ls -la` 8-column output and filenames with spaces/symlinks) and offer a clean diagnostic hint when `ls`/`cat` is absent in distroless containers (suggesting an ephemeral debug container) (`clustivo-k8s`).

---

### `F-05.8` — Admission Webhooks & ValidatingAdmissionPolicy Inspector

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Fetcher Engine:** `crates/clustivo-k8s/src/webhooks.rs:1-180` (`fetch_admission_webhooks` fetching `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, `ValidatingAdmissionPolicy` v1→v1beta1 fallback, `MutatingAdmissionPolicy`, and `MutatingAdmissionPolicyBinding` with `403`/`404` tolerance).
   - **Analyzer Engine:** `crates/clustivo-analysis/src/webhooks.rs:1-930` (`analyze_webhooks`, `analyze_webhook_objects` flagging `failurePolicy: Fail` + missing/0-ready-endpoint Services, wildcard `*/*`, `kube-system` interception, `timeoutSeconds > 10s`, CEL policies, and dangling bindings).
   - **Real Backend Handler:** `crates/clustivo-core/src/real_ops.rs:2408-2537` (`handle_inspect_webhooks`, including live on-demand fetching of webhook-referenced Services and Endpoints even when not currently watched!).
   - **GUI View / Action:** `crates/clustivo-gui/src/views/table.rs:1244-1375` (`render_webhooks_audit_strip`), `crates/clustivo-gui/src/state.rs:3615-3622` (`:webhooks` / `:wh` / `:admission`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round2_webhooks_operators.rs:71, 203, 434`, `crates/clustivo-k8s/tests/f20_k8s_integration.rs`, `crates/clustivo-core/tests/real_backend_e2e.rs:1214`, `crates/clustivo-gui/tests/shell_audit.rs:206`.
3. **Correctness & Edge-Case Audit:**
   - Strong live-cluster safety feature: actively probes referenced Services and Endpoints on demand so `failurePolicy: Fail` cluster-bricking webhooks are caught reliably even before watching Services/Endpoints.
   - **`BUG-05.8-1`** (`crates/clustivo-core/src/real_ops.rs:2412-2420`): `fetch_admission_webhooks` (`clustivo-k8s/src/webhooks.rs:144-174`) fetches both `mutating_admission_policies` and `mutating_admission_policy_bindings`, and `analyze_webhook_objects` has full audit support for them—**but `handle_inspect_webhooks` forgets to extend `webhook_objs` with `webhook_snap.mutating_admission_policies` and `webhook_snap.mutating_admission_policy_bindings`, silently dropping them on live clusters!**
   - **`GAP-05.8-1`** (`crates/clustivo-gui/src/views/table.rs:1244, 1323`): The webhook audit panel hard-truncates rendered entries at `r.entries.iter().take(8)` with no pagination or `"Show all N"` button, and entries aren't clickable to jump directly into the backing `Service` or `WebhookConfiguration` Inspector Drawer.
   - **`GAP-05.8-2`** (`crates/clustivo-core/src/real_ops.rs:2490-2525`): On-demand probing fetches legacy `v1/Endpoints` (`ep_kind`) when Endpoints aren't cached, rather than `discovery.k8s.io/v1` `EndpointSlice` (Kubernetes 1.33+ deprecated `v1/Endpoints` in favor of `EndpointSlice`).
4. **Upgrade Opportunities:**
   - `[Quick Win - S]` Extend `webhook_objs` in `real_ops.rs:2412-2420` with `webhook_snap.mutating_admission_policies` and `webhook_snap.mutating_admission_policy_bindings`, and query `EndpointSlice` (by label `kubernetes.io/service-name`) with `Endpoints` fallback (`clustivo-core`, `clustivo-k8s`).
   - `[Quick Win - S]` Remove the `.take(8)` truncation cap in `table.rs:1323` (use a scrollable card or dedicated view), add click-through links to open the offending WebhookConfiguration or backing Service in the Inspector Drawer, and surface `critical_count > 0` as a warning badge on Cluster Pulse (`clustivo-gui`).

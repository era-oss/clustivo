# Clustivo Post-`v0.1.0` Feature Re-Audit & Upgrade Review — Part 1 (Pillars 1–5)

> **Audit Target:** Commit `d225182` (`v0.1.0`)
> **Scope:** `docs/FEATURES.md` §3.1–§3.5 — **Pillars 1–5 (`F-01.1`–`F-05.8`, 43 features)**
> **Methodology:** Read-only, line-by-line source inspection across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui`. Zero speculative claims; every verdict, bug, and upgrade cites verified `file:line` evidence in `d225182`.

---

## 1. Executive Summary

### Feature Verdict Summary (43 Features)

| Pillar | Range | Features | Verified Complete | Partial | Bug Found | Bugs Catalogued |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Pillar 1** — Cluster Catalog, Multi-Cluster, Cloud & Network | `F-01.1`–`F-01.14` | 14 | 7 | 2 | 5 | 7 *(incl. 2 on Partial)* |
| **Pillar 2** — Dual Navigation Shell, k9s Mode & Palette | `F-02.1`–`F-02.7` | 7 | 2 | 4 | 1 | 2 *(incl. 1 on Partial)* |
| **Pillar 3** — Virtualized Tables & Property Filter DSL | `F-03.1`–`F-03.7` | 7 | 6 | 0 | 1 | 1 |
| **Pillar 4** — Workloads, Worst-Pod Health & Node/DRA | `F-04.1`–`F-04.7` | 7 | 4 | 0 | 3 | 3 |
| **Pillar 5** — Networking, Storage, Secrets, CRDs & Operators | `F-05.1`–`F-05.8` | 8 | 4 | 0 | 4 | 4 |
| **Total** | **`F-01.1`–`F-05.8`** | **43** | **23 (53.5%)** | **6 (14.0%)** | **14 (32.6%)** | **17** |

### Bug Severity Breakdown & Upgrade Inventory

| Metric | Count | Breakdown |
| :--- | :---: | :--- |
| **Total Remaining Bugs on `d225182`** | **17** | **1 `CRIT`** · **5 `HIGH`** · **7 `MED`** · **4 `LOW`** |
| **Critical (`CRIT`)** | **1** | `BUG-P1-01` (Secret editor corrupts binary keys on save & rejects binary Base64) |
| **High (`HIGH`)** | **5** | `BUG-P1-02` (Break-Glass modal blocked), `BUG-P1-03` (SSH bastion port `1080`/reconnect), `BUG-P1-04` (Operator quick actions wrong/broken), `BUG-P1-05` (Container file preview `"main"` + ISO `ls -la`), `BUG-P1-06` (`aliases.toml` dead code) |
| **Medium (`MED`)** | **7** | `BUG-P1-07`, `BUG-P1-08`, `BUG-P1-09`, `BUG-P1-10`, `BUG-P1-11`, `BUG-P1-12`, `BUG-P1-13` |
| **Low (`LOW`)** | **4** | `BUG-P1-14`, `BUG-P1-15`, `BUG-P1-16`, `BUG-P1-17` |
| **Total Concrete Upgrade Ideas (Matrix)** | **75** | **60 Quick Wins `[S]`** · **15 Enhancements `[M/L]`** *(13 `[M]` + 2 `[L]`)* |

> **Note:** 14 features carry the `Bug Found` verdict directly; 3 additional features (`F-01.12`, `F-01.13`, `F-02.7`) are marked `Partial` because specified capabilities are incomplete and also track corresponding bugs (`BUG-P1-16`, `BUG-P1-08`, `BUG-P1-10`), bringing the catalogued total to 17 bugs.

---

## 2. Per-Feature Verification Matrix (All 43 Features)

### Pillar 1 — Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles (`F-01.1`–`F-01.14`)

| ID | Feature | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F-01.1` | **Multi-File Kubeconfig Discovery & Live Watch** | **Verified Complete** | `crates/clustivo-k8s/src/kubeconfig.rs:124-397` (`discover_files_with_inputs`, `is_candidate_kubeconfig_file`, `start_watcher`, `MAX_KUBECONFIG_FILE_BYTES=16MiB`), `crates/clustivo-core/src/real.rs:740-860` (`start_kubeconfig_watcher`, 120ms debounce), `crates/clustivo-gui/src/views/settings.rs:926-1009` (extra paths UI) | None | `[S]` Surface skipped/malformed kubeconfig file warnings in Catalog banner instead of `tracing::warn!` only.<br>`[S]` Enforce `MAX_KUBECONFIG_FILE_BYTES` inside `build_kube_config_with_options` (`kubeconfig.rs:1066`) as well as `parse_kubeconfig_file`. |
| `F-01.2` | **Catalog Folders, Tags & Auth Security Badges** | **Verified Complete** | `crates/clustivo-k8s/src/kubeconfig.rs:424-690` (`detect_auth_provider`, `display_badge`, `insecure_skip_tls_verify`), `crates/clustivo-gui/src/views/catalog.rs:30-260` (folder filter bar, `Prod`/`Staging`/`Dev`, `Exec plugin`, `TLS not verified`, `Read-Only`, `Local Dev` badges) | None | `[S]` Add inline folder/tag/display-name/color editor directly on Catalog cards (currently requires editing `config.toml` or Settings).<br>`[M]` Support hierarchical nested folder paths (`a/b/c` tree collapse) rather than flat folder pills. |
| `F-01.3` | **Fault-Isolated Simultaneous Multi-Cluster Pool** | **Verified Complete** | `crates/clustivo-k8s/src/pool.rs:360-935` (`ClusterPool`, `DashMap` sessions, `connect_epochs`, `connect_cancels`, `CancelLinkGuard`), `crates/clustivo-core/src/real.rs:2772-2920` (`cleanup_cluster_resources`) | None | `[S]` Expose per-cluster connect latency & last-error diagnostics tooltip on Hotbar/Catalog cards.<br>`[M]` Add optional auto-reconnect backoff policy for transient network blips (halting immediately on `SignInNeeded`). |
| `F-01.4` | **Simultaneous Multi-Cluster & Multi-Namespace Merged Tables** | **Verified Complete** | `crates/clustivo-gui/src/state.rs:2090-2092, 3113-3140, 3436-3485` (`selected_clusters`, `NamespaceScope::Multiple`, `union_selected_namespaces`), `crates/clustivo-gui/src/shell.rs:1105-1109, 1445-1535` (Alt+Click Hotbar merge, multi-NS checkboxes), `crates/clustivo-gui/src/views/table.rs:861-876, 1082-1104` (color-coded Cluster & NS chips) | None | `[S]` Add a visible multi-cluster toggle pill strip in the table header so users do not need to discover `Alt+Click` on the Hotbar. |
| `F-01.5` | **Cluster Hotbar (Pinned Rail)** | **Bug Found** | `crates/clustivo-gui/src/shell.rs:1006-1425` (`render_hotbar`, right-click `mount_hotbar_quick_menu`, Shift+Click, Alt+Click), `crates/clustivo-gui/src/host.rs:6955-6972, 8190-8198` (`OpenClusterInSplitPane`, `Cmd/Ctrl+1..9`) | `BUG-P1-09` (`MED`) | `[S]` Allow pinning favorite `(cluster, namespace, view)` bookmarks onto the Hotbar, not just clusters.<br>`[S]` Support drag-and-drop reordering of pinned Hotbar entries. |
| `F-01.6` | **Instant Context/Namespace Switcher + Previous Toggle (`-`)** | **Verified Complete** | `crates/clustivo-gui/src/state.rs:3987-4012, 4379-4445, 4566-4586` (`:ns -`, `:ctx -`, `toggle_previous_namespace`), `crates/clustivo-gui/src/host.rs:8262-8271` (bare `-` and `_`), `crates/clustivo-gui/src/shell.rs:1427-1595` (searchable NS popover) | None | `[S]` Add a recent-namespaces MRU list (top 5) at the top of the Namespace Picker popover. |
| `F-01.7` | **Per-Cluster Read-Only Mode & Prod Confirmation Guardrails** | **Bug Found** | `crates/clustivo-core/src/safety.rs:321-575` (`SafetyGuard`, `BreakGlassStore`, `apply_auto_prod_defaults`, `check_command_with_break_glass`), `crates/clustivo-gui/src/shell.rs:128-135, 1680-1695` (3px crimson prod bar, `Global RO`/`Cluster RO` pill), `crates/clustivo-gui/src/state.rs:3097-3114, 3760-3870` | `BUG-P1-02` (`HIGH`) | `[S]` Show a subtle banner explaining auto-detected Production Read-Only lock with a 1-click Break-Glass shortcut on first cluster connect. |
| `F-01.8` | **Exec-Plugin Auth, Cert Resilience & SSO Re-Auth Flow** | **Bug Found** | `crates/clustivo-k8s/src/kubeconfig.rs:730-1115` (`wait_for_interactive_exec_plugin`, 15m ceiling, `build_kube_config_with_options`), `crates/clustivo-k8s/src/error.rs:13-295` (`SignInRequired`, `parse_device_code_hint`, `detect_encrypted_client_key`), `crates/clustivo-core/src/real.rs:2662-2725`, `crates/clustivo-gui/src/main.rs:50-130` (macOS PATH + Windows `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW`), `crates/clustivo-gui/src/shell.rs:575-660` | `BUG-P1-17` (`LOW`) | `[S]` Reuse the token/cert returned by `wait_for_interactive_exec_plugin` (or skip preflight until first 401/auth failure) to cut connect latency in half.<br>`[S]` Honor `SSL_CERT_FILE` / `SSL_CERT_DIR` explicitly in `TlsOverrideOptions` alongside per-cluster `ca_bundle_path`. |
| `F-01.9` | **Reusable Proxy & SSH Bastion / Coder Network Profiles** | **Bug Found** | `crates/clustivo-k8s/src/network.rs:1-860, 860-1000` (`ApiRateLimiter`, `SshTunnelSpec`, `SshTunnelHandle`, `matches_no_proxy`, `resolve_network_endpoint`), `crates/clustivo-platform/src/ssh_config.rs:1-380`, `crates/clustivo-core/src/real_helpers.rs:942-1020` (PTY proxy env), `crates/clustivo-gui/src/views/settings.rs:1187-1505` | `BUG-P1-03` (`HIGH`) | `[M]` Add an SSH tunnel supervisor with automatic free-port allocation, process exit monitoring, exponential backoff auto-reconnect, and interactive passphrase/MFA/host-key prompt modal.<br>`[S]` Propagate cluster `NetworkProfile` proxy env vars to `HelmCli` subprocesses as well as `kube::Client` and local PTYs. |
| `F-01.10` | **Guided Cloud Import Wizards (AWS EKS, Azure AKS, GCP GKE)** | **Bug Found** | `crates/clustivo-core/src/cloud_wizards.rs:1-560` (`discover_cloud_clusters`, `import_cloud_cluster_non_destructive`), `crates/clustivo-core/src/real_ops.rs:1987-2038`, `crates/clustivo-gui/src/views/settings.rs:1650-1790`, `crates/clustivo-gui/src/host.rs:4783-4802` | `BUG-P1-07` (`MED`) | `[M]` Add multi-region AWS SSO profile discovery, Azure subscription selector + `kubelogin` detection, and GCP `gke-gcloud-auth-plugin` presence check + `--account` pinning.<br>`[S]` Add dedicated `cloud_region_edit` input wired to `CoreCommand::DiscoverCloudClusters { region }`. |
| `F-01.11` | **Multi-Cluster Fleet Overview Dashboard** | **Verified Complete** | `crates/clustivo-gui/src/views/fleet.rs:1-625` (top KPI strip, Federation summary strip, per-cluster cards with K8s version, CP status, Node/Pod readiness bar, Popeye score ring, warnings, Break-Glass & state-aware connect/reauth) | None | `[S]` Add a "Connect All Pinned" / "Run Sanitizer Across Fleet" batch action in the Fleet header.<br>`[S]` Support filtering/sorting Fleet cards by environment (`Prod`/`Staging`/`Dev`) or health status (degraded first). |
| `F-01.12` | **Client-Side API Rate-Limit (QPS/Burst), Idle Pause & Concurrency Caps** | **Partial** | `crates/clustivo-k8s/src/network.rs:185-315` (`ApiRateLimiter`), `crates/clustivo-k8s/src/pool.rs:409-455` (`set_cluster_rate_limit`), `crates/clustivo-k8s/src/watch.rs:32, 326-345` (`MAX_CONCURRENT_NAMESPACE_LISTS=16`), `crates/clustivo-gui/src/host.rs:8419-8530` (`apply_visibility_transition`, idle pause, quit watchdog), `crates/clustivo-gui/src/views/settings.rs:940-970` | `BUG-P1-16` (`LOW`) | `[S]` Add per-cluster QPS/burst override controls in Settings > General/Network wired to `ClusterUserSettings.{api_qps, api_burst}`.<br>`[S]` Display live throttled-request counter (`rate_limiter.total_throttled()`) in cluster diagnostics/status bar. |
| `F-01.13` | **Application Projects (Cross-Namespace / Multi-Cluster Grouping)** | **Partial** | `crates/clustivo-gui/src/views/catalog.rs:420-542`, `crates/clustivo-gui/src/host.rs:3728-3778`, `crates/clustivo-core/src/real.rs:1665-1677, 4017` | `BUG-P1-08` (`MED`) | `[M]` Add multi-cluster/multi-namespace/label-selector editor for Projects and an "Activate Project Scope" pill in the toolbar that scopes Tables, Pulse, Topology, and Logs. |
| `F-01.14` | **Local Dev Cluster Detection Badges** | **Verified Complete** | `crates/clustivo-analysis/src/local_dev.rs:1-264` (vCluster, k3d, kind, OrbStack, Colima, Rancher Desktop, Docker Desktop, minikube, k3s, MicroK8s), `crates/clustivo-core/src/real_ops.rs:2053-2069`, `crates/clustivo-gui/src/views/catalog.rs:246-255`, `crates/clustivo-gui/src/views/fleet.rs:355-357`, `crates/clustivo-gui/src/shell.rs:1076-1081` | None | `[S]` Add detection for `Lima`, `Talos` (`talosctl` loopback), and `k0s` local clusters in `detect_local_dev_from_signals`. |

### Pillar 2 — Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette (`F-02.1`–`F-02.7`)

| ID | Feature | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F-02.1` | **Unified 3-Pane IDE Shell + 64 px Collapsible Icon Rail** | **Partial** | `crates/clustivo-gui/src/shell.rs:1-265, 662-1004, 1599-2360` (`SplitView`, Hotbar, 64px Icon Rail w/ scrollable flyout, Toolbar, Tabs, 2-pane split, Bottom Dock, Status Bar, distro-stripped version w/ hover tooltip) | `BUG-P1-09` (`MED`) | `[M]` Upgrade split workspace from 2 shared-cluster panes to up to 3 independent panes (`DockLayout`) with per-pane cluster/namespace/view state and drag-resizable dividers.<br>`[S]` Add double-click sidebar divider to reset width to default (`240px`). |
| `F-02.2` | **k9s-Style Command Mode (`:`) & Custom Aliases** | **Bug Found** | `crates/clustivo-platform/src/store.rs:1705-1748` (`AliasesFile`), `crates/clustivo-gui/src/state.rs:3873-4485` (`execute_k9s_command`), `crates/clustivo-gui/src/views/palette.rs:95-295` | `BUG-P1-06` (`HIGH`) | `[S]` Wire `load_aliases_or_default` / `save_aliases_atomic` into `CoreCommand::{LoadAliases, SaveAliases}`, resolve per-cluster overrides ahead of global aliases, and expose an Aliases editor in Settings.<br>`[S]` Show `:command` tab-completion hints and user aliases directly in the `:` Command Mode list. |
| `F-02.3` | **Global Fuzzy Command Palette (`Cmd/Ctrl+K`)** | **Verified Complete** | `crates/clustivo-gui/src/views/palette.rs:84-305` (`palette_visible_range`, live cluster dots, badges, `Keybind` keycaps), `crates/clustivo-gui/src/host.rs:8082-8126` (`mod+k`/`mod+p`, up/down/enter) | None | `[S]` Add recent-commands MRU boosting and `>` action-only / `@` resource-only prefix filters in Command Palette. |
| `F-02.4` | **Vim/k9s Hotkeys, Custom Keymaps & Live Cheat Sheet (`?`)** | **Partial** | `crates/clustivo-platform/src/store.rs:1691-1810` (`keymaps.toml`), `crates/clustivo-core/src/real_ops.rs:2374-2425`, `crates/clustivo-gui/src/host.rs:7886-8340` (28 custom keymap actions, `tx.text_focused()` + modal guards), `crates/clustivo-gui/src/views/palette.rs:470-620` (`?` cheat sheet), `crates/clustivo-gui/src/views/settings.rs:1792-1840` | None | `[M]` Replace the plain `chord` text box in Settings > Keymaps with a live key-capture `ShortcutRecorder` widget that detects chord conflicts.<br>`[S]` Support `gg`/`G` (jump top/bottom) and `Ctrl+U`/`Ctrl+D` page jumps in resource tables. |
| `F-02.5` | **Developer & Operator Persona Presets** | **Verified Complete** | `crates/clustivo-gui/src/shell.rs:1770-1925` (`SidebarPersona::Developer` vs `Operator` switcher, reordered insight views & resource categories; all views remain accessible via `:command`) | None | `[S]` Persist a third customizable "Custom" sidebar preset allowing users to pin/hide sidebar groups per persona. |
| `F-02.6` | **Independent Per-Cluster Workspace State & Multi-Window** | **Partial** | `crates/clustivo-gui/src/state_models.rs:2840-2995` (`PersistedUiWorkspaceState` v2 JSON in SQLite `kv_state`: tabs, active tab, filter, column widths, collapsed cards, namespace scope, split pane, bottom dock), `crates/clustivo-platform/src/store.rs:640` *(secondary OS window tear-out explicitly deferred post-v0.1.0)* | None | `[L]` Implement secondary OS window tear-out for tabs (e.g., Logs/Topology on a second monitor) once Rune multi-window support stabilizes.<br>`[S]` Persist active Inspector tab and sort column/direction inside `PersistedUiWorkspaceState`. |
| `F-02.7` | **System Tray Quick-Switcher Overlay (`OverlayHandle`) & macOS Dock Reopen** | **Partial** | `crates/clustivo-gui/src/host.rs:144-260, 8407-8415, 8618-8670` (`TrayQuickSwitcherState`, `view_tray_quick_switcher`, `evaluate_close_request`, `on_reopen`, `on_close_request`, `app.overlay`) | `BUG-P1-10` (`MED`) | `[L]` Register a native OS system tray / menu-bar icon (with cluster health badge & click-to-toggle `tray_overlay`) so minimized-to-tray users can summon Quick-Switcher from any desktop space. |

### Pillar 3 — Virtualized 100k+ Row Tables & Property Filter DSL (`F-03.1`–`F-03.7`)

| ID | Feature | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F-03.1` | **High-Throughput Virtualized Informer Tables** | **Verified Complete** | `crates/clustivo-k8s/src/watch.rs:30, 175-250, 410-450` (`INITIAL_CHUNK_SIZE=2000`, reflector delta batches), `crates/clustivo-k8s/src/projection.rs:20-115` (thin `ResourceRecord`), `crates/clustivo-gui/src/views/table.rs:830-1305` (`rune_kit::Table`, UID row keys, ticking `Age`) | None | `[S]` Tick `WAKE_AGE_TICK` every `1s` (instead of `5s`, `host.rs:8529`) when any visible row has `age < 60s` so sub-minute Pod ages count smoothly.<br>`[M]` Add multi-row checkbox selection for batch delete / restart / YAML export. |
| `F-03.2` | **Column-Aware Property Filter DSL** | **Verified Complete** | `crates/clustivo-types/src/filter.rs:1-790` (`ColumnFilterExpr::parse`/`evaluate`, `AND`/`OR`/parens, `=`, `!=`, `:`, `!:`, `~`, `!~`, numeric/quantity/duration ops, `-l` equality & set-based selectors, cached regexes), `crates/clustivo-gui/src/views/table.rs:58-92, 274-470` (removable chips + live autocomplete) | None | `[S]` Trigger autocomplete popover automatically as the user types column names or operators (not only on clicking "Suggest").<br>`[S]` Allow saving named filter presets per resource kind in SQLite. |
| `F-03.3` | **Smart Name-Cell Hidden-Match Chips** | **Verified Complete** | `crates/clustivo-types/src/filter.rs:116-245` (hidden-column match tracking), `crates/clustivo-gui/src/views/table.rs:1032-1080` (adaptive `chip_budget` + `+N` overflow chip with full-match `Tooltip`) | None | `[S]` Compute `chip_budget` from the actual rendered `name` column pixel width (from `persisted_column_widths` / layout) rather than character-length heuristics. |
| `F-03.4` | **Error Zoom Toggle (`Ctrl+Shift+Z` / `Alt+Z`)** | **Verified Complete** | `crates/clustivo-gui/src/host.rs:8151-8159` (`!tx.text_focused()` guarded), `crates/clustivo-gui/src/shell.rs:1707-1721`, `crates/clustivo-gui/src/views/table.rs:124-136`, `crates/clustivo-gui/src/state.rs:3455, 3473` | None | `[S]` Show an Error Zoom badge count (e.g., `Error Zoom (3)`) in the toolbar when active cluster has degraded/unhealthy items in the current kind. |
| `F-03.5` | **Column Resize, Auto-Fit, Sorting & Custom Label Columns** | **Bug Found** | `crates/clustivo-gui/src/views/table.rs:274-335, 956-972, 1280-1293`, `crates/clustivo-gui/src/host.rs:5778-5899` (`AutoFitTableColumns`, `ResetTableColumnWidths`), `crates/clustivo-gui/src/state.rs:2724-2805` | `BUG-P1-11` (`MED`) | `[S]` Add a persistent `+ Col` toolbar trigger (always visible even on unfiltered tables) and fix `"label:"` column ID prefix in Auto-Fit/Reset.<br>`[M]` Support `Shift+Click` multi-column sorting and persist column widths immediately on drag-resize completion. |
| `F-03.6` | **Exhaustive "All Resources" Sweep (`:all` / `ketall`)** | **Verified Complete** | `crates/clustivo-k8s/src/discovery.rs:22-23`, `crates/clustivo-k8s/src/pool.rs:1220-1260`, `crates/clustivo-analysis/src/sweep.rs:24-145`, `crates/clustivo-gui/src/views/table.rs:474-545` (`15m`/`1h`/`24h` windows, exclude chips), `crates/clustivo-gui/src/state.rs:4175-4191` | None | `[S]` Pass `-l ...` label selectors extracted from the Property Filter bar directly into `SweepAllFilter::label_selector` for server-side filtering during `:all` sweeps.<br>`[S]` Allow excluding arbitrary discovered CRD kinds (not just the 4 hardcoded chips). |
| `F-03.7` | **Ad-Hoc RFC 9535 JSONPath Query & Export Bar** | **Verified Complete** | `crates/clustivo-analysis/src/sweep.rs:150-650` (pure-Rust RFC 9535 evaluator, depth 64 / 50k cap, CSV formula neutralization, JSON export), `crates/clustivo-gui/src/views/table.rs:547-616, 975-982, 1227-1234` (live `JSONPath` table column + CSV/JSON export) | None | `[S]` Add a quick-snippet dropdown of common Kubernetes JSONPath queries (e.g., container images, QoS, node taints, PVC capacity).<br>`[S]` Allow adding multiple simultaneous JSONPath projection columns for multi-column CSV exports. |

### Pillar 4 — Workloads, Derived Worst-Pod Health & Node Intelligence (`F-04.1`–`F-04.7`)

| ID | Feature | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F-04.1` | **Full Core Workload Coverage** | **Bug Found** | `crates/clustivo-k8s/src/discovery.rs:195-290, 505-545`, `crates/clustivo-k8s/src/projection.rs:711-1200, 1697-1715` (all 15 core kinds), `crates/clustivo-gui/src/views/table.rs:880-946` | `BUG-P1-12` (`MED`) | `[S]` Add tailored table columns for `HorizontalPodAutoscaler` (`Targets`, `Min/Max`, `Replicas`), `PodDisruptionBudget` (`MinAvailable`/`AllowedDisruptions`), and `Job` (`Duration`, `Completions`). |
| `F-04.2` | **Derived Worst-Pod Workload Status + Hover Breakdown Card** | **Bug Found** | `crates/clustivo-k8s/src/projection.rs:117-182` (`compute_derived_pod_health`), `crates/clustivo-gui/src/views/table.rs:743-786, 1130-1158` (`HoverCard`), `crates/clustivo-gui/src/state.rs:3496-3501` | `BUG-P1-14` (`LOW`) | `[S]` Include last termination / eviction reason (e.g., `OOMKilled exit 137`) directly inside the `HoverCard` breakdown rows.<br>`[S]` Click a status pill inside the HoverCard to jump to the Pods table pre-filtered to that workload & state. |
| `F-04.3` | **1-Click Workload & Pod Lifecycle Actions** | **Verified Complete** | `crates/clustivo-k8s/src/mutations.rs:254-798, 2175-2218` (scale, rollout restart/pause/resume/rollback via RFC 6902 JSON Patch across Deployment/StatefulSet/DaemonSet, CronJob trigger/suspend, PDB-aware Pod evict, delete/force-delete, force-finalize), `crates/clustivo-gui/src/views/inspector.rs:4550-4780` | None | `[M]` Add a Rollback Revision Picker modal showing revision history + YAML diff between current and target ReplicaSet/ControllerRevision before confirming rollback.<br>`[S]` Expose Scale & Rollout Restart directly in the table selected-row action strip (not only inside Inspector). |
| `F-04.4` | **Node Allocatable Bars, Conditions, Disk & GPU Metrics** | **Verified Complete** | `crates/clustivo-k8s/src/projection.rs:975-1035` (`project_node`), `crates/clustivo-gui/src/views/table.rs:787-810, 1190-1226, 1308-1348` (amber ≥80%/red ≥95% bars, `N/A` when absent, condition `HoverCard`), `crates/clustivo-k8s/src/metrics.rs:398-420, 526` (`dcgm-exporter`, kubelet `stats/summary`), `crates/clustivo-core/src/real_ops.rs:1429-1446` | None | `[S]` Add an optional inline Disk % and GPU utilization bar column on the Nodes table when kubelet/DCGM stats are available.<br>`[S]` Show full Node condition `reason` + `message` (not only condition type flags) in the Node condition `HoverCard`. |
| `F-04.5` | **Virtual Node Pool Grouping** | **Bug Found** | `crates/clustivo-analysis/src/node_topology.rs:60-290` (`detect_node_pool`, `extract_node_arch`, `is_spot_node`, `kubelet_version_skew`), `crates/clustivo-analysis/src/capacity.rs:15, 47, 388`, `crates/clustivo-core/src/real_helpers.rs:1285-1335`, `crates/clustivo-gui/src/views/capacity.rs:21, 217`, `crates/clustivo-gui/src/views/topology.rs:1937` | `BUG-P1-13` (`MED`) | `[S]` Forward `zone`, `arch`, `is_spot`, `kubelet_version`, and `kubelet_version_skew` through `convert_node_topology` and render Spot/Arch/Version-Skew badges in Node Topology & Capacity views.<br>`[M]` Add a "Group by Node Pool" collapsible header toggle directly inside the Nodes table (`:no`). |
| `F-04.6` | **Node Operations (Cordon, Uncordon, Drain, Taints/Labels)** | **Verified Complete** | `crates/clustivo-k8s/src/mutations.rs:1810-2174` (`patch_node_taints_labels`, `cordon_node`, `uncordon_node`, two-phase `drain_node` with dry-run PDB preview), `crates/clustivo-gui/src/views/inspector.rs:3960-4290`, `crates/clustivo-gui/src/host.rs:3350-3410, 5550-5630` | None | `[S]` Stream live per-Pod eviction progress events into the Drain dialog during multi-pod drains instead of waiting for final `DrainReport`.<br>`[S]` Add an opt-in `--force` (evict standalone pods) checkbox with explicit warning inside the Drain dialog (backend `drain_node_with_force` already exists at `mutations.rs:1954`). |
| `F-04.7` | **Dynamic Resource Allocation (DRA) & Accelerators** | **Verified Complete** | `crates/clustivo-k8s/src/discovery.rs:527` (`ResourceCategory::Dra`), `crates/clustivo-k8s/src/projection.rs:721-722, 1540-1660` (`project_resource_slice`, `project_resource_claim`), `crates/clustivo-analysis/src/node_topology.rs:133-147, 395-455` (DRA slices/devices + `nvidia.com/gpu`/`amd.com/gpu`/`google.com/tpu`), `crates/clustivo-gui/src/shell.rs:1886, 1897`, `crates/clustivo-gui/src/views/pulse.rs:333, 1159-1170` | None | `[S]` Add `project_device_class` and `project_resource_claim_template` projections so `DeviceClass` driver/selectors and `ResourceClaimTemplate` device counts appear as table columns.<br>`[S]` Add clickable Pod ↔ `ResourceClaim` ↔ `ResourceSlice` cross-reference links inside Inspector Overview. |

### Pillar 5 — Core Networking, Storage, Config/Secrets, CRDs & Operators (`F-05.1`–`F-05.8`)

| ID | Feature | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F-05.1` | **Core Networking & Gateway API First-Class Views** | **Verified Complete** | `crates/clustivo-k8s/src/discovery.rs:519-522, 560` (Networking + `gateway.networking.k8s.io`), `crates/clustivo-k8s/src/projection.rs:1184-1197, 1280-1535` (Service, Ingress, Gateway, HTTPRoute), `crates/clustivo-core/src/real_helpers.rs:617-735` (`refresh_service_ready_ratios`), `crates/clustivo-k8s/src/mutations.rs:1726-1805`, `crates/clustivo-gui/src/views/table.rs:1158-1188`, `crates/clustivo-gui/src/views/inspector.rs:4529-4549` | None | `[S]` Auto-watch `EndpointSlice` in the background whenever the user opens the `Services` table so `ready_ratio` is never stuck on `"unknown"` before manually visiting EndpointSlices.<br>`[S]` Add projections for `GRPCRoute`, `TCPRoute`, `TLSRoute`, and `ReferenceGrant` alongside `Gateway`/`HTTPRoute`. |
| `F-05.2` | **Storage & Safe PVC Resize** | **Bug Found** | `crates/clustivo-k8s/src/projection.rs:1199-1278` (`project_pv_pvc`), `crates/clustivo-k8s/src/mutations.rs:799-915` (`resize_pvc` w/ `Bound` + non-shrink + `StorageClass.allowVolumeExpansion`), `crates/clustivo-gui/src/views/inspector.rs:4295-4475` (resize dialog + `VolumeAttributesClass` UI) | `BUG-P1-15` (`LOW`) | `[S]` Add `project_storage_class` in `projection.rs` to populate `Provisioner`, `ReclaimPolicy`, `VolumeBindingMode`, and `AllowVolumeExpansion` columns.<br>`[S]` Show mounted-by Pods count inline as a PVC table column (leveraging existing `compute_used_by_refs`). |
| `F-05.3` | **In-Place Secret Decode, Reveal & Edit** | **Bug Found** | `crates/clustivo-k8s/src/codec.rs:212-255`, `crates/clustivo-k8s/src/mutations.rs:2220-2265`, `crates/clustivo-core/src/real_helpers.rs:1141-1166`, `crates/clustivo-gui/src/views/inspector.rs:3445-3725`, `crates/clustivo-gui/src/host.rs:3129-3240`, `crates/clustivo-gui/src/task_manager.rs:380-395` (30s auto-clear clipboard) | `BUG-P1-01` (`CRIT`) | `[S]` Add an inline diff preview of changed/deleted Secret keys (values masked by default) inside the confirmation modal before `PatchSecretData`.<br>`[S]` Add an in-place ConfigMap key/value editor reusing the same UI pattern as Secrets. |
| `F-05.4` | **TLS Certificate Expiry Inspector & "Used By" Reverse Refs** | **Verified Complete** | `crates/clustivo-analysis/src/tls.rs:1-450` (pure-Rust DER/PEM X.509 parser, SANs, `<30d` warning, cert-manager correlation), `crates/clustivo-k8s/src/projection.rs:625-708` (`publicCerts` without caching `tls.key`), `crates/clustivo-core/src/real_helpers.rs:369-615` (`compute_used_by_refs`), `crates/clustivo-gui/src/views/inspector.rs:497, 991, 1192-1245` | None | `[S]` Extend `compute_used_by_refs` to include `Gateway` TLS `certificateRefs`, `ServiceAccount.imagePullSecrets`, and scaled-to-zero Workload pod templates so referenced Secrets/ConfigMaps never look orphaned.<br>`[S]` Surface an "Orphan" badge directly on ConfigMap/Secret/PVC table rows when `used_by` is empty. |
| `F-05.5` | **Aggregated Dynamic CRD Browser (`domain › api-group › Kind`)** | **Verified Complete** | `crates/clustivo-k8s/src/discovery.rs:70-185, 390-480` (`run_aggregated()` + legacy + 403 fallback, paginated CRD printer columns), `crates/clustivo-k8s/src/projection.rs:95-115, 200-445` (`eval_simple_jsonpath`), `crates/clustivo-gui/src/shell.rs:1933-2026` (domain tree), `crates/clustivo-gui/src/views/table.rs:50-55, 948-954` | None | `[S]` Add a quick search box inside the sidebar CRD tree for clusters with 100+ CRDs.<br>`[S]` Respect `additionalPrinterColumns[].priority` (`priority == 0` shown by default; `priority > 0` toggleable via "Wide" mode). |
| `F-05.6` | **Ecosystem Operator Micro-Views (Auto-Activated)** | **Bug Found** | `crates/clustivo-analysis/src/operators.rs:1-950` (all 8 operators: cert-manager, KEDA, Karpenter, CNPG, ESO, KubeVirt, OLM, Prometheus Operator), `crates/clustivo-gui/src/views/table.rs:1645-1830`, `crates/clustivo-gui/src/host.rs:5673-5772` | `BUG-P1-04` (`HIGH`) | `[S]` Remove the `take(8)` display cap on operator rows (`table.rs:1759`) in favor of a scrollable list or jump-to-table filter.<br>`[M]` Wire native KubeVirt subresource endpoints (`/apis/subresources.kubevirt.io/v1/namespaces/{ns}/virtualmachines/{name}/{start|stop|restart|pause|unpause}`). |
| `F-05.7` | **Opt-In Container & Mounted PVC File Browser** | **Bug Found** | `crates/clustivo-k8s/src/mutations.rs:2365-2615` (`sanitize_container_path`, `list_container_files`, `read_container_file`, 15s timeout, 1 MiB cap), `crates/clustivo-gui/src/views/inspector.rs:3030-3295` (container switcher, PVC mount chips, preview & download), `crates/clustivo-gui/src/host.rs:3247-3345` | `BUG-P1-05` (`HIGH`) | `[S]` Add `ls -laL` / `stat` fallback for BusyBox/Alpine/distroless containers and support clicking symlinks to directories.<br>`[M]` Add `.tar.gz` directory download (`tar czf - -- <path>`) and streaming >1 MiB file download with progress indicator. |
| `F-05.8` | **Admission Webhooks & ValidatingAdmissionPolicy Inspector** | **Verified Complete** | `crates/clustivo-k8s/src/webhooks.rs:1-190` (MVWC, VWC, VAP w/ `v1beta1` fallback, MAP, MAPB), `crates/clustivo-analysis/src/webhooks.rs:1-450` (`failurePolicy: Fail` + missing/0-endpoint Service, wildcard `*/*`, `kube-system`, `timeoutSeconds > 10`), `crates/clustivo-gui/src/views/table.rs:1497-1645` | None | `[S]` Add a 1-click "Jump to Webhook YAML / Backing Service" button on each critical/warning row in `render_webhooks_audit_strip`.<br>`[S]` Auto-run `InspectWebhooks` on cluster connect (or when opening Pulse) so critical cluster-bricking webhook banners surface proactively without manually clicking Webhooks. |

---

## 3. Detailed Bug Catalogue (Verified Remaining Bugs on `d225182`)

### `BUG-P1-01` `[CRIT]` — Secret In-Place Editor Corrupts Binary Keys on Save, Breaks Base64 Toggle & Rejects Binary Payloads (`F-05.3`)
- **Locations:**
  - `crates/clustivo-k8s/src/codec.rs:212-255` (`decode_secret_data_map`, `build_secret_data_patch`)
  - `crates/clustivo-gui/src/host.rs:3129-3160` (`ToggleSecretEditMode`, `ToggleSecretBase64Mode`), `3196-3234` (`SaveSecretEdits`)
  - `crates/clustivo-core/src/real_helpers.rs:1141-1166` (`secret_entries_to_updates_and_removals`)
  - `crates/clustivo-gui/src/views/inspector.rs:3466-3497` (RBAC button enablement)
- **Root Cause:** Four compounded defects in the Secret editing pipeline:
  1. **Silent Binary Data Corruption:** When revealing a Secret containing a non-UTF-8 binary key (e.g. `keystore.p12`, `truststore.jks`, gzipped Helm data), `decode_secret_data_map` (`codec.rs:220-226`) substitutes the literal placeholder string `"<binary:N bytes>"`. `ToggleSecretEditMode` (`host.rs:3138-3150`) copies every `decoded_secrets` entry into `secret_rows`, and `SaveSecretEdits` (`host.rs:3196-3225`) submits **all** non-deleted rows — overwriting the real binary key in Kubernetes with the base64-encoded ASCII bytes of `"<binary:N bytes>"`!
  2. **Broken Base64 Toggle:** `ToggleSecretBase64Mode` (`host.rs:3154-3160`) toggles `r.base64_mode` on every row without Base64-encoding or Base64-decoding `r.value`. Clicking "Raw UTF-8" → "Base64" and saving sends raw plaintext inside `SecretPatchEntry::value_base64`, causing validation errors or silent corruption if the plaintext happens to be valid Base64 (e.g., `"pass"`).
  3. **Binary Base64 Rejected by Backend:** `secret_entries_to_updates_and_removals` (`real_helpers.rs:1155-1162`) decodes `value_base64` and runs `String::from_utf8(decoded)`, rejecting any genuine binary Base64 payload with `"base64 payload is not valid UTF-8"`.
  4. **RBAC Gate Mismatch:** `inspector.rs:3466-3467` intentionally gates Secret editing on `!read_only && ReadSecrets` (not `MutateWorkloads`), but `host.rs:3132` still checks `.or_else(|| gui.action_gate_reason(cid, RbacPerm::MutateWorkloads, true))`, causing an enabled button to fail with an RBAC toast for Secret-only editors.
- **Repro Scenario:** Open any Kubernetes Secret containing both `keystore.p12` (binary) and `password` (UTF-8), click **Reveal**, click **Edit**, update `password`, and click **Save Secret (PatchSecretData)**. The live Secret's `keystore.p12` is permanently replaced with `base64("<binary:... bytes>")`.
- **Concrete Fix:**
  1. Return raw Base64 strings (or `(Vec<u8>, Option<String>)`) from `reveal_secret` so `SecretEditRow` retains pristine Base64 bytes and marks non-UTF-8 keys `is_binary: true` (editable only in Base64 mode).
  2. In `SaveSecretEdits`, emit `SecretPatchEntry` ONLY for rows where `deleted || modified`, never re-patching untouched keys.
  3. On `ToggleSecretBase64Mode`, convert each non-binary row's `value` between UTF-8 and Base64 (keeping binary rows in Base64).
  4. Change `build_secret_data_patch` / `patch_secret_data` to accept raw `&[u8]` (or validated pre-encoded Base64) without forcing UTF-8 round-trip, and align `host.rs:3132` with `inspector.rs:3467`.

---

### `BUG-P1-02` `[HIGH]` — Confirmed Mutations Blocked During Active Break-Glass Production Unlock (`F-01.7`)
- **Locations:**
  - `crates/clustivo-gui/src/state.rs:3097-3114` (`GuiState::is_read_only`)
  - `crates/clustivo-gui/src/state.rs:3846-3870` (`GuiState::submit_confirm_modal`)
- **Root Cause:** `GuiState::is_read_only()` explicitly checks `if self.active_break_glass_for(cid).is_some() { return false; }`, allowing the user to initiate a high-risk mutation (e.g., Delete, Drain, ForceFinalize) on a Break-Glass-unlocked Production cluster and open the typed-name confirmation modal. However, after typing the exact resource name and clicking **Confirm**, `submit_confirm_modal()` line `3864` calls `SafetyGuard::check_command(&cmd, &self.config)` — which does **not** receive Break-Glass state and checks `SafetyGuard::is_effective_read_only(cid, config)` (still `true` for the prod cluster), unconditionally rejecting the command before it is ever dispatched to `RealCoreBackend`!
- **Repro Scenario:** On a Production-tagged cluster with `read_only = true`, activate a 15-minute Break-Glass unlock (`F-20.8`). Select a Pod, press `Ctrl+D` (Delete), type the exact Pod name into the confirmation modal, and click **Confirm**. The GUI rejects it with a red toast: `mutation 'delete_resource' blocked: cluster '<prod>' is in read-only mode`.
- **Concrete Fix:** In `submit_confirm_modal()` (`state.rs:3864`), evaluate using Break-Glass awareness (either build a temporary `BreakGlassStore` check or pass `is_break_glass_unlocked = self.active_break_glass_for(&cid).is_some()` into a `SafetyGuard::check_command_with_unlock_flag(&cmd, &self.config, is_break_glass_unlocked)` helper that still enforces `global_read_only` and Production typed confirmation).

---

### `BUG-P1-03` `[HIGH]` — SSH Bastion Profiles Hardcode Port `1080`, Break `Include`d SSH Configs, and Lack Post-Connect Monitoring / Auto-Reconnect (`F-01.9`)
- **Locations:**
  - `crates/clustivo-gui/src/views/settings.rs:1468-1484` (1-click SSH profile creation)
  - `crates/clustivo-k8s/src/network.rs:514-516` (`SshTunnelHandle::is_active`), `342-360` (`ssh_args`)
- **Root Cause:**
  1. Clicking any host from the `~/.ssh/config` picker hardcodes `dynamic_socks_port: 1080` with no port editor in Settings. Connecting two SSH-bastion clusters simultaneously immediately fails on the second cluster because `ssh -N -D 127.0.0.1:1080 -o ExitOnForwardFailure=yes` hits `Address already in use`.
  2. When a host comes from an `Include`d file (e.g., `~/.ssh/config.d/10-staging.conf`), `settings.rs:1478` passes `ssh_config_path: Some(src_path)` (`-F ~/.ssh/config.d/10-staging.conf`), bypassing `~/.ssh/config` global `Host *` rules and `ProxyJump` target aliases defined in the root config.
  3. After `wait_until_ready()` succeeds, nothing monitors `child.wait()` on `SshTunnelHandle`: if the SSH process dies later (network switch, laptop sleep/wake, bastion idle disconnect), `is_active()` continues returning `true`, there is no auto-reconnect loop, and `stdin(Stdio::null())` prevents interactive passphrase/MFA/host-key prompts.
- **Repro Scenario:** Discover two hosts from `~/.ssh/config`, create SSH profiles for both, assign them to two clusters, and connect both. The second connect fails with premature SSH exit on port `1080`. Or put the laptop to sleep with one SSH bastion connected: upon wake, all K8s requests fail permanently without tunnel reconnect.
- **Concrete Fix:** Allocate unique ephemeral/non-conflicting SOCKS ports per profile (and expose a port input in Settings), omit `-F` when `source` is `UserSshConfig` or `IncludedConfig` under `~/.ssh/config` (defaulting to `~/.ssh/config`), and spawn a background tunnel supervisor task on `SshTunnelHandle` that awaits `child.wait()`, flips `active = false`, and restarts the tunnel with bounded exponential backoff while emitting status events.

---

### `BUG-P1-04` `[HIGH]` — Ecosystem Operator Quick Actions Fail on Valid Slugs & Patch Wrong (KEDA) Annotation onto KubeVirt VMs (`F-05.6`)
- **Locations:**
  - `crates/clustivo-analysis/src/operators.rs:365, 593, 607-608, 820-831, 922`
  - `crates/clustivo-gui/src/views/table.rs:1788-1820`
  - `crates/clustivo-gui/src/host.rs:5673-5772` (`GuiAction::RunOperatorQuickAction`)
- **Root Cause:**
  1. `operators.rs` emits `"inspect"` on all 8 operators, `"yaml"` on Karpenter (`593`), `"switchover"` and `"backup"` on CNPG Clusters (`607-608`), and `"approve"` on OLM `InstallPlan` (`922`). None of these are matched in `host.rs:5684-5755`, so clicking them pops a warning toast: `Unsupported quick action '<act>'`.
  2. `table.rs:1788-1805` renders a standalone `Inspect` button AND then renders every item in `op_row.quick_actions`, creating duplicate `Inspect` + `inspect` buttons on every operator row where the second button is broken.
  3. **Wrong Live Mutation:** KubeVirt `VirtualMachine` rows emit `"pause"` and `"unpause"` (`operators.rs:820-831`), but `host.rs:5725-5741` routes `"pause" | "resume" | "unpause"` unconditionally to `autoscaling.keda.sh/paused: "true"|"false"` — applying a KEDA annotation to a KubeVirt `VirtualMachine` instead of pausing/unpausing the VM!
- **Repro Scenario:** Open an operator micro-view (e.g., CNPG, OLM, KubeVirt, or cert-manager) in the resource table strip. Click the duplicate `inspect` button, CNPG `backup`/`switchover`, OLM `approve`, or KubeVirt `pause`. The first four show "Unsupported quick action"; KubeVirt `pause` silently applies `autoscaling.keda.sh/paused: "true"` to the VM.
- **Concrete Fix:** Filter `"inspect"` out of `quick_actions` rendering (or handle `"inspect"` / `"yaml"` locally by opening the Inspector Drawer on Overview/YAML tab), guard `"pause" | "resume" | "unpause"` by `group_lower.contains("keda")` vs `group_lower.contains("kubevirt")` (calling KubeVirt subresource API), implement OLM `InstallPlan` `spec.approved: true`, and wire CNPG `Backup` creation / switchover annotation.

---

### `BUG-P1-05` `[HIGH]` — Container File Browser Preview Fails on Non-`"main"` Containers & Drops ISO-Timestamp `ls -la` Listings (`F-05.7`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:3247-3306` (`ListContainerFiles` vs `ReadContainerFile`)
  - `crates/clustivo-k8s/src/mutations.rs:2565-2610` (`parse_ls_la_output`)
- **Root Cause:**
  1. When opening a Pod's **Files** tab without explicitly clicking a container pill, `gui.inspector.file_browser.container` is `""`. `ListContainerFiles` (`host.rs:3255-3266`) resolves the Pod's first container via `extract_pod_containers(...).next()` **without writing it back** to `gui.inspector.file_browser.container`. Clicking **Preview** on any listed file then invokes `ReadContainerFile` (`host.rs:3286-3292`), which does NOT call `extract_pod_containers` and falls back to hardcoded `"main"` — failing on every Pod whose container isn't named `"main"` (e.g., `nginx`, `api`, `coredns`).
  2. `parse_ls_la_output` (`mutations.rs:2574-2603`) assumes 9+ whitespace-separated columns (`mode links owner group size Mon DD HH:MM name`). Containers using ISO timestamps (GNU `ls --time-style=long-iso` or certain BusyBox builds emitting `2026-04-12 10:00` — 8 columns total) have `parts.len() == 8` and are silently dropped, yielding an empty directory listing. Additionally, symlinks (`first_char == 'l'`) always get `is_dir: false`, preventing navigation into directory symlinks like `/var/run` or `/bin`.
- **Repro Scenario:** Inspect a standard `nginx` Pod, open the **Files** tab, click **List** (succeeds for `/`), then click **Preview** on any file. Fails with Kubernetes API error: `container main is not valid for pod ...`.
- **Concrete Fix:** Persist the resolved container name into `gui.inspector.file_browser.container` in `ListContainerFiles` AND share the same `extract_pod_containers` resolution helper in `ReadContainerFile`. Update `parse_ls_la_output` to detect 2-token ISO dates (`YYYY-MM-DD HH:MM`) alongside 3-token POSIX dates (`Mon DD HH:MM|YYYY`), and use `ls -laL` (or probe symlink targets) so directory symlinks are browsable.

---

### `BUG-P1-06` `[HIGH]` — `aliases.toml` & Per-Cluster Custom Aliases Are Dead Code Outside Unit Tests (`F-02.2`)
- **Locations:**
  - `crates/clustivo-platform/src/store.rs:1705-1748` (`AliasesFile`, `load_aliases_or_default`, `save_aliases_atomic`)
  - `crates/clustivo-gui/src/state.rs:3883-3889` (`execute_k9s_command`)
- **Root Cause:** Although `clustivo-platform` implements `AliasesFile` with both `global` and per-cluster `clusters` alias tables plus atomic `aliases.toml` persistence (`paths.aliases_file()`), neither `clustivo-core` nor `clustivo-gui` ever calls `load_aliases_or_default` or `save_aliases_atomic`. `execute_k9s_command` (`state.rs:3883-3889`) only consults `self.config.aliases` from `config.toml`, ignoring `aliases.toml` completely and providing no per-cluster alias resolution or GUI editor.
- **Repro Scenario:** Create `~/.config/clustivo/aliases.toml` with `[global] pp = "pods"` or `[clusters.prod] gw = "gateways"`, launch Clustivo, press `:`, type `pp`, and press Enter. Clustivo fails with unknown command because `aliases.toml` is never loaded.
- **Concrete Fix:** Add `CoreCommand::LoadAliases` / `CoreCommand::SaveAliases` and `CoreEvent::AliasesLoaded(AliasesFile)` mirroring `LoadKeymaps`/`SaveKeymaps`, hydrate on startup, resolve `cluster_aliases.get(active_cid)` → `global_aliases` → `config.aliases` in `execute_k9s_command`, and add an Aliases card in Settings > Keymaps.

---

### `BUG-P1-07` `[MED]` — Cloud Import Wizard Always Discovers With `region: None`, Shares Catalog Search Box & Misses Watcher Restart (`F-01.10`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:4783-4793` (`GuiAction::DiscoverCloudClusters`)
  - `crates/clustivo-gui/src/views/settings.rs:1710-1720` (`render_cloud`)
  - `crates/clustivo-core/src/real_ops.rs:2007-2023` (`handle_import_cloud_cluster`)
- **Root Cause:**
  1. `host.rs:4788-4791` hardcodes `region: None` when dispatching `CoreCommand::DiscoverCloudClusters`, ignoring whatever region the user typed into the Cloud Wizards input box (so non-default AWS/GCP regions cannot be discovered from the GUI).
  2. `settings.rs:1710-1715` reuses `gui.widgets.catalog_search_edit` for the Cloud Wizards filter input, leaking Catalog search queries into Cloud Wizards and vice versa.
  3. `handle_import_cloud_cluster` (`real_ops.rs:2010-2022`) appends `<config_dir>/cloud-kubeconfigs/<file>.yaml` to `cfg.kubeconfig_paths` and saves `config.toml`, but unlike `handle_save_config` (`real.rs:2752-2760`), never restarts `self.start_kubeconfig_watcher(tx)`, leaving the newly created directory unwatched until restart.
- **Repro Scenario:** Open Settings > Cloud, select AWS EKS, type `eu-west-1` into the region box, and click **Discover**. `aws eks list-clusters` runs without `--region eu-west-1` (scanning `us-east-1` or `$AWS_REGION` instead), and switching back to Catalog shows `eu-west-1` stuck in the Catalog search field.
- **Concrete Fix:** Add a dedicated `widgets.cloud_region_edit: TextEdit`, pass its trimmed non-empty value as `region: Option<String>` in `GuiAction::DiscoverCloudClusters`, and restart `self.start_kubeconfig_watcher(tx)` in `handle_import_cloud_cluster` when a new path is added.

---

### `BUG-P1-08` `[MED]` — Application Projects Cannot Edit Multi-Cluster/NS Selectors or Activate Project Scope in GUI (`F-01.13`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:3728-3773` (`GuiAction::CreateAppProject`)
  - `crates/clustivo-gui/src/views/catalog.rs:483-539` (App Projects list)
- **Root Cause:** `CreateAppProject` (`host.rs:3738-3758`) creates a project with a single hardcoded `AppProjectSelector` capturing only `active_cluster` and `selected_single_namespace` (`label_selector: None`). In `catalog.rs:483-539`, existing projects only render a `Remove` button — there is no UI to add additional `(cluster, namespaces, label_selector)` tuples and no action to activate/filter views by a project.
- **Repro Scenario:** Create an Application Project "Checkout" intended to span `prod-us:checkout` and `prod-eu:checkout`. There is no way to add the second cluster/namespace or open a merged view scoped to that project.
- **Concrete Fix:** Add an "Open Project" button (applying the project's `cluster_ids`, `NamespaceScope`, and label selector filter) and an inline selector editor allowing multiple `(cluster, namespaces, label_selector)` rows per project.

---

### `BUG-P1-09` `[MED]` — Shift+Click Hotbar Split Pane Mirrors Active Cluster Instead of Binding Clicked Cluster to Secondary Pane (`F-01.5`, `F-02.1`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:6955-6972` (`GuiAction::OpenClusterInSplitPane`)
  - `crates/clustivo-gui/src/shell.rs:81-118` (`render_shell` split pane rendering)
- **Root Cause:** `OpenClusterInSplitPane(cid)` opens the split pane and pushes `cid` into `gui.selected_clusters`, but `shell.rs:82-83` renders `secondary_view` using the exact same `&ctx` (bound to `gui.active_cluster`) as `primary_view`. Consequently, Shift+Clicking Cluster B while viewing Cluster A's Pulse/Topology opens two side-by-side panes both showing Cluster A.
- **Repro Scenario:** Connect `dev` and `prod`, open `Pulse` on `dev`, then `Shift+Click` `prod` in the Hotbar. Both the left and right split panes display `dev`'s data.
- **Concrete Fix:** Store `split_secondary_cluster: Option<ClusterId>` on `GuiState`, bind `OpenClusterInSplitPane(cid)` to it, and pass a pane-scoped `ViewRenderCtx` (or cluster override) when rendering the secondary pane.

---

### `BUG-P1-10` `[MED]` — System Tray Quick-Switcher Has No OS Tray Icon Trigger When Minimized (`F-02.7`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:144-260, 8618-8670` (`TrayQuickSwitcherState`, `on_close_request`, `app.overlay`)
- **Root Cause:** Enabling `tray_enabled` defers window close and calls `tx.minimize()` (`host.rs:8620-8624`), and a pre-warmed `OverlayHandle` (`clustivo-tray-quick-switcher`) is registered at `host.rs:8649`. However, no native OS tray / status-bar icon is registered, and `ToggleTrayOverlay` is only reachable via custom keymap `toggle_tray_overlay` (`host.rs:7930`) — which cannot fire while the window is minimized/unfocused.
- **Repro Scenario:** Enable "Minimize to System Tray" in Settings, close the main window, and attempt to click a Clustivo tray icon to open the Quick-Switcher overlay. No tray icon appears in the OS panel/menu bar.
- **Concrete Fix:** Integrate a cross-platform tray icon (`tray-icon` crate or Rune native tray API) whose left-click toggles `tray_overlay` and whose context menu exposes Open Window, Active Port-Forwards, and Quit.

---

### `BUG-P1-11` `[MED]` — Auto-Fit & Reset Column Widths Miss Custom Label/Annotation Columns and Hide the `+ Col` Input on Clean Tables (`F-03.5`)
- **Locations:**
  - `crates/clustivo-gui/src/host.rs:5862-5895` (`AutoFitTableColumns`, `ResetTableColumnWidths`)
  - `crates/clustivo-gui/src/views/table.rs:274-335, 956-972`
- **Root Cause:**
  1. `table.rs:957` registers promoted custom label/annotation columns under ID `format!("label:{lbl_key}")`, but `host.rs:5862-5873` calls `set_column_width(col_key, w)` **without** the `"label:"` prefix, so Auto-Fit never resizes custom columns.
  2. `ResetTableColumnWidths` (`host.rs:5879-5893`) only resets 11 hardcoded built-in column IDs, leaving custom label/annotation columns, CRD `extra:*` columns, `svc_endpoints`, `node_cpu_bar`, `node_mem_bar`, `cj_schedule`, `cj_suspend`, and `jsonpath_val` stuck at previous widths.
  3. `table.rs:276` only renders the `+ label or ann:<key>` input when `!filter_chips.is_empty() || !custom_label_cols.is_empty() || gui.filter_suggest_open`, making the feature invisible on a clean unfiltered table.
- **Repro Scenario:** Open Pods with no filter active — there is no visible button/input to add a custom label column. After adding `team` via Suggest, click **Auto-Fit** — the `lbl:team` column width does not adjust.
- **Concrete Fix:** Prefix custom column IDs with `format!("label:{col_key}")` in `AutoFitTableColumns`, iterate `gui.persisted_column_widths.keys()` inside `ResetTableColumnWidths`, and place a compact `+ Col` toggle pill directly in `resource-filter-bar`.

---

### `BUG-P1-12` `[MED]` — Live CronJob `Suspend` Column Always Displays `"False"` & Live Events Omit `InvolvedUID`/`Object` (`F-04.1`)
- **Locations:**
  - `crates/clustivo-k8s/src/projection.rs:1165-1182` (`project_cronjob`) vs `crates/clustivo-gui/src/views/table.rs:1116-1128`
  - `crates/clustivo-k8s/src/projection.rs:1697-1715` (`project_event`) vs `crates/clustivo-gui/src/views/inspector.rs:3331-3375`
- **Root Cause:**
  1. `project_cronjob` inserts `"Schedule"` into `record.extra_columns` and sets `status_phase = "Suspended"`, but never inserts `"Suspend"`. `table.rs:1116-1120` reads `extra_columns.get("Suspend")` and defaults to `"False"`, displaying `Status: Suspended` alongside `Suspend: False` on every suspended live CronJob.
  2. `project_event` only inserts `"Message"` into `extra_columns` and never populates `"InvolvedUID"` or `"Object"` from `/involvedObject` (core `v1/Event`) or `/regarding` (`events.k8s.io/v1/Event`). `inspector.rs:3331-3375` relies on those keys to correlate events with the inspected object, falling back only to an `<object-name>.<hex>` event name prefix match that misses `events.k8s.io/v1` and custom-named events.
- **Repro Scenario:** Suspend a CronJob on a live cluster and open `:cj` — the `Suspend` column still shows `False`. Inspect a resource targeted by an `events.k8s.io/v1` Event whose name doesn't start with `<name>.<hex>` — the Inspector Events tab displays "No Events".
- **Concrete Fix:** In `project_cronjob`, insert `record.extra_columns.insert("Suspend".to_owned(), if suspended { "True" } else { "False" }.to_owned())`. In `project_event`, extract `involvedObject` / `regarding` `uid`, `kind`, and `name` into `extra_columns["InvolvedUID"]` and `extra_columns["Object"]` (`"{kind}/{name}"`).

---

### `BUG-P1-13` `[MED]` — `convert_node_topology` Drops `zone`, `arch`, `is_spot`, `kubelet_version`, and `kubelet_version_skew` (`F-04.5`)
- **Locations:**
  - `crates/clustivo-analysis/src/node_topology.rs:60-85, 175-260`
  - `crates/clustivo-core/src/real_helpers.rs:1285-1335` (`convert_node_topology`)
- **Root Cause:** `clustivo-analysis::build_node_topology` carefully extracts `zone`, `arch`, `is_spot`, `kubelet_version`, and `kubelet_version_skew` for every node (`F-04.5`), but `convert_node_topology` drops all five fields when converting into `clustivo_types::NodeTopologyCard`, preventing the GUI from rendering capacity type (Spot vs On-Demand), CPU architecture, or kubelet version skew badges.
- **Repro Scenario:** Connect a mixed `amd64`/`arm64` EKS/GKE cluster with spot nodes and a 3-minor-version skewed kubelet, then open **Nodes › Topology**. None of the Spot, Arch, or Version Skew badges are displayed.
- **Concrete Fix:** Add `zone`, `arch`, `is_spot`, `kubelet_version`, and `kubelet_version_skew` (with `#[serde(default)]`) to `clustivo_types::NodeTopologyCard`, map them in `convert_node_topology`, and render badge pills on each Node card in `views/topology.rs`.

---

### `BUG-P1-14` `[LOW]` — Sorting Workload Tables by `Restarts` Ignores Derived Child-Pod Restarts (`F-04.2`)
- **Locations:**
  - `crates/clustivo-gui/src/state.rs:3496-3501` (`filtered_resources`)
  - `crates/clustivo-gui/src/views/table.rs:1241-1246` (display cell)
- **Root Cause:** The `Restarts` cell displays `rec.derived_pod_health.as_ref().map(|d| d.total_restarts).or(rec.restarts).unwrap_or(0)`, whereas `filtered_resources` sorts solely by `record.restarts.unwrap_or(0)` (which is `None` on Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, and CronJobs). Clicking the `Restarts` column header on any workload table fails to sort by the displayed counts.
- **Repro Scenario:** Open Deployments (`:deploy`) with one crashing Deployment showing `14` restarts and others showing `0`, then click the **Restarts** column header. Row order remains unchanged.
- **Concrete Fix:** Update `"restarts"` sort arm in `state.rs:3496` to use `r.derived_pod_health.as_ref().map(|d| d.total_restarts).or(r.restarts).unwrap_or(0)`.

---

### `BUG-P1-15` `[LOW]` — Live `StorageClass` Projection Omits `AllowVolumeExpansion` for PVC Resize Card (`F-05.2`)
- **Locations:**
  - `crates/clustivo-k8s/src/projection.rs:711-730` (`populate_kind_specific_fields`)
  - `crates/clustivo-gui/src/views/inspector.rs:4314-4338`
- **Root Cause:** `populate_kind_specific_fields` has no match arm for `("storage.k8s.io", "StorageClass")`, so `AllowVolumeExpansion` is never populated in `extra_columns`. When inspecting a PVC on a live cluster, `inspector.rs:4316-4323` never finds `AllowVolumeExpansion` and always shows the generic fallback message instead of actual `true`/`false` expansion support (backend `resize_pvc` still validates live against the API server).
- **Repro Scenario:** Inspect a Bound PVC backed by a `StorageClass` with `allowVolumeExpansion: false`. The PVC Resize card enables the Resize button with a generic note instead of showing `allowVolumeExpansion: false` up front.
- **Concrete Fix:** Add `("storage.k8s.io", "StorageClass") => project_storage_class(data, record)` in `projection.rs` populating `Provisioner`, `ReclaimPolicy`, `VolumeBindingMode`, and `AllowVolumeExpansion`, and disable the Resize button with an explicit explanation when `AllowVolumeExpansion == "false"`.

---

### `BUG-P1-16` `[LOW]` — Per-Cluster QPS/Burst Overrides Missing From Settings UI & `ApiRateLimiter::new` Doc Mismatch (`F-01.12`)
- **Locations:**
  - `crates/clustivo-k8s/src/pool.rs:409-440` (`set_cluster_rate_limit`)
  - `crates/clustivo-gui/src/views/settings.rs:940-970`
  - `crates/clustivo-k8s/src/network.rs:194-205` (`ApiRateLimiter::new`)
- **Root Cause:** `ClusterPool` and `ClusterUserSettings` fully support per-cluster `api_qps` and `api_burst`, but Settings only exposes global `config.api_qps` / `config.api_burst` presets. Separately, `ApiRateLimiter::new`'s doc comment states `burst == 0` disables throttling, whereas the code clamps `burst.max(1)` (only `qps <= 0.0` disables throttling).
- **Repro Scenario:** Try to throttle a sensitive production cluster to `10 QPS / 20 burst` while keeping a local `k3d` cluster at `100 QPS / 200 burst` from Settings. Only the global rate limit can be adjusted in the UI.
- **Concrete Fix:** Add per-cluster QPS/Burst override inputs next to the per-cluster Network Profile / CA Bundle section in Settings, and align `ApiRateLimiter::new` doc comment with its implementation.

---

### `BUG-P1-17` `[LOW]` — Normal Cluster Connect Spawns Exec Credential Plugin Twice (`F-01.8`)
- **Locations:**
  - `crates/clustivo-k8s/src/pool.rs:809-833` (`connect_with_options`)
- **Root Cause:** On initial connect (`skip_exec_preflight = false`), `connect_with_options` runs `wait_for_interactive_exec_plugin` for up to 15s, discards the returned `InteractiveExecOutcome.token`, and then creates a `kube::Client` and runs `discovery.refresh()` — which spawns the exact same exec plugin binary (`aws`, `kubelogin`, `gke-gcloud-auth-plugin`) a second time synchronously before the cluster connects.
- **Repro Scenario:** Connect an EKS/GKE/AKS cluster whose exec plugin takes ~1.5s per invocation (e.g., AWS CLI v2 startup + STS call). Connecting takes ~3s due to two back-to-back plugin spawns.
- **Concrete Fix:** Inject the prefetched bearer token into `kube::Config` (or defer `wait_for_interactive_exec_plugin` to the error path when `discovery.refresh()` returns an auth/exec error, avoiding double-spawning on healthy cached sessions).

---

## 4. Top 10 Highest-ROI Feature Upgrades for Pillars 1–5

Ranked by **User Impact vs Engineering Effort (`S` / `M` / `L`)**:

| Rank | Upgrade Title | Pillars / Features | Effort | User Impact & Engineering Rationale |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **Binary-Safe Secret Editor + Diff Preview & In-Place ConfigMap Editor** | `F-05.3` | **`S`** | Fixes `BUG-P1-01` (`CRIT`), eliminates silent binary key corruption, delivers true UTF-8 ↔ Base64 toggling, adds masked diff-before-save confirmation, and unlocks matching in-place ConfigMap editing with minimal code. |
| **2** | **Complete `aliases.toml` Pipeline + Per-Cluster Alias Editor & Command Completion** | `F-02.2` | **`S`** | Fixes `BUG-P1-06` (`HIGH`) by wiring already-built `clustivo-platform::AliasesFile` into `CoreCommand`, `execute_k9s_command`, Settings, and Command Palette — huge daily velocity win for k9s power users. |
| **3** | **Full Ecosystem Operator Action Dispatch (KubeVirt Subresources, CNPG Backup/Switchover, OLM Approve)** | `F-05.6` | **`S`** | Fixes `BUG-P1-04` (`HIGH`), removes wrong KEDA-on-KubeVirt patch and duplicate buttons, and makes all 8 auto-activated operator micro-views genuinely actionable end-to-end. |
| **4** | **POSIX-Portable Container File Browser (ISO `ls -la`, Symlink Dir Follow & `.tar.gz` Export)** | `F-05.7` | **`S`** | Fixes `BUG-P1-05` (`HIGH`) so file preview works on every container name and BusyBox/Alpine/GNU image, plus adds 1-click directory archive download for debugging production pods. |
| **5** | **Node Pool Intelligence Surface (`Spot`, `Arch`, `kubelet` Skew Badges + Grouped Nodes Table)** | `F-04.5`, `F-04.4` | **`S`** | Fixes `BUG-P1-13` (`MED`) by forwarding 5 already-computed `node_topology.rs` fields to the GUI and adding a collapsible "Group by Node Pool" mode inside `:no`. |
| **6** | **Per-Pane Independent Multi-Cluster Split Workspace (Up to 3 Panes + Drag Resize)** | `F-01.5`, `F-02.1` | **`M`** | Fixes `BUG-P1-09` (`MED`) and unlocks true side-by-side live `staging` vs `prod` comparison via Shift+Click on the Hotbar, one of Clustivo's flagship multi-cluster differentiators. |
| **7** | **Active Application Projects Workspace Mode (Multi-Cluster/NS/Label Selector Editor + Scope Toggle)** | `F-01.13` | **`M`** | Fixes `BUG-P1-08` (`MED`) and transforms Application Projects from passive metadata into a 1-click cross-cluster/cross-namespace lens across Tables, Pulse, Topology, and Logs. |
| **8** | **Resilient SSH Bastion Supervisor (Auto-Port Allocation, Auto-Reconnect & Interactive Auth Bridge)** | `F-01.9` | **`M`** | Fixes `BUG-P1-03` (`HIGH`), enables simultaneous multi-bastion sessions without port `1080` collisions, survives laptop sleep/wake automatically, and propagates proxy profiles to Helm CLI. |
| **9** | **Multi-Region Cloud Discovery Wizards + `gke-gcloud-auth-plugin` / `kubelogin` Preflight** | `F-01.10` | **`M`** | Fixes `BUG-P1-07` (`MED`), adds dedicated region/profile/subscription pickers, parallel AWS SSO multi-region discovery, and 1-click plugin install guidance for zero-friction cloud onboarding. |
| **10** | **Native OS System Tray Status Item + Live `ShortcutRecorder` & Multi-Column Table Sort** | `F-02.4`, `F-02.7`, `F-03.5` | **`L`** | Fixes `BUG-P1-10` & `BUG-P1-11`, completes true minimize-to-tray quick-switching from any OS desktop space, replaces raw chord text inputs with conflict-checking `ShortcutRecorder`, and adds `Shift+Click` multi-column sorting. |

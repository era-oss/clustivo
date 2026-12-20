# Deep Feature Correctness, Completeness & Upgrade Audit — Part 2 (Pillars 6–10)

> **Scope:** Pillars 6–10 (`F-06.1`–`F-06.10`, `F-07.1`–`F-07.4`, `F-08.1`–`F-08.5`, `F-09.1`–`F-09.3`, `F-10.1`–`F-10.8`) — **30 distinct features** defined in `docs/FEATURES.md` (`10 + 4 + 5 + 3 + 8 = 30`; note: the dispatch brief referred to "31", while `docs/FEATURES.md` enumerates 30 IDs across Pillars 6–10 — all 30 are audited individually below with zero skipping or grouping).
> **Commit Audited:** `2dfdb52` (HEAD)
> **Methodology:** Line-by-line static trace across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-helm`, `clustivo-terminal`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui` (`src/` and `tests/`).

---

## Executive Summary

### Audit Verdict Summary

| Pillar | Feature Range | Total | `COMPLETE & VERIFIED` | `WORKS WITH GAPS / BUGS` | `DEFERRED` | Concrete `BUG`s | Concrete `GAP`s |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pillar 6** — Inspector, YAML/SSA, OpenAPI, Templates & Drift | `F-06.1`–`F-06.10` | 10 | 1 | 9 | 0 | 10 | 20 |
| **Pillar 7** — Multi-Pod Stern Streaming Logs & Deep Links | `F-07.1`–`F-07.4` | 4 | 0 | 4 | 0 | 11 | 4 |
| **Pillar 8** — Embedded Terminal, Exec, PTY, Debug & CLI Skew | `F-08.1`–`F-08.5` | 5 | 0 | 5 | 0 | 9 | 7 |
| **Pillar 9** — Resilient Port-Forward Manager & Benchmark | `F-09.1`–`F-09.3` | 3 | 0 | 3 | 0 | 3 | 6 |
| **Pillar 10** — Control Plane, Pulse, Capacity, Metrics & PromQL | `F-10.1`–`F-10.8` | 8 | 0 | 8 | 0 | 17 | 13 |
| **Total (Pillars 6–10)** | **`F-06.1`–`F-10.8`** | **30** | **1** | **29** | **0** | **50** | **50** |

> **Total Concrete Findings:** **100** (`50` verified functional/correctness `BUG`s + `50` spec/UI/wiring `GAP`s).
> **Critical Live-Cluster Blockers Uncovered:**
> 1. **`F-08.3` (`real.rs:1553-1567`):** `LocalContextShell` builds an `EphemeralKubeconfigSpec` with **zero auth credentials** (no token, client cert/key, exec plugin, or TLS flag), causing `kubectl`/`helm` to fail with `401 Unauthorized` on every authenticated cluster.
> 2. **`F-08.4` (`real.rs:1693-1755`):** `NodeDebugShell` executes `exec_pod` immediately after `create_node_debug_pod` without waiting for the pod to pull its image and reach `Running`, causing immediate `400` failure + pod deletion on real clusters.
> 3. **`F-07.2` (`clustivo-k8s/src/logs.rs:1203-1235` + `real.rs:2530-2550`):** Live K8s log streaming bypasses `anstyle-parse` (`spans: Vec::new()`), leaking raw ANSI escape sequences into `plain_text`, `CopyRawLogs`, and the GUI.
> 4. **`F-06.4` (`real.rs:2376-2382` + `state.rs:4671-4679`):** Live `DryRunApplyYaml` always sends `diff_left: String::new()`, rendering the entire manifest as green additions instead of a real diff against live YAML.
> 5. **`F-07.3` (`views/logs.rs:297`):** Log rendering slices the last 250 lines *before* applying search/regex/severity/time-cursor filters, hiding matches in lines 251–5,000.
> 6. **`F-10.2` (`views/pulse.rs:300-346`):** Pulse CPU/Memory trend chart divides values by `raw_max * 1.35` / `1.25` instead of allocatable capacity, pinning any steady workload to fake `74%` / `80%` curves.
> 7. **`F-10.7` (`state.rs:2160` + `views/promql.rs:154`):** `promql.toml` is never loaded or saved by `RealCoreBackend` or the GUI outside workspace preset export/import.
> 8. **`F-08.5` (`clustivo-helm/src/cli.rs:635,644,1330`):** `kubectl`/`helm` version skew detection has zero production callers in `clustivo-core` or `clustivo-gui`.

### Top 10 Highest-ROI Quick-Win Upgrades Across Pillars 6–10

| Rank | Feature | Upgrade Summary | Effort | Crates Touched |
| :---: | :---: | :--- | :---: | :--- |
| 1 | `F-08.3` | Hydrate full auth credentials (token, cert/key, exec plugin, TLS flags) & proxy/custom env vars into `EphemeralKubeconfigSpec` and `LocalPtyConfig` | `[Quick Win - S]` | `clustivo-k8s`, `clustivo-terminal`, `clustivo-core` |
| 2 | `F-08.4` | Wait for `NodeDebugPod` phase `Running` (bounded pod watch/poll with status toast) before calling `exec_pod` | `[Quick Win - S]` | `clustivo-k8s`, `clustivo-core` |
| 3 | `F-07.2` | Parse ANSI SGR spans & strip escapes in the live `RealCoreBackend` log pipeline via `clustivo_terminal::parse_ansi_spans` | `[Quick Win - S]` | `clustivo-core` |
| 4 | `F-06.4` | Substitute `self.inspector.yaml` (or fetch live object YAML in `RealCoreBackend`) as `diff_left` for `DryRunApplyYaml` | `[Quick Win - S]` | `clustivo-core`, `clustivo-gui` |
| 5 | `F-07.3` | Apply include/exclude/severity/time-cursor filters across all 5,000 buffered log lines *before* windowing to the visible tail | `[Quick Win - S]` | `clustivo-gui` |
| 6 | `F-10.2` | Normalize Pulse CPU/Memory trend chart percentages against cluster `cpu_allocatable_m` / `mem_allocatable_bytes` instead of `raw_max * 1.35` | `[Quick Win - S]` | `clustivo-gui` |
| 7 | `F-08.2` | Default `OpenTerminalForPod` shell command to `PodExecOptions::interactive_shell` (`bash -> sh -> ash` fallback) unless overridden | `[Quick Win - S]` | `clustivo-k8s`, `clustivo-gui` |
| 8 | `F-09.3` | Render `HttpBenchmarkResult.histogram_buckets` as a `BarChart` and display `friendly_alias` URL (`F-09.2`) in `views/port_forward.rs` | `[Quick Win - S]` | `clustivo-gui` |
| 9 | `F-08.1` | Preserve blank rows in `render_cell_grid` (`views/terminal.rs:537`) and route paste through sanitized `encode_bracketed_paste` | `[Quick Win - S]` | `clustivo-gui`, `clustivo-terminal` |
| 10 | `F-06.1` | Block click-outside / close when `yaml_editing && yaml_draft != yaml` with an unsaved-changes confirm gate instead of silent discard | `[Quick Win - S]` | `clustivo-gui` |

---

## Pillar 6: Inspector Drawer, Minimize-to-Dock, Live YAML/Diff, SSA, OpenAPI v3 Docs & Templates (`F-06.1`–`F-06.10`)

### `F-06.1` — Contextual Slide-Out Inspector Drawer

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `RealCoreBackend` `CoreCommand::FetchResourceFull` (`crates/clustivo-core/src/real.rs:2290-2323`), `MockCoreBackend` (`crates/clustivo-core/src/mock.rs:1460-1514`).
   - **Engine:** `fetch_resource_yaml` (`crates/clustivo-k8s/src/mutations.rs:58-77`), reverse reference index / triage in `clustivo-analysis`.
   - **GUI view/action:** `views/inspector.rs:34-750` (`render`, `render_overview`, `collapsible_inspector_card`, `copyable_kv_row`), click-outside close in `crates/clustivo-gui/src/shell.rs:168-174`, actions `OpenInspector`, `CloseInspector`, `InspectorNavigateBack`, `ToggleInspectorPin`, `ToggleInspectorCard` (`crates/clustivo-gui/src/host.rs:1056-1175,4865-4875`).
   - **Tests:** `crates/clustivo-gui/tests/round4_state_cli.rs` (inspector open/back/pin/cards), `crates/clustivo-gui/tests/visual_layout_audit.rs` (drawer layout audit).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/host.rs:1056-1077`, `crates/clustivo-gui/src/shell.rs:168-174`):** `CloseInspector` does **not** guard against unsaved YAML edits. When `yaml_editing && yaml_draft != yaml`, clicking outside or pressing `Esc` immediately discards all edits (`yaml_editing = false; open = false`) and merely emits a post-hoc `inspector.unsaved_discarded` toast. Spec requires guarding close when unsaved edits exist.
   - **GAP (`crates/clustivo-gui/src/host.rs:4870-4875`, `crates/clustivo-gui/src/views/inspector.rs:762`):** `collapsed_inspector_cards` is stored as a global `BTreeSet<String>` (`"metadata"`, `"used_by"`, etc.) rather than keyed per GVK (`(gvk, card_id)`), so collapsing a card on `Pod` collapses it on `Service` and `Deployment` too.
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:574-642`):** Overview metadata rows for `Namespace` and `Node` only offer copy buttons (`copyable_kv_row`), not clickable internal navigation links; `Owner`, `ServiceAccount`, `ConfigMap`/`Secret`/`PVC`, and `Service` forward links are absent from Overview (only `Used By` at `views/inspector.rs:703-723` and YAML tab `Refs:` at `views/inspector.rs:1463-1499` navigate via `OpenInspector`).
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:589-610`):** `Age`, `ResourceVersion`, `CPU Usage`, and `Memory Usage` use plain `kv_row` (no copy affordance), and copy icons are always rendered inline rather than hover-revealed on every field and summary row.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Guard `CloseInspector` and `OpenInspector` row-switching when `yaml_editing && yaml_draft != yaml` by prompting an inline "Discard unsaved edits / Keep editing" confirm bar (`clustivo-gui`).
   - `[Quick Win - S]` Key `collapsed_inspector_cards` by `format!("{}:{}", key.kind.canonical_key(), card_id)` so collapse preferences persist per GVK (`clustivo-gui`).
   - `[Medium - M]` Render clickable Overview chips for `Owner`, `Node`, `Namespace`, `ServiceAccount`, and referenced `ConfigMap`/`Secret`/`PVC`/`Service` objects using `OpenInspector` so Back-stack navigation works end-to-end (`clustivo-gui`).

---

### `F-06.2` — Minimize Drawer → Bottom Dock Tab

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** Local GUI state transition (no backend RPC required).
   - **Engine:** `GuiState::minimize_inspector_to_dock`, `restore_minimized_drawer`, `close_minimized_drawer` (`crates/clustivo-gui/src/state.rs:3071-3165`).
   - **GUI view/action:** Minimize button (`views/inspector.rs:97-105`), `render_minimized_dock_tab` (`views/inspector.rs:256-322`), Bottom Dock tab strip mount (`crates/clustivo-gui/src/shell.rs:2158-2176,2216-2222`), `GuiAction::{MinimizeInspectorToDock, RestoreMinimizedDrawer, CloseMinimizedDrawer}` (`crates/clustivo-gui/src/host.rs:1176-1184`).
   - **Tests:** `crates/clustivo-gui/tests/round4_state_cli.rs:682` (`minimize_inspector_to_dock` / restore).
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/state.rs:3086-3109`, `crates/clustivo-gui/src/views/inspector.rs:303-321`):** Minimizing snapshots `yaml` into a static `MinimizedDrawerTab` and renders a read-only `CodeView`. It is **not** a live Inspector tab: informer updates, tab switching (`Overview`/`Events`/`Actions`), and unsaved YAML drafts are not live-updated while minimized.
   - **GAP (`crates/clustivo-gui/src/state.rs:3086-3115`):** Minimizing the same resource twice or minimizing while editing YAML does not deduplicate tabs by `ObjectKey` cleanly or preserve dirty-draft status indicators on the dock pill.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Medium - M]` Store full `InspectorState` (or bind minimized tabs to live `GuiState` records + active tab) so minimized dock tabs stay live-updated and support quick actions without restoring (`clustivo-gui`).
   - `[Quick Win - S]` Deduplicate minimized tabs by `ObjectKey` (focusing existing tab on re-minimize) and show live status dot + dirty indicator (`●`) on the dock tab chip (`clustivo-gui`).

---

### `F-06.3` — Live YAML Viewer & Editor + `managedFields` Strip

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::FetchResourceFull { key, strip_managed_fields }` (`crates/clustivo-core/src/real.rs:2290-2323`).
   - **Engine:** `fetch_resource_yaml` (`crates/clustivo-k8s/src/mutations.rs:58-77`), `strip_managed_fields_in_place` (`crates/clustivo-k8s/src/codec.rs:134-138`), `extract_yaml_cross_refs` (`crates/clustivo-gui/src/state_models.rs`), debounced validation `run_yaml_validation` (`crates/clustivo-gui/src/state.rs:2505-2517`, `LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES`).
   - **GUI view/action:** `render_yaml` (`views/inspector.rs:1215-1668`), `ToggleManagedFields`, `ToggleYamlEditing`, `ToggleYamlFindBar`, `SetYamlFindQuery`, `ValidateYamlNow` (`crates/clustivo-gui/src/host.rs:1185-1219,2764-2771,4880-4889`).
   - **Tests:** `crates/clustivo-k8s/src/codec.rs:556` (`yaml_multi_doc_and_strip_managed_fields`), `crates/clustivo-gui/tests/round4_state_cli.rs` (debounced YAML validation).
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-k8s/src/mutations.rs:73`, `crates/clustivo-gui/src/views/inspector.rs:1231-1244`):** `ToggleManagedFields` only strips `metadata.managedFields`. It does **not** strip noisy `status` or `metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]` in the viewer (those are only stripped when toggling `export_neat_yaml`).
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:1407-1440`):** The YAML `FindBar` only counts matching lines (`"{match_count} lines"`) — it does **not** highlight or jump to matches inside `CodeView`/`CodeEditor`, and provides **no Replace**, **no YAML Format**, and **no Code Folding** controls.
   - **BUG (`crates/clustivo-gui/src/host.rs:1185-1198`):** Toggling `Hide managedFields` while `yaml_editing` is active triggers `FetchResourceFull`, which can overwrite or diverge from `yaml_draft` without warning.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Medium - M]` Add interactive Find/Replace with Next/Prev match scrolling and a 1-click "Format YAML" (`serde_saphyr` canonical re-indent) button in `views/inspector.rs` (`clustivo-gui`).
   - `[Quick Win - S]` Expand `strip_managed_fields` toggle into a 3-way filter chip (`Full` / `Clean (-managedFields, -last-applied)` / `Spec Only (-status)`) and guard toggling while dirty edits exist (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-06.4` — Diff-on-Save, 3-Way Conflict Merge, Dry-Run & Server-Side Apply

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::DryRunApplyYaml` & `CoreCommand::ApplyYaml` (`crates/clustivo-core/src/real.rs:2370-2425`), `MockCoreBackend` (`crates/clustivo-core/src/mock.rs:1562-1620`), `SafetyGuard` Prod confirmation on `force_conflicts` (`crates/clustivo-core/src/safety.rs:33,84-86,154`).
   - **Engine:** `apply_yaml` (`crates/clustivo-k8s/src/mutations.rs:148-221`) using `PatchParams::apply("clustivo").dry_run()` / `.force()`.
   - **GUI view/action:** `TriggerDryRunYaml`, `RequestApplyYaml`, `ResolveConflictUseMine`, `ResolveConflictUseLive`, `DismissConflictMerge` (`crates/clustivo-gui/src/host.rs:1220-1256,5099-5133`), 409 trigger & refetch (`crates/clustivo-gui/src/state.rs:5374-5418`, `crates/clustivo-gui/src/task_manager.rs:850`), `render_diff` (`views/inspector.rs:1985-2108`).
   - **Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:236-250`, `crates/clustivo-core/tests/safety_and_mock.rs:3813`, `crates/clustivo-gui/tests/round4_state_cli.rs:440-460`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-core/src/real.rs:2376-2382`, `crates/clustivo-gui/src/state.rs:4671-4679`):** `RealCoreBackend` `CoreCommand::DryRunApplyYaml` **always emits `diff_left: String::new()`**, and `GuiState` passes `diff_left` verbatim into `FileDiff::from_texts("manifest.yaml", &diff_left, &diff_right)`. Consequently, every live Dry-Run Diff renders the entire resource as pure green `+` lines instead of comparing live YAML vs. dry-run result.
   - **BUG (`crates/clustivo-k8s/src/mutations.rs:197-205`):** `apply_yaml` sends `Patch::Apply(&doc)` verbatim. If the user disabled `Hide managedFields`, `metadata.managedFields` remains in `doc`, which Kubernetes API servers reject with `422 Unprocessable Entity` on Server-Side Apply (`managedFields must not be set on apply`).
   - **GAP (`crates/clustivo-gui/src/host.rs:1237-1256`):** Clicking `Apply` directly dispatches `ApplyYaml` without forcing a Diff-on-Save preview or running `dryRun=All` first.
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:2028-2104`):** The 409 Conflict UI renders a 2-way `DiffView` (`Latest Live` vs. `Your Edited Draft`) with only line-count chips for `Base` and two coarse buttons (`Keep Mine & Force SSA Apply` / `Accept Latest Live`) — no per-hunk 3-way merge or Unified/Split diff toggle exposed in the toolbar.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Populate `diff_left` in `RealCoreBackend::DryRunApplyYaml` by fetching current live YAML (or falling back to `self.inspector.yaml` in `GuiState` when empty) and always strip `metadata.managedFields` before `Patch::Apply` (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Expose `DiffView` Unified / Split mode toggle and require Dry-Run Diff review before enabling `Apply` on modified manifests (`clustivo-gui`).
   - `[Major - L]` Implement true 3-way line/hunk conflict resolver (`diffy` / pure-Rust 3-way merge) allowing per-hunk `Accept Mine` / `Accept Live` selection before final SSA (`clustivo-analysis`, `clustivo-gui`).

---

### `F-06.5` — Cross-Cluster / Cross-Namespace Resource Drift Diff

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::DiffResources { left, right, strip_volatile }` (`crates/clustivo-core/src/real.rs:2324-2369`), `MockCoreBackend` (`crates/clustivo-core/src/mock.rs:1515-1561`).
   - **Engine:** `fetch_resource_yaml` + `SafetyGuard::redact_json_secrets` + `strip_neat_gitops_yaml` (`crates/clustivo-k8s/src/codec.rs:189-198`).
   - **GUI view/action:** Cross-resource peer picker (`views/inspector.rs:2218-2269`), `GuiAction::CompareResources` (`crates/clustivo-gui/src/host.rs:3060-3070`), `CoreEvent::YamlDiffReady` (`crates/clustivo-gui/src/state.rs:4634-4655`).
   - **Tests:** `crates/clustivo-core/tests/real_backend_e2e.rs:2258` (`COV-11` live `FakeKubeServer` cross-namespace drift diff).
3. **Correctness & Edge-Case Audit:**
   - Verified end-to-end: fetches both resources across any connected clusters/namespaces, redacts Secret values before diffing, strips volatile fields (`uid`, `resourceVersion`, `managedFields`, `creationTimestamp`, `generation`, `status`), and mounts `FileDiff` in `DiffView`.
   - Minor UX note (`views/inspector.rs:2245`): Peer picker renders only the first 6 peers (`peers.into_iter().take(6)`) as buttons without a searchable picker for large multi-cluster fleets.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Replace the 6-button peer list in `views/inspector.rs:2245` with a searchable Cluster + Namespace + Resource combobox picker (`clustivo-gui`).
   - `[Medium - M]` Add a semantic JSON/YAML key-order canonicalization pass (`canonicalize_manifest_json`) in `DiffResources` so key reordering across clusters never creates noisy diff hunks (`clustivo-k8s`, `clustivo-core`).

---

### `F-06.6` — Local SQLite Write-Audit Trail

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `RealCoreBackend::audit_mutation` / `list_audit_entries` (`crates/clustivo-core/src/real.rs:646-662`), `handle_load_audit_history` (`crates/clustivo-core/src/real_ops.rs:610-630`), `SafetyGuard::record_mutation_audit` (`crates/clustivo-core/src/safety.rs:514-640`).
   - **Engine:** `LocalStore::insert_audit_entry` / `list_audit_entries` (`crates/clustivo-platform/src/store.rs:106-140,443-490`, SQLite WAL `audit_log` table).
   - **GUI view/action:** `render_audit_dock` (`crates/clustivo-gui/src/shell.rs:2250-2335`), `GuiAction::LoadAuditHistory`.
   - **Tests:** `crates/clustivo-platform/src/store.rs:1791,1909,2213,2357`, `crates/clustivo-core/tests/safety_and_mock.rs:375,612,3324,3931`, `crates/clustivo-core/tests/real_backend_e2e.rs:631,771`, `crates/clustivo-core/tests/live_k3d_e2e.rs:918`.
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-core/src/safety.rs:527-575`):** `record_mutation_audit` does **not** record a **before/after YAML diff**. For `ApplyYaml`, it only stores the submitted YAML payload; for `DeleteResource`, `ScaleWorkload`, `RolloutRestart`, `CordonNode`, `DrainNode`, `ForceFinalize`, and `HelmUpgrade`/`HelmRollback`, it only stores a one-line summary string — making post-incident diff inspection and rollback impossible from the audit trail alone.
   - **GAP (`crates/clustivo-gui/src/shell.rs:2295-2325`):** `render_audit_dock` only displays `[action] [cluster_id] [target] [summary]` — it does **not** render the timestamp, does **not** allow expanding/viewing the stored diff payload (`AuditLogEntry.diff_redacted`), and provides **no 1-click Revert** action (`F-06.6` mandates *"timestamp, cluster, target GVK/name, and before/after YAML diff for personal accountability and quick revert"*).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Medium - M]` Capture pre-mutation YAML (redacted for Secrets) before `ApplyYaml`/`DeleteResource`/`ScaleWorkload`/`PatchNodeTaintsLabels` and persist a unified before/after diff in `audit_log` (`clustivo-core`, `clustivo-platform`).
   - `[Quick Win - S]` Display formatted timestamps, an expandable `DiffView` drawer per audit row, cluster/action search filters, and a SafetyGuard-gated "Revert to Before-YAML" button in `render_audit_dock` (`clustivo-gui`).

---

### `F-06.7` — Live `/openapi/v3` Side-by-Side Field Docs & Autocomplete

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::FetchOpenApiSchema` (`crates/clustivo-core/src/real.rs:3406-3412`), `handle_fetch_openapi_schema` (`crates/clustivo-core/src/real_ops.rs:1698-1711`).
   - **Engine:** `OpenApiSchemaCache`, `parse_openapi_v3_document`, `parse_openapi_v2_document` (`crates/clustivo-k8s/src/openapi.rs:21-455`).
   - **GUI view/action:** `render_openapi_docs_panel` (`views/inspector.rs:1670-1790`), `GuiAction::{ToggleOpenApiDocs, SetOpenApiSearch}` (`crates/clustivo-gui/src/host.rs:2772-2792`).
   - **Tests:** `crates/clustivo-k8s/src/openapi.rs:475-685`, `crates/clustivo-k8s/tests/fakekube_integration.rs:1508-1535`, `crates/clustivo-gui/tests/visual_layout_audit.rs:696`.
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:1703-1755`):** `render_openapi_docs_panel` only iterates top-level `doc.fields` (e.g. `apiVersion`, `kind`, `metadata`, `spec`, `status`)! It **never renders `field.children`** (the entire `spec.*` tree is unreachable in the UI!) and **never renders `field.enum_values`** even though `clustivo-k8s/src/openapi.rs` parses both.
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:1596-1625`):** Zero inline hover descriptions and zero YAML key/enum autocomplete inside `CodeEditor`, and zero inline deprecated-field warnings on keys present in the open YAML.
   - **GAP (`crates/clustivo-k8s/src/openapi.rs:21-27,125-175`):** `OpenApiSchemaCache` is strictly in-memory and caches `/openapi/v3` `v3_index` indefinitely without invalidating when CRD revisions or cluster versions change (`OpenApiSchemaCache::clear` is never called in `clustivo-core` on CRD re-discovery).
   - **BUG (`crates/clustivo-k8s/src/openapi.rs:327-331`):** Heuristic deprecation detection only checks `contains("deprecated:")` (requiring a colon), missing standard K8s descriptions like `"DEPRECATED. Use ..."`, `"Deprecated in v1.29"`, or `x-kubernetes-int-or-string` types.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Render collapsible nested `field.children` trees (matching search across full dotted paths like `spec.template.spec.containers.image`) and `enum_values` chips in `render_openapi_docs_panel` (`clustivo-gui`).
   - `[Quick Win - S]` Broaden deprecation detection in `openapi.rs:330` and invalidate `OpenApiSchemaCache` whenever `DiscoveryCache` refreshes or CRD counts change (`clustivo-k8s`, `clustivo-core`).
   - `[Major - L]` Build a cursor-path-aware YAML completion & hover provider over `OpenApiSchemaDoc` inside `CodeEditor` with deprecated-key gutter badges (`clustivo-gui`).

---

### `F-06.8` — 36 Built-In YAML Templates (Cluster-Aware Dimming)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::ListYamlTemplates` (`crates/clustivo-core/src/real.rs:3414-3416`), `handle_list_yaml_templates` (`crates/clustivo-core/src/real_ops.rs:1713-1725`).
   - **Engine:** `builtin_yaml_templates`, `list_yaml_templates` (`crates/clustivo-analysis/src/templates.rs:14-992` — 36 templates across 6 groups of 6).
   - **GUI view/action:** `render_yaml_templates_panel` (`views/inspector.rs:1792-1887`), `GuiAction::{ToggleYamlTemplates, SetYamlTemplatesCategory, InsertYamlTemplate}` (`crates/clustivo-gui/src/host.rs:2793-2836`).
   - **Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1303` (36 templates + dimming), `crates/clustivo-gui/tests/round5_feature_coverage.rs:1001` (`COV-12`).
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:1792-1887`, `crates/clustivo-gui/src/shell.rs:2102-2240`):** Spec calls for a **"Dock `+` launcher offering blank YAML and 36 production-ready templates"**. Currently templates are **only** reachable inside an already-open Inspector Drawer's YAML tab (so users cannot create a new manifest from scratch when no object is selected), and there is **no "Blank YAML" template/button**.
   - **BUG (`crates/clustivo-gui/src/host.rs:2796`):** `ToggleYamlTemplates` checks `if gui.inspector.templates_open && gui.yaml_templates.is_empty()` before issuing `CoreCommand::ListYamlTemplates`. Switching from Cluster A (with Gateway API/cert-manager) to Cluster B (without them) leaves stale `supported_in_cluster` dimming from Cluster A unless another path re-triggers `ListYamlTemplates`.
   - **GAP (`crates/clustivo-analysis/src/templates.rs:424`):** `ExternalSecret` template pins `external-secrets.io/v1beta1`, while newer ESO clusters serve `external-secrets.io/v1`, causing false dimming on v1-only ESO installs.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a `+ New Manifest` button to the Toolbar / Bottom Dock opening a blank YAML editor + 36-template picker without requiring a pre-selected resource, and include a `"Blank YAML"` button (`clustivo-gui`).
   - `[Quick Win - S]` Always refresh `ListYamlTemplates { cluster_id }` on `ToggleYamlTemplates` open and on `SelectCluster` so cluster-aware dimming never goes stale (`clustivo-gui`).

---

### `F-06.9` — Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::DiffLocalManifests` (`crates/clustivo-core/src/real_ops.rs:2255-2407`), `MockCoreBackend` (`crates/clustivo-core/src/mock_ops.rs:2165-2245`).
   - **Engine:** `render_local_manifests`, `compute_local_drift`, `diff_local_directory_against_cluster` (`crates/clustivo-helm/src/local_drift.rs:146-750`); `parse_yaml_to_form` & `apply_form_to_yaml` (`crates/clustivo-gui/src/state_models.rs:1585-1720`).
   - **GUI view/action:** `render_form` (`views/inspector.rs:780-1155`), Local Drift mode in `render_diff` (`views/inspector.rs:2109-2216`), `GuiAction::{SyncFormFromYaml, SyncFormToYaml, AddFormKeyValue, RemoveFormKeyValue, RunLocalDriftDiff, SelectLocalDriftEntry}` (`crates/clustivo-gui/src/host.rs:4928-5098`).
   - **Tests:** `crates/clustivo-helm/tests/local_drift_tests.rs` (unit + subprocess Helm/Kustomize/YAML drift), `crates/clustivo-gui/tests/round4_state_cli.rs` (form sync).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-helm/src/local_drift.rs:676-698`):** In `run_external_binary`, `child.wait().await` runs **before** joining `stdout_task` / `stderr_task`. If `kustomize`/`kubectl` emits more than `MAX_KUSTOMIZE_OUTPUT_BYTES` (32 MiB), `read_pipe_capped` stops draining the pipe, causing the child to block forever on pipe write until `KUSTOMIZE_TIMEOUT` (30s) expires instead of failing fast.
   - **BUG (`crates/clustivo-gui/src/state_models.rs:1596-1607`):** `apply_form_to_yaml` uses line-based `replace_first_yaml_scalar(&out, "image", ...)` and `replace_first_yaml_scalar(&out, "containerPort", ...)`. On any Deployment with an `initContainer` (or a multi-port Service), this silently mutates the **wrong** container's image or port!
   - **BUG (`crates/clustivo-gui/src/views/inspector.rs:1012`):** In `StructuredResourceForm::Ingress`, `ingressClassName` is displayed only as a read-only `chip_pill` — there is no editable `TextInput`, even though `apply_form_to_yaml` writes `ingressClassName`.
   - **GAP (`crates/clustivo-helm/src/local_drift.rs:277-302`):** `compute_local_drift` compares raw rendered local YAML directly against live cluster objects; Kubernetes server-defaulted fields (`terminationGracePeriodSeconds`, `dnsPolicy`, `schedulerName`, `revisionHistoryLimit`, `sessionAffinity`, `ipFamilies`) trigger noisy false-positive `Drifted` diffs on unmodified manifests.
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:2109-2152`, `crates/clustivo-core/src/real_ops.rs:2268-2277`):** The GUI Local Drift toolbar exposes only a single folder path input — no native folder picker, no custom `values.yaml` file input, and no Helm release-name input (despite `LocalDriftOptions` supporting `chart_opts` and `release_name`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` In `local_drift.rs:676`, `tokio::join!` `stdout_task`/`stderr_task` concurrently with `child.wait()` (killing child immediately on cap overflow) (`clustivo-helm`).
   - `[Medium - M]` Rewrite `apply_form_to_yaml` to mutate parsed `serde_json::Value` at exact JSON pointers (`/spec/template/spec/containers/0/image`, etc.) and add editable `ingressClassName` + multi-container selector (`clustivo-gui`).
   - `[Medium - M]` Add an optional **"Server-Side Dry-Run Normalize"** toggle to Local Drift so rendered local manifests are normalized through `Patch::Apply` `dryRun=All` before diffing against live objects, eliminating server-default noise (`clustivo-k8s`, `clustivo-helm`, `clustivo-core`, `clustivo-gui`).

---

### `F-06.10` — Multi-Document Dependency-Ordered Apply & Clean GitOps `Neat` YAML Save (`Ctrl+s`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::ApplyYaml` (`crates/clustivo-core/src/real.rs:2404-2425`), `RealCoreBackend::export_resource` (`crates/clustivo-core/src/real.rs:437-447`), `format_resource_export` (`crates/clustivo-core/src/real_helpers.rs:721-770`).
   - **Engine:** `manifest_dependency_tier`, `sort_manifests_by_dependency`, `apply_yaml` (`crates/clustivo-k8s/src/mutations.rs:79-221`), `strip_neat_gitops_fields_in_place` / `strip_neat_gitops_yaml` (`crates/clustivo-k8s/src/codec.rs:155-199`).
   - **GUI view/action:** `ToggleNeatYamlExport`, `SaveYamlToFile` (`crates/clustivo-gui/src/host.rs:2448-2481,4876-4879`), `Ctrl/Cmd+S` capture (`crates/clustivo-gui/src/host.rs:6072-6075`), `format_inspector_yaml_for_export` (`crates/clustivo-gui/src/state.rs:2487-2503`), Neat toggle & Save buttons (`views/inspector.rs:1295-1326`).
   - **Tests:** `crates/clustivo-k8s/src/codec.rs:579-670` (Neat strip + headless `clusterIP: None` preservation), `crates/clustivo-k8s/tests/fakekube_integration.rs:1351` (unordered multi-doc apply).
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/host.rs:557-582,2448-2481`):** `Ctrl+S` (`SaveYamlToFile`) calls `perform_atomic_export`, which silently writes to `default_export_path(filename)` (an automatic exports folder) instead of opening a **native OS Save File dialog** (`F-06.10` specifies *"via native file dialog"*).
   - **GAP (`crates/clustivo-gui/src/state.rs:1078`):** `export_neat_yaml` defaults to `false`, so pressing `Ctrl+S` exports non-Neat YAML (with `status`, `uid`, `resourceVersion`, `clusterIP`) unless the user first notices and clicks the `Neat` toggle.
   - **BUG (`crates/clustivo-k8s/src/mutations.rs:157-215`):** If document #3 in a 5-document multi-doc `apply_yaml` fails, documents #1 and #2 were already applied, but the returned `AppError` drops `applied_objects` so the operator is not told which objects already mutated the cluster.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Default `export_neat_yaml` to `true` (or bind `Ctrl+S` to Neat YAML save) and include already-applied object list in `apply_yaml` partial-failure errors (`clustivo-k8s`, `clustivo-gui`).
   - `[Medium - M]` Wire native OS Save File dialog (`rfd` or `rune` native file picker) in `PendingOsIo::ExportFile` with `default_export_path` as suggested directory (`clustivo-gui`, `clustivo-platform`).

---

## Pillar 7: Multi-Pod Stern-Style Streaming Logs (`F-07.1`–`F-07.4`)

### `F-07.1` — Multi-Pod / Multi-Container Aggregated Streaming

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::StartLogStream` / `StopLogStream` (`crates/clustivo-core/src/real.rs:2496-2598`).
   - **Engine:** `stream_logs`, `stream_logs_watching_rollout`, `resolve_log_targets`, `reconcile_rollout_streams` (`crates/clustivo-k8s/src/logs.rs:105-825`).
   - **GUI view/action:** `views/logs.rs:28-270`, `StartLogsForKey`, `ToggleLogWatchRollout`, `StopLogStream` (`crates/clustivo-gui/src/host.rs:1350-1450,3194-3197`).
   - **Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:448-490,1022`, `crates/clustivo-k8s/tests/concurrency_regressions.rs:302,494,587,922`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-k8s/src/logs.rs:1194-1199`):** `pod_container_names` only collects `spec.containers`, completely omitting `spec.init_containers` (and `ephemeral_containers`). Spec explicitly requires streaming init containers.
   - **BUG (`crates/clustivo-gui/src/host.rs:3194-3197`):** `GuiAction::ToggleLogWatchRollout` only flips `gui.logs.watch_rollout` — that boolean is **never read** in `StartLogStream` or `LogStreamSpec`, making the toolbar `Rollout ●` button (`views/logs.rs:163-179`) a dead no-op control.
   - **BUG (`crates/clustivo-k8s/src/logs.rs:514-565,1233`):** `parse_log_line` hardcodes `pod_terminated: false`, and when a Pod is deleted/terminated during rollout watch, `detach_pod_streams` only emits a text notice without marking that pod's lines `pod_terminated = true` (so `[term]` dimmed styling in `views/logs.rs:351,389` never activates on live K8s streams!).
   - **GAP (`crates/clustivo-types/src/logs.rs:1-112`):** `LogStreamSpec` holds a single `cluster_id: ClusterId` and single `namespace: String`, so multi-namespace and multi-cluster aggregated log streaming is not yet supported.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Include `spec.init_containers` in `pod_container_names` (with an optional `include_init_containers` toggle in `LogStreamSpec`) and propagate `watch_rollout` to control rollout-watch attachment (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).
   - `[Quick Win - S]` Emit a structured `terminated_pods: Vec<String>` field on `LogChunk` so `GuiState::apply_log_chunk` sets `pod_terminated = true` on buffered lines from deleted pods (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).
   - `[Major - L]` Support `Vec<(ClusterId, String)>` multi-namespace / multi-cluster fan-out inside `RealCoreBackend::StartLogStream` merging chronologically by RFC3339Nano timestamp (`clustivo-types`, `clustivo-core`, `clustivo-gui`).

---

### `F-07.2` — Deterministic Color Coding, ANSI SGR & JSON Log Inspection

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `RealCoreBackend::StartLogStream` forwards `LogChunk` (`crates/clustivo-core/src/real.rs:2520-2565`).
   - **Engine:** `clustivo-terminal/src/logs.rs:25-70,220-245,670-800` (`color_index_for_pod`, `parse_ansi_spans`, `pretty_format_json_line`); `clustivo-k8s/src/logs.rs:1203-1285` (`parse_log_line`, `deterministic_pod_color_index`).
   - **GUI view/action:** `views/logs.rs:342-425` (pod badge, JSON button, `render_ansi_line`), `views/logs.rs:467-535` (JSON Log Inspector side drawer), `SelectLogJsonLine` (`crates/clustivo-gui/src/host.rs:3198-3202`).
   - **Tests:** `crates/clustivo-terminal/tests/terminal_tests.rs:274,698-716`, `crates/clustivo-k8s/src/logs.rs:1292`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-k8s/src/logs.rs:1203-1235`, `crates/clustivo-core/src/real.rs:2530-2550`):** **Critical live ANSI bug.** `clustivo-k8s::parse_log_line` sets `plain_text: body.to_owned()` and `spans: Vec::new()` without stripping or parsing ANSI SGR escape sequences, and `RealCoreBackend` pushes those lines directly via `self.logs.push_line` (bypassing `LogEngine::ingest_raw` / `parse_ansi_spans`). As a result, live Kubernetes log streams containing ANSI colors display raw `\u{1b}[31m...` garbage and never render colored spans!
   - **BUG (`crates/clustivo-k8s/src/logs.rs:1278-1285` vs `crates/clustivo-terminal/src/logs.rs:42-55`):** `clustivo-k8s::deterministic_pod_color_index` hashes only `pod_name` (ignoring `container_name`), so two containers in the same pod get the exact same badge color (`clustivo-terminal::color_index_for_pod` hashes `(pod_name, container_name)`).
   - **GAP (`crates/clustivo-gui/src/views/logs.rs:396-415`):** JSON log lines show a `JSON` button to open the pretty-print drawer, but do **not** render explicit `ERROR`/`WARN`/`INFO` severity pills inline on the log row (`F-07.2` specifies *"automatic JSON log detection with `ERROR`/`WARN`/`INFO` severity pills"*).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` In `RealCoreBackend::StartLogStream` (`real.rs:2530`), enrich every incoming `LogLine` via `clustivo_terminal::parse_ansi_spans` and `color_index_for_pod(&pod, &container)` before pushing to `LogEngine` and emitting `CoreEvent::LogChunkReceived` (`clustivo-core`).
   - `[Quick Win - S]` Render compact `ERR` / `WRN` / `INF` severity pills beside JSON log lines and display structured key/value field chips from `pretty_format_json_line` inside the JSON drawer with 1-click "Filter by field" (`clustivo-gui`).

---

### `F-07.3` — High-Speed Search, Include/Exclude Regex & Power Controls

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `LogEngine` inside `RealCoreBackend` (`crates/clustivo-core/src/real.rs:2530-2550`).
   - **Engine:** `LogEngine` bounded ring buffer (`100k` lines / `64 MiB`), `memchr`/`regex`/`nucleo-matcher` filter, `build_raw_lines_clipboard`, `format_export` (`crates/clustivo-terminal/src/logs.rs:16-665`); GUI ring buffer `MAX_LOG_RING_LINES = 5_000` / `MAX_LOG_RING_BYTES = 64 MiB` (`crates/clustivo-gui/src/state.rs:58-59,5970-5985`).
   - **GUI view/action:** `views/logs.rs:35-650` (`CompiledLogFilter`, toolbar controls, notices bar, footer), `ToggleLogFollow`, `ToggleLogPrevious`, `ToggleLogTimestamps`, `ToggleLogWrap`, `SetLogSearch`, `SetLogExclude`, `SetLogSinceSeconds`, `CopyRawLogs`, `ExportLogs` (`crates/clustivo-gui/src/host.rs:1403-1540,2483-2491,3155-3193`).
   - **Tests:** `crates/clustivo-gui/src/views/logs.rs:740-804` (regex include/exclude + invalid regex error), `crates/clustivo-gui/src/state.rs:6923`, `crates/clustivo-terminal/tests/terminal_tests.rs`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/logs.rs:297`):** `for line in logs.lines.iter().rev().take(250).rev()` slices to the last **250 lines before filtering**! If a matching `ERROR` line occurred 300 lines ago (well inside the 5,000-line GUI ring buffer), searching or filtering returns `"No Matching Log Lines"`.
   - **BUG (`crates/clustivo-gui/src/host.rs:2483-2491`):** `CopyRawLogs` joins all `gui.logs.lines` ignoring active include/exclude/severity/time-cursor filters (same for `ExportLogs` at `host.rs:1517-1535`).
   - **BUG (`crates/clustivo-gui/src/host.rs:3159-3192`):** `SetLogSinceSeconds` restarts `StartLogStream` without clearing `gui.logs.lines` or stopping the previous stream cleanly first, leaving stale lines outside the chosen `since` window mixed in the buffer.
   - **BUG (`crates/clustivo-gui/src/host.rs:1403-1413`):** Toggling `Follow` off sends `CoreCommand::StopLogStream` (killing the stream permanently) instead of pausing/unlocking autoscroll while keeping the stream or buffering paused lines.
   - **GAP (`crates/clustivo-gui/src/views/logs.rs:125-270`, `crates/clustivo-gui/src/host.rs:1438`):** No **tail count** UI selector (hardcoded `tail_lines: Some(200)`), and no `FindBar` Next/Prev match navigation or match highlighting inside log text (`views/logs.rs` recompiles regexes on every render frame).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Filter across all `gui.logs.lines` first and then take the last N matching rows (or virtualize via `rune_kit::Table` / virtual list), and apply the same active filter predicate to `CopyRawLogs` and `ExportLogs` (`clustivo-gui`).
   - `[Quick Win - S]` Clear `gui.logs.lines` on `SetLogSinceSeconds`, add a `Tail: 200 / 1k / 5k` selector pill, and decouple `Autoscroll Lock` from `Stop Stream` (`clustivo-gui`).
   - `[Medium - M]` Cache compiled `CompiledLogFilter` on state change and add `FindBar` match highlighting + Next/Prev (`Enter`/`Shift+Enter`) jump navigation (`clustivo-gui`).

---

### `F-07.4` — External Tracing & Log Platform Deep Links

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** Persisted in `AppConfig.external_links` via `SaveConfig` (`crates/clustivo-types/src/config.rs:195-215`).
   - **Engine:** `expand_external_link_template_with_context` / `expand_external_link_template` (`crates/clustivo-gui/src/state_models.rs:237-266`) with RFC 3986 percent-encoding + `http`/`https` scheme guard in `perform_open_url`.
   - **GUI view/action:** Inspector Overview external links card (`views/inspector.rs:644-690`), Settings add-link form (`crates/clustivo-gui/src/views/settings.rs:1030-1085`), `GuiAction::{AddExternalLinkTemplate, OpenExternalUrl}` (`crates/clustivo-gui/src/host.rs:2445,4465-4480`).
   - **Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2286-2320`, `crates/clustivo-gui/tests/round5_feature_coverage.rs:415,1094` (`COV-13`).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/inspector.rs:668-674`):** Always passes `None, None` for `from` and `to` time bounds (defaulting to literal `"now-1h"` / `"now"`), completely ignoring `gui.synced_time_cursor_ms` or `gui.logs.since_seconds`.
   - **BUG (`crates/clustivo-gui/src/state_models.rs:256-258`):** `{workload}` is unconditionally replaced with `&key.name`. When inspecting a Pod named `payments-7b9d4c-xk2p9`, `{workload}` expands to the Pod name instead of its owning Deployment/StatefulSet name (`payments`), breaking Jaeger/Datadog service trace queries.
   - **GAP (`crates/clustivo-gui/src/views/settings.rs:1030-1085`):** Settings UI only supports adding new templates (`AddExternalLinkTemplate`) and displays a count — there is **no list view, no Edit, and no Delete** button for existing templates, and no preset buttons for Loki/Kibana/Datadog.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Derive `{workload}` from `ownerReferences` (stripping ReplicaSet hash to parent Deployment) and pass `synced_time_cursor_ms` ±15m or `logs.since_seconds` into `from`/`to` (`clustivo-gui`).
   - `[Quick Win - S]` Render editable/deletable `external_links` rows in Settings with 1-click Grafana/Loki, Jaeger, Kibana, and Datadog starter presets (`clustivo-gui`).

---

## Pillar 8: Embedded Terminal, Pod Exec & Node Debug Shell (`F-08.1`–`F-08.5`)

### `F-08.1` — Unified Native VT100/xterm Grid (`alacritty_terminal` in Rune)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::{OpenTerminal, TerminalInput, TerminalResize, CloseTerminal}` (`crates/clustivo-core/src/real.rs:2600-2660`).
   - **Engine:** `TerminalSession` (`alacritty_terminal 0.26.0`, 5,000-line scrollback, selection, `encode_key`, `encode_bracketed_paste`) (`crates/clustivo-terminal/src/emulator.rs:1-636`), `TerminalManager` (`crates/clustivo-terminal/src/manager.rs`).
   - **GUI view/action:** `views/terminal.rs:1-652` (`render`, `render_cell_grid`, `ansi_256` dark/light palettes), `encode_key_event_to_tty` & `handle_key_capture` (`crates/clustivo-gui/src/host.rs:5943-6070`).
   - **Tests:** `crates/clustivo-terminal/tests/terminal_tests.rs`, `crates/clustivo-gui/src/views/terminal.rs:637` (StudioLight WCAG contrast), `crates/clustivo-gui/tests/round4_state_cli.rs`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/terminal.rs:537`):** `render_cell_grid` skips empty rows with `None => continue;`. In full-screen alternate-screen TUIs (`vim`, `less`, `htop`) or blank lines in shell prompts, skipping blank rows collapses vertical layout and misaligns the cursor row!
   - **BUG (`crates/clustivo-gui/src/host.rs:5968-5978`):** `encode_key_event_to_tty` wraps every multi-character `Key::Text` unconditionally in `\x1b[200~...\x1b[201~` without checking `bracketed_paste_enabled()` AND without sanitizing embedded `\x1b[201~` (bypassing `clustivo_terminal::encode_bracketed_paste`, which IS safe!). Pasting into `sh`/`ash` or programs without bracketed-paste mode emits literal garbage escapes.
   - **BUG (`crates/clustivo-gui/src/host.rs:5943-5980`):** `encode_key_event_to_tty` ignores `DECCKM` (`app_cursor`) mode for arrow keys, omits `Shift+Tab` (`\x1b[Z`), `Alt+<char>` (`\x1b<ch>`), `Insert`, and `F1–F12` function keys (even though `clustivo_terminal::encode_key` implements all of them!).
   - **GAP (`crates/clustivo-gui/src/views/terminal.rs:424-436`, `crates/clustivo-types/src/terminal.rs`):** No scrollback history navigation (`TerminalSession::scroll_display` is never wired to `CoreCommand`), no clickable URL detection on terminal rows, no automatic pane-geometry `ResizeTerminal` (only a 3-preset cycle button `80x24` / `120x32` / `160x42`), and no damage-tracked canvas rendering (rebuilds Rune `El` trees per cell-run on every frame).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Render a fixed line-height spacer for empty rows in `render_cell_grid` (`views/terminal.rs:537`), expose `bracketed_paste` and `app_cursor` booleans on `VtGridSnapshot`, and delegate key/paste encoding in `host.rs` to `clustivo_terminal::{encode_key, encode_bracketed_paste}` (`clustivo-types`, `clustivo-terminal`, `clustivo-gui`).
   - `[Medium - M]` Add `CoreCommand::TerminalScroll { session_id, delta_lines }` + wheel-scroll binding and clickable `https?://` link detection (`Cmd/Ctrl+Click`) on grid rows (`clustivo-types`, `clustivo-core`, `clustivo-gui`).
   - `[Major - L]` Replace `El`-per-run grid construction with a `rune::canvas_with` GPU terminal cell renderer that automatically computes `(cols, rows)` from pixel bounds and dispatches `ResizeTerminal` on resize (`clustivo-gui`).

---

### `F-08.2` — Interactive Pod Shell (`exec`) & `attach`

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::OpenTerminal` (`PodExec` / `PodAttach`) & `CoreCommand::AttachPod` (`crates/clustivo-core/src/real.rs:1601-1680,2600-2635`).
   - **Engine:** `exec_pod`, `attach_pod`, `PodExecOptions::interactive_shell`, `PodExecSession` (`crates/clustivo-k8s/src/exec.rs:215-315`), `RemoteStreamTransport` (`crates/clustivo-terminal/src/remote.rs:45-343`).
   - **GUI view/action:** `views/terminal.rs:300-415` (container picker, `bash`/`sh`/`ash` pills, Exec/Attach buttons), `GuiAction::{OpenTerminalForPod, AttachPodTerminal, SelectTerminalContainer, SelectTerminalShell, ResizeTerminal}` (`crates/clustivo-gui/src/host.rs:1550-1607,3209-3260,3290-3307`).
   - **Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs` (WebSocket exec/attach), `crates/clustivo-core/tests/live_k3d_e2e.rs`, `crates/clustivo-gui/src/state.rs:7550`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/host.rs:1572-1576`, `crates/clustivo-core/src/real.rs:1615`):** `OpenTerminalForPod` maps `selected_shell` directly to `vec!["/bin/bash"]` / `vec!["/bin/ash"]` / `vec!["/bin/sh"]` and passes it straight to `exec_pod`, bypassing `PodExecOptions::interactive_shell`'s `bash -> sh` auto-detection! On Alpine/BusyBox/minimal containers without `/bin/bash`, clicking Exec fails immediately unless the user manually selects `sh`.
   - **GAP (`crates/clustivo-k8s/src/exec.rs:226-231`):** `PodExecOptions::interactive_shell` checks `bash -> sh` via `/bin/sh -c` (omitting `ash` fallback if `/bin/sh` is missing but `/bin/ash` exists, and missing direct fallback retry if `/bin/sh` itself fails).
   - **GAP (`crates/clustivo-gui/src/views/terminal.rs:312-330`):** Clicking a different container pill in `SelectTerminalContainer` updates `selected_container` without offering to switch/open an exec session directly (user must also click `Exec`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add an `"auto"` default shell mode (`bash -> sh -> ash`) in `GuiState` and use `PodExecOptions::interactive_shell` in `real.rs` whenever `command` is empty (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Display remote exec exit status / error banner inline inside the terminal pane (e.g. `container has no shell — click Debug Ephemeral Container`) with a 1-click jump to `F-08.4` (`clustivo-gui`).

---

### `F-08.3` — Context-Scoped Local Shell (`portable-pty`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `RealCoreBackend::handle_open_terminal` (`TerminalTarget::LocalContextShell`) (`crates/clustivo-core/src/real.rs:1549-1600`).
   - **Engine:** `LocalPtyTransport`, `EphemeralKubeconfigGuard`, `render_single_context_kubeconfig`, `merge_env_for_pty`, `hydrate_login_path` (`crates/clustivo-terminal/src/pty.rs:1-450`).
   - **GUI view/action:** `+ Local Shell` button (`views/terminal.rs:219-227`), `GuiAction::OpenLocalShell` (`crates/clustivo-gui/src/host.rs:1608-1628`).
   - **Tests:** `crates/clustivo-terminal/tests/terminal_tests.rs` (PTY spawn, ephemeral kubeconfig `0600` & cleanup, login PATH, secret env redaction).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-core/src/real.rs:1553-1567`):** **Critical live bug.** `EphemeralKubeconfigSpec` is constructed with ONLY `context_name`, `cluster_name`, `server`, `namespace`, and `ca_data_b64` — **all auth fields (`token`, `client_cert_data_b64`, `client_key_data_b64`, `insecure_skip_tls_verify`) are left `None`/`false`**, and `exec` plugin blocks are not supported in `EphemeralKubeconfigSpec` at all! Every `kubectl`/`helm` command run inside the local shell against any authenticated cluster fails with `401 Unauthorized` or TLS errors.
   - **BUG (`crates/clustivo-gui/src/host.rs:1609-1616`):** `OpenLocalShell` hardcodes `session_id = format!("local:{cid}")` with `SpawnPolicy::ReplacePrevious`, so clicking `+ Local Shell` a second time kills and replaces the first shell instead of spawning named persistent tabs (`Terminal`, `Terminal 2`, …).
   - **GAP (`crates/clustivo-core/src/real.rs:1589-1598`):** `LocalPtyConfig` leaves `env` and `secret_env` empty — per-cluster custom env vars, keychain-backed secret env vars, and cluster network-profile proxy variables (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`) are never injected into the local PTY!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Generate the isolated ephemeral kubeconfig by extracting the exact source context + cluster + user stanza (preserving `exec` plugins, client certs, tokens, and `insecure-skip-tls-verify`) with only `current-context` and `namespace` rewritten (`clustivo-k8s`, `clustivo-terminal`, `clustivo-core`).
   - `[Quick Win - S]` Increment a per-cluster tab counter in `OpenLocalShell` (`local:{cid}:1`, `local:{cid}:2` -> `"Terminal"`, `"Terminal 2"`) so multiple persistent local shells coexist cleanly (`clustivo-gui`).
   - `[Medium - M]` Add per-cluster custom env var + keychain secret env var configuration in `ClusterUserSettings` / Settings UI and inject them + active `NetworkProfile` proxy vars into `LocalPtyConfig` (`clustivo-types`, `clustivo-core`, `clustivo-gui`).

---

### `F-08.4` — 1-Click Ephemeral Node Shell & Distroless Debug Container

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `RealCoreBackend::handle_open_terminal` (`TerminalTarget::NodeDebugShell`, `crates/clustivo-core/src/real.rs:1681-1780`) + cleanup on `CloseTerminal` / EOF (`real.rs:2643-2655,1899-1915`), `CoreCommand::AttachEphemeralContainer` (`real.rs:3164-3167`).
   - **Engine:** `NodeDebugPodSpec`, `create_node_debug_pod`, `delete_node_debug_pod`, `attach_ephemeral_container` (`crates/clustivo-k8s/src/exec.rs:317-490`).
   - **GUI view/action:** `+ Node Debug` & `Debug Ephemeral` buttons (`views/terminal.rs:228-246,396-412`), `GuiAction::{OpenNodeDebugShell, AttachDebugContainer}` (`crates/clustivo-gui/src/host.rs:1629-1657,3260-3289`).
   - **Tests:** `crates/clustivo-k8s/src/exec.rs:495`, `crates/clustivo-gui/src/state.rs:7390-7435,7577`, `crates/clustivo-core/tests/real_backend_e2e.rs`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-core/src/real.rs:1693-1755`):** **Critical live-cluster bug.** Immediately after `create_node_debug_pod`, `RealCoreBackend` calls `exec_pod` with **zero readiness wait** for the Pod to schedule, pull `nicolaka/netshoot:latest`, and reach `Running` phase! On real clusters this fails immediately with HTTP 400 (`container not found`), deletes the pod, and errors out.
   - **BUG (`crates/clustivo-gui/src/host.rs:1638`):** `OpenNodeDebugShell` hardcodes `"nicolaka/netshoot:latest"` instead of reading `gui.widgets.debug_image_edit` (or allowing user-configured air-gapped registry image).
   - **GAP (`crates/clustivo-gui/src/host.rs:3260-3289`, `crates/clustivo-core/src/real_ops.rs`):** `AttachDebugContainer` patches `ephemeralContainers` with `command: ["/bin/sh"]` and emits `MutationCompleted`, but **never attaches or opens a terminal tab** to the newly attached ephemeral container (nor waits for it to start running).
   - **GAP (`crates/clustivo-k8s/src/exec.rs:342-375`):** `NodeDebugPodSpec::for_node` hardcodes `namespace: "kube-system"` (clusters with Pod Security Admission restricted policies or restricted RBAC on `kube-system` cannot override the debug namespace).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Poll/watch the newly created `NodeDebugPod` until `status.phase == "Running"` (with cancellation + 60s timeout + clear error on `ImagePullBackOff`) before opening `exec_pod`, and honor `debug_image_edit` / configurable namespace (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).
   - `[Medium - M]` After `AttachEphemeralContainer` succeeds, wait for the ephemeral container's `ephemeralContainerStatuses` to enter `running` and automatically open an interactive `PodAttach` terminal tab (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-08.5` — Per-Cluster Managed `kubectl` / `helm` Version Compatibility

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `AppConfig.kube_binary_overrides` persisted via `SaveConfig` (`crates/clustivo-types/src/config.rs`), honored by `helm_cli_for_cluster` & `handle_diff_local_manifests` (`crates/clustivo-core/src/real_ops.rs:781-785,2278-2288`).
   - **Engine:** `HelmCli::{check_helm_version_skew, check_kubectl_version_skew}` & `detect_version_skew` (`crates/clustivo-helm/src/cli.rs:634-662,1327-1445`).
   - **GUI view/action:** Settings `kubectl_path` / `helm_path` inputs (`crates/clustivo-gui/src/views/settings.rs:1128-1165`), `GuiAction::SaveKubeBinaryOverrides` (`crates/clustivo-gui/src/host.rs:4480-4505`).
   - **Tests:** `crates/clustivo-helm/tests/helm_tests.rs:834-860,1419-1430`, `crates/clustivo-core/tests/safety_and_mock.rs:4651-4800` (`COV-14`).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-core/src/`, `crates/clustivo-gui/src/`):** **Unwired production feature.** `check_kubectl_version_skew`, `check_helm_version_skew`, and `detect_version_skew` have **zero production callers** outside tests! The app never probes local `kubectl`/`helm` versions against the connected cluster API version and never displays any version-skew badge or warning in Settings, Pulse, or Terminal.
   - **GAP (`crates/clustivo-core/src/real.rs:1549-1600`):** Per-cluster `kubectl_path` / `helm_path` overrides saved in `kube_binary_overrides` are **not** prepended to `PATH` (or aliased) inside `LocalContextShell` (`F-08.3`), so typing `kubectl` in the local shell ignores the configured override!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add `CoreCommand::CheckCliVersionSkew { cluster_id }` / `CoreEvent::CliVersionSkewReady` invoking `check_kubectl_version_skew` + `check_helm_version_skew` (honoring `kube_binary_overrides`) and render skew badges in Settings & Terminal status bar (`clustivo-types`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Prepend the parent directories of configured `kubectl_path` / `helm_path` overrides onto `PATH` in `LocalPtyConfig` (`clustivo-core`).

---

## Pillar 9: Resilient Port-Forward Manager (`F-09.1`–`F-09.3`)

### `F-09.1` — Unified Port-Forward Manager (`:pf`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::{StartPortForward, StopPortForward, SavePortForwardPreset, LoadSavedPortForwards}` (`crates/clustivo-core/src/real.rs:2660-2795,3182-3188`).
   - **Engine:** `PortForwardManager` (`crates/clustivo-k8s/src/portforward.rs:64-275`, loopback safety guard, atomic stats, clean shutdown guard).
   - **GUI view/action:** `views/port_forward.rs:27-385`, bottom status bar PF count chip (`crates/clustivo-gui/src/shell.rs:2345`), `GuiAction::{StartQuickPortForward, StopPortForward, SavePortForwardPreset, LaunchSavedPortForward, OpenPortForwardBrowser, CopyPortForwardUrl}` (`crates/clustivo-gui/src/host.rs:1740-1840,2445`).
   - **Tests:** `crates/clustivo-k8s/src/portforward.rs:688-770`, `crates/clustivo-core/tests/concurrency_regressions.rs:834`, `crates/clustivo-core/tests/live_k3d_e2e.rs:1148-1205`, `crates/clustivo-gui/tests/round4_state_cli.rs:1415`.
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/views/port_forward.rs:265-375`):** Active forward cards have `Open in Browser`, `Copy`, `Save Preset`, `Benchmark`, and `Stop`, but **no 1-click `Restart` button** (`F-09.1` specifies *"Stop/Restart"*).
   - **GAP (`crates/clustivo-gui/src/views/port_forward.rs:88`, `crates/clustivo-gui/src/host.rs:1812`):** Quick Create hardcodes `127.0.0.1:` with no toggle for `[::1]` IPv6 loopback binding (even though `portforward.rs` and `format_port_forward_url` support `[::1]`).
   - **GAP (`crates/clustivo-gui/src/views/port_forward.rs:110-143`):** Saved SQLite presets strip lets users launch saved presets, but provides **no Delete Preset** button.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add a 1-click `Restart` button on each forward row (re-issuing `StartPortForward` with the same `PortForwardSpec`, leveraging `PortForwardManager`'s fixed-port stop-and-rebind guarantee), a `127.0.0.1` / `[::1]` toggle chip, and a `×` delete button on saved presets (`clustivo-gui`, `clustivo-core`).
   - `[Quick Win - S]` Auto-detect container/service ports from the selected Pod/Service spec when pressing `f` (`StartPortForwardForKey`) and present a port chooser popover if multiple ports exist (`clustivo-gui`).

---

### `F-09.2` — Service Resolution & Auto-Reconnecting Forwards

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::StartPortForward` (`crates/clustivo-core/src/real.rs:2660-2758`).
   - **Engine:** `resolve_target_pod` (`EndpointSlice` -> selector fallback) & reactive rebind in `run_accept_loop` (`crates/clustivo-k8s/src/portforward.rs:340-390,575-670`).
   - **GUI view/action:** `views/port_forward.rs:265-375` (displays `PortForwardState::Rebinding`), `host.rs:1747,1815` (populates `friendly_alias`).
   - **Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:1738-1810` (`COV-15` Service rebind `web-0 -> web-1` keeping same local port).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/port_forward.rs:281-345`):** `status.spec.friendly_alias` (`http://<name>.localhost:<port>`) is **never rendered, opened, or copied** on active port-forward cards — `format_port_forward_url` always uses `status.spec.local_host` (`127.0.0.1`), ignoring `friendly_alias` completely!
   - **BUG (`crates/clustivo-k8s/src/portforward.rs:647-668`):** In the Service selector fallback path (when `EndpointSlice` list is empty or forbidden), `pod_list.items.into_iter().next()` picks the first Pod **without checking `Ready` condition or `deletion_timestamp.is_none()`**, AND returns `target_port_num.unwrap_or(*service_port)` **ignoring `target_port_name`** (failing when a Service targets a named container port like `targetPort: http`).
   - **GAP (`crates/clustivo-k8s/src/portforward.rs:344-380`):** Auto-reconnect only triggers reactively when a **new** incoming TCP connection fails `pods_api.portforward` — there is no background `EndpointSlice` watch to proactively rebind and update the UI badge when a Pod rolls over while idle.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Filter selector-fallback pods to `Running && Ready && deletion_timestamp.is_none()` and resolve named `target_port_name` against `pod.spec.containers[*].ports[*]` (`clustivo-k8s`).
   - `[Quick Win - S]` Render and open `http://<friendly_alias>.localhost:<port>` (RFC 6761 `.localhost` loopback) when `friendly_alias` is set, with fallback copy for `127.0.0.1:<port>` (`clustivo-gui`).
   - `[Medium - M]` Add a lightweight per-Service `EndpointSlice` watcher inside `run_accept_loop` to update `target_state` proactively before the next client connection hits a stale pod (`clustivo-k8s`).

---

### `F-09.3` — Built-In HTTP Latency/RPS Burst Benchmark (`Ctrl+b`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::RunHttpBenchmark` (`crates/clustivo-core/src/real.rs:3189-3191`), `handle_run_http_benchmark` (`crates/clustivo-core/src/real_ops.rs`).
   - **Engine:** `run_http_benchmark_for_endpoint`, `compute_percentile`, `build_latency_histogram`, loopback SSRF verification (`crates/clustivo-k8s/src/benchmark.rs:1-460`).
   - **GUI view/action:** Benchmark params & results card (`views/port_forward.rs:147-248,348-360`), `GuiAction::RunPortForwardBenchmark` (`crates/clustivo-gui/src/host.rs:3350-3385`), `Ctrl+B` shortcut (`crates/clustivo-gui/src/host.rs:6164-6173`).
   - **Tests:** `crates/clustivo-k8s/src/benchmark.rs:462-751` (percentiles, histogram, loopback SSRF, header/path validation, drop cancellation), `crates/clustivo-k8s/tests/fakekube_integration.rs:1614`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/port_forward.rs:147-200`):** `HttpBenchmarkResult.histogram_buckets` (8 latency buckets computed by `build_latency_histogram`) is **never rendered** in the GUI results card! (`F-09.3` specifically mandates *"p50/p95/p99 latency histograms"*.)
   - **GAP (`crates/clustivo-gui/src/views/port_forward.rs:210-248`):** Benchmark toolbar only exposes `path`, `N` (requests), and `C` (concurrency) — missing HTTP method selector (`GET`/`POST`/`HEAD`) and custom request headers input (both already supported by `HttpBenchmarkSpec` and `benchmark.rs`).
   - **GAP (`crates/clustivo-gui/src/host.rs:6164-6173`):** Pressing `Ctrl+B` when the Port-Forwards dock is open always benchmarks `port_forwards.keys().next()` (arbitrary first forward) rather than a user-selected forward, and collides with `mod+b` (toggle sidebar) on Linux/Windows whenever the PF dock is active.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Render `bench.histogram_buckets` as a `rune_kit::BarChart` inside `pf-benchmark-result-card` and add a method selector pill (`GET`/`HEAD`/`POST`) (`clustivo-gui`).
   - `[Quick Win - S]` Add an HTTP/1.1 `Connection: keep-alive` toggle in `benchmark.rs` so operators can benchmark both fresh-connection overhead and persistent keep-alive throughput (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).

---

## Pillar 10: Control Plane Health Strip, Cluster Pulse, Metrics (Prometheus/Mimir) & Capacity Matrix (`F-10.1`–`F-10.8`)

### `F-10.1` — Control Plane Health Strip

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::ProbeControlPlane` (`crates/clustivo-core/src/real.rs:2229-2240`).
   - **Engine:** `ControlPlaneProber::probe`, `parse_verbose_health_failures`, `probe_system_components`, `evaluate_component_pods` (`crates/clustivo-k8s/src/control_plane.rs:1-285`).
   - **GUI view/action:** Control Plane strip in `views/pulse.rs:58-151`, `GuiAction::RefreshActiveView` (`crates/clustivo-gui/src/host.rs:3478,5633`).
   - **Tests:** `crates/clustivo-k8s/src/control_plane.rs:287-345` (verbose HTTP 500 failure parsing + auxiliary etcd backup pod exclusion), `crates/clustivo-k8s/tests/fakekube_integration.rs:680-705`, `crates/clustivo-core/tests/live_k3d_e2e.rs:296-328`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-k8s/src/control_plane.rs:79-82,102-105`):** When `/livez?verbose` or `/readyz?verbose` returns HTTP `403 Forbidden` (missing non-resource URL RBAC) or `404`, `probe_health_endpoint` returns `(true, Vec::new())`, causing `views/pulse.rs:64-85` to display green **`/livez OK`** / **`/readyz OK`** instead of honest **`Not visible`**!
   - **BUG (`crates/clustivo-gui/src/views/pulse.rs:117-125`):** The strip header unconditionally prints `tr(lang, "cluster.not_visible")` on the right side even when all 5 control plane components are `Healthy` and visible.
   - **GAP (`crates/clustivo-gui/src/views/pulse.rs:86-102`):** `ControlPlaneComponent.detail` (`"2/2 pods ready"`, `"kube-system pods not visible (RBAC 403)"`, `"managed control plane"`) is never rendered or exposed as a hover tooltip.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Change `livez_ok`/`readyz_ok` to `Option<bool>` (or `ControlPlaneProbeState::{Ok, Failing, NotVisible}`) so `403`/`404` renders neutral `Not visible` rather than false-green `OK`, and show `comp.detail` on hover (`clustivo-types`, `clustivo-k8s`, `clustivo-gui`).
   - `[Quick Win - S]` Only show the `cluster.not_visible` explanatory note when at least one component has `ControlPlaneComponentStatus::NotVisible` (`clustivo-gui`).

---

### `F-10.2` — Triage-First Cluster Pulse (`:pulse`) & Partial-RBAC Tiles

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::{ProbeControlPlane, PollMetrics, ComputeCapacityMatrix, RunSanitizer}` (`crates/clustivo-core/src/real.rs`).
   - **Engine:** `GuiState` cluster snapshot aggregation in `views/pulse.rs:153-650`.
   - **GUI view/action:** `views/pulse.rs:1-935`, `:pulse` k9s command (`crates/clustivo-gui/src/state.rs`).
   - **Tests:** `crates/clustivo-gui/tests/visual_layout_audit.rs:115` (`audit_shard_1_pulse_and_control_plane`).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/pulse.rs:300-346`):** **Severe chart scaling bug.** The CPU & Memory Utilization Trend `LineChart` computes percentages as `p.value / (raw_max * 1.35) * 100.0` (CPU) and `p.value / (raw_max * 1.25) * 100.0` (Memory) instead of dividing by cluster allocatable CPU/Memory! Any steady cluster load (whether 5% or 99%) always plots as a bogus `74%` CPU / `80%` Memory line.
   - **BUG (`crates/clustivo-gui/src/views/pulse.rs:237-240`):** `dra_slices` only queries `"resource.k8s.io/v1beta1/ResourceSlice"`, missing GA `"resource.k8s.io/v1/ResourceSlice"` on Kubernetes 1.34+ clusters.
   - **GAP (`crates/clustivo-gui/src/views/pulse.rs:153-286`):** Missing dedicated active triage counts for **`CrashLoop`**, **`OOMKilled`**, and **`Pending PVCs`** (`F-10.2` explicitly lists `NotReady Nodes`, `CrashLoop`, `OOMKilled`, `Pending PVCs`).
   - **GAP (`crates/clustivo-gui/src/views/pulse.rs:480-545`):** *Degraded Workloads Triage* only scans `/v1/Pod` (omitting degraded Deployments/StatefulSets/DaemonSets/Jobs) and does **not** sort `HealthLevel::Error` ahead of `Warning`/`Pending` (`F-10.2` requires *"failing first, then pending"*).
   - **GAP (`crates/clustivo-gui/src/views/pulse.rs:153-286`):** Tiles do **not** check `cs.rbac_summary` or per-kind `403` watch denials; on an RBAC-restricted cluster where `list nodes` or `list pods` is denied, Pulse misleadingly displays `0 / 0` and `"All observed pods are healthy."` instead of independent `"RBAC restricted"` tile badges.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Divide Pulse CPU/Memory trend series by cluster allocatable capacity (falling back to absolute millicores/GiB Y-axis when allocatable is unavailable) and count both `v1` and `v1beta1` `ResourceSlice` (`clustivo-gui`).
   - `[Quick Win - S]` Add clickable triage counters (`NotReady Nodes`, `CrashLoop`, `OOMKilled`, `Pending PVCs`) that jump straight to filtered tables, sort failing items before pending, and render per-tile `"RBAC denied"` states when `rbac_summary` flags missing list permissions (`clustivo-gui`).

---

### `F-10.3` — Unified Resource Capacity Matrix (`:cap` / `kube-capacity`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::ComputeCapacityMatrix` (`crates/clustivo-core/src/real.rs:2962-2980`).
   - **Engine:** `compute_capacity_matrix`, `compute_namespace_capacity` (`crates/clustivo-analysis/src/capacity.rs:1-450`).
   - **GUI view/action:** `views/capacity.rs:1-345` (`render`, `render_matrix`, `stacked_metric_bar`), `GuiAction::{RefreshCapacity, SetCapacityLevelFilter, ToggleCapacityCollapsed, ExportCapacity}` (`crates/clustivo-gui/src/host.rs:2127,2492-2535`).
   - **Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1343-1410`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:948`.
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/views/capacity.rs:288-330`):** `stacked_metric_bar` renders `act · req · lim` values, but does **not** display explicit **`% of Allocatable`** or **`Available Headroom`** (`allocatable - requests` / `allocatable - usage`) labels (`F-10.3` explicitly requires *"% of Allocatable, and Available Headroom"*).
   - **BUG (`crates/clustivo-gui/src/views/capacity.rs:163-173`):** `est_monthly_savings` uses hardcoded constants (`(waste_cpu_m / 100) * 3 + waste_mem_gb * 4`) instead of `gui.config.pricing` (`cpu_per_core_hour_usd`, `memory_per_gib_hour_usd`, `hours_per_month`), contradicting the Rightsizing tab's savings calculation!
   - **GAP (`crates/clustivo-gui/src/host.rs:2505-2526`):** CSV export writes raw bytes (`mem_req_b`) without `cpu_headroom_m`, `mem_headroom_b`, or `% of allocatable` columns.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Display `% of Alloc` and `Headroom` (`allocatable.saturating_sub(request)`) chips on Cluster/NodePool/Node rows and compute `est_monthly_savings` using `gui.config.pricing` (`clustivo-gui`).
   - `[Quick Win - S]` Add "Expand All / Collapse All" and sort-by-pressure (`CPU %`, `Mem %`, `Headroom`, `Waste`) controls in `views/capacity.rs` (`clustivo-gui`).

---

### `F-10.4` — Graceful Metrics Fallback Chain & Multi-Tenant Prometheus/Mimir

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::PollMetrics` (`crates/clustivo-core/src/real.rs:1922-1962,3002`), `CoreCommand::ConfigureExternalPrometheus` (`crates/clustivo-core/src/real_ops.rs:1375-1430`).
   - **Engine:** `MetricsClient::{poll_metrics_server, discover_prometheus_service, query_prometheus_instant, query_prometheus_range}`, `ExternalPrometheusClient`, `inject_cluster_label_into_promql` (`crates/clustivo-k8s/src/metrics.rs:120-800`).
   - **GUI view/action:** Settings Prometheus section (`crates/clustivo-gui/src/views/settings.rs:729-768`), `GuiAction::SaveExternalPrometheus` (`crates/clustivo-gui/src/host.rs:4269-4295`).
   - **Tests:** `crates/clustivo-k8s/tests/fakekube_integration.rs:636,1402-1505`, `crates/clustivo-core/tests/real_backend_e2e.rs`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-k8s/src/metrics.rs:235-248`, `crates/clustivo-types/src/config.rs:107-118`):** `discover_prometheus_service` hardcodes `scheme: "http"` and `path_prefix: String::new()` even when `override_cfg` is provided, and `PrometheusConfig` has no `scheme` or `path_prefix` fields — breaking HTTPS or sub-path in-cluster Prometheus deployments (`F-10.4` requires configurable scheme & path prefix).
   - **BUG (`crates/clustivo-core/src/real.rs:1922-1962`):** `handle_poll_metrics`:
     1. Never checks `session.external_prometheus()` when polling cluster metrics.
     2. Only queries CPU (never Memory!) on the in-cluster Prometheus fallback.
     3. Never emits a Requests/Limits fallback series when both `metrics.k8s.io` and Prometheus are absent.
     4. Never hydrates `NodeMetrics`/`PodMetrics` usage back onto `snapshot.resources_by_kind` (`ResourceRecord.cpu_usage_m`/`mem_usage_bytes` remain `None` in live tables & Capacity Matrix unless separately updated).
   - **BUG (`crates/clustivo-core/src/real_ops.rs:1405`):** `handle_configure_external_prometheus` passes `None` for `client_cert`, so mTLS (`PrometheusAuthKind::ClientCert`) cannot be configured through `RealCoreBackend` despite full support in `ExternalPrometheusClient`.
   - **GAP (`crates/clustivo-gui/src/views/settings.rs:729-768`):** Settings UI only exposes `Prometheus URL` and `X-Scope-OrgID` — missing UI fields for Auth Kind (`None`/`Bearer`/`Basic`/`ClientCert`), Username, Keychain Token/Password, `cluster_label` filter, `path_prefix`, `ca_cert_path`, and in-cluster Service override (`namespace`/`service`/`port`/`scheme`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Add `scheme` & `path_prefix` to `PrometheusConfig`, hydrate `PodMetrics`/`NodeMetrics` onto cached `ResourceRecord`s inside `handle_poll_metrics`, and query both CPU & Memory (checking `external_prometheus()` first, then in-cluster Prometheus, then Requests/Limits synthesis) (`clustivo-types`, `clustivo-k8s`, `clustivo-core`).
   - `[Medium - M]` Complete the Settings Prometheus workbench UI with Auth Kind selector, Keychain token/password input, mTLS cert/key path pickers, `cluster_label` filter, and in-cluster Service Proxy override fields (`clustivo-gui`, `clustivo-core`).

---

### `F-10.5` — Golden Signals Diagnostics, PSI Contention & Accessible Chart Tables

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `handle_fetch_kubelet_node_stats`, `handle_list_prometheus_alerts` (`crates/clustivo-core/src/real_ops.rs:1278-1374`).
   - **Engine:** `fetch_kubelet_node_stats`, `parse_kubelet_stats_summary` (root FS, PVC bytes/inodes, PSI CPU/Mem/IO), `query_cfs_throttling_and_oom`, `list_prometheus_alerts` (`crates/clustivo-k8s/src/metrics.rs:325-410,1440-1475,1900-2005`).
   - **GUI view/action:** `views/promql.rs:125-580` (Accessible Table toggle, Alerts tab, Kubelet/PSI/CFS tab), Pulse table toggle (`views/pulse.rs:369-410`), `GuiAction::{TogglePromQlChartTableView, TogglePulseChartTableView, RefreshPrometheusAlerts, FetchKubeletNodeStats}`.
   - **Tests:** `crates/clustivo-k8s/src/metrics.rs:2879` (`COV-16` PSI & error-vs-empty), `crates/clustivo-k8s/tests/f20_k8s_integration.rs:755-785`, `crates/clustivo-gui/tests/round5_feature_coverage.rs:1178` (`COV-16` GUI accessible table).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/promql.rs:483-501`):** When `cpu_cfs_throttled_percent`, `psi_cpu_some_avg10`, `psi_memory_some_avg10`, or `psi_io_some_avg10` is `None` (absent on non-PSI kernels or without Prometheus), the UI renders `CFS throttle 0.0%`, `PSI cpu 0.00`, `PSI mem 0.00`, `PSI io 0.00` instead of `N/A`, creating false confidence that contention is zero!
   - **GAP (`crates/clustivo-gui/src/views/promql.rs:545-575`):** Kubelet PVC volume rows render bytes (`used / capacity (%)`) but **omit inode usage** (`vol.inodes_used` / `vol.inodes_total`) even though `parse_kubelet_stats_summary` parses both.
   - **GAP (`crates/clustivo-core/src/real_ops.rs:1318,1340`, `crates/clustivo-gui/src/views/promql.rs`):** `oom_kills` series are queried and merged into `cs.metrics`, but **OOMKill Memory Wall correlation is never rendered** anywhere in `views/promql.rs` or `views/pulse.rs`.
   - **GAP (`crates/clustivo-core/src/real.rs:98`, `crates/clustivo-gui/src/views/promql.rs:226-330`):** `metrics_cache` is an unbounded per-cluster `BTreeMap` (not an **LRU 16-object history cache**), `LineChart` has **no interactive crosshair readout**, and the Kubelet node selector (`views/promql.rs:446`) caps at `nodes.iter().take(6)` with no search/picker.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Format `None` PSI/CFS fields as `N/A`, render PVC inode `%` chips alongside byte usage, and add an OOMKill Memory Wall card listing pods where `oom_kills > 0` (`clustivo-gui`).
   - `[Medium - M]` Add a per-object 16-entry `LruCache<ObjectKey, Vec<MetricsSeries>>` in `clustivo-core` for Inspector drawer Golden Signals history + hover crosshair readouts on `LineChart` (`clustivo-core`, `clustivo-gui`).

---

### `F-10.6` — Live Events Viewer (`:ev`) & Event Burst Histogram

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** Standard informer watch on `/v1/Event` + `BuildChangeTimeline` (`crates/clustivo-core/src/real.rs`).
   - **Engine:** `compute_event_burst_histogram` (`crates/clustivo-analysis/src/timeline.rs`).
   - **GUI view/action:** `:ev` k9s command (`crates/clustivo-gui/src/state.rs:3952`), Pulse Events card & burst histogram (`views/pulse.rs:550-650`), Inspector Events tab `render_events` (`views/inspector.rs:2694-2765`), `GuiAction::TogglePulseEventsWarningsOnly`.
   - **Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1516`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:240` (`DOM-08`), `crates/clustivo-gui/tests/round5_feature_coverage.rs:1233` (`COV-17`).
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/views/inspector.rs:2706-2711`):** Inspector's `render_events` matches events via loose substring `.contains(&key.name)` on `e.key.name` and `extra_columns`, instead of matching exact `involvedObject.uid` or `(involvedObject.kind, involvedObject.name)`. Inspecting Pod `api` falsely includes events for `api-gateway` and `api-worker`!
   - **BUG (`crates/clustivo-gui/src/views/pulse.rs:584-595`):** Pulse's Event Burst Histogram buckets `cs.timeline_entries` (which are only populated when `BuildChangeTimeline` runs, not live `/v1/Event` stream records!) and ignores `clustivo_analysis::compute_event_burst_histogram` (which handles `series.count` and spike detection).
   - **GAP (`crates/clustivo-gui/src/state.rs:3952`, `crates/clustivo-gui/src/views/table.rs`):** Navigating to `:ev` opens the generic resource table for `Event` **without** the Event Burst Histogram or the `Warnings Only` toggle pill (those only exist inside Pulse's 6-row preview card!).
   - **GAP (`crates/clustivo-gui/src/views/inspector.rs:2700-2712`):** Inspector's Events tab only reads cached `/v1/Event` records from `resources_by_kind` — if the user never visited `:ev` yet, no `/v1/Event` watch is running and the Inspector Events tab stays empty.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Mount the `compute_event_burst_histogram` bar chart and `Warnings Only` toggle at the top of `views/table.rs` whenever `active_kind.kind == "Event"` (`:ev`) (`clustivo-gui`).
   - `[Quick Win - S]` Match Inspector object Events strictly by `involvedObject.uid` / `(involvedObject.kind, involvedObject.name)` and trigger a scoped `/v1/Event` fetch when opening `InspectorTab::Events` (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`).

---

### `F-10.7` — Interactive PromQL Metrics Explorer & Saved Snippets (`promql.toml`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** `CoreCommand::RunPromQlQuery` (`crates/clustivo-core/src/real.rs:3321`, `crates/clustivo-core/src/real_ops.rs:1264-1276`).
   - **Engine:** `ExternalPrometheusClient::execute_query_spec` & `MetricsClient::{query_prometheus_instant, query_prometheus_range}` (`crates/clustivo-k8s/src/metrics.rs`); `load_promql_snippets_or_default` / `save_promql_snippets_atomic` (`crates/clustivo-platform/src/store.rs:1679-1740`, `paths.rs:153`).
   - **GUI view/action:** `views/promql.rs:90-345`, `GuiAction::{RunPromQlQuery, ApplyPromQlSnippet}` (`crates/clustivo-gui/src/host.rs:3482-3500,3820-3842`), `default_promql_snippets` (`crates/clustivo-gui/src/state.rs:2160`).
   - **Tests:** `crates/clustivo-core/tests/real_backend_e2e.rs:2423-2590` (`COV-18`), `crates/clustivo-gui/tests/round4_state_cli.rs:414`.
3. **Correctness & Edge-Case Audit:**
   - **BUG (`crates/clustivo-gui/src/state.rs:2160`, `crates/clustivo-core/src/real.rs`, `crates/clustivo-gui/src/views/promql.rs:154`):** **Unwired `promql.toml` persistence.** `gui.promql_snippets` is initialized exclusively from hardcoded `default_promql_snippets()`. There are **no `CoreCommand::LoadPromQlSnippets` / `SavePromQlSnippet` commands**, no Save/Edit/Delete snippet controls in `views/promql.rs`, and `promql.toml` on disk is never loaded at startup (only read/written during Workspace Preset export/import in `presets.rs:153`!).
   - **BUG (`crates/clustivo-gui/src/host.rs:3482-3500,3826-3840`):** Submitting a custom query (`RunPromQlQuery`) hardcodes `PromQlQueryKind::Instant`, while clicking a snippet (`ApplyPromQlSnippet`) hardcodes `PromQlQueryKind::Range` — there is **no Instant/Range toggle**, **no time-window picker (`15m`/`1h`/`6h`/`24h`)**, and **no step selector** in the GUI!
   - **BUG (`crates/clustivo-core/src/real_ops.rs:1271`):** `handle_run_promql_query` hardcodes `MetricUnit::Millicores` for every ad-hoc query, mislabeling ratios, bytes, percentages, and error rates.
   - **BUG (`crates/clustivo-gui/src/views/promql.rs:226-260`):** `LineChart` caps at 4 series (`take(4)`) and generates synthetic `-Nm` X-axis labels assuming 60s steps instead of formatting actual `MetricPoint.timestamp_epoch_ms`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Wire `CoreCommand::{LoadPromQlSnippets, SavePromQlSnippets}` backed by `load_promql_snippets_or_default` / `save_promql_snippets_atomic` (`promql.toml`) at startup and add a `+ Save Snippet` / `×` UI bar in `views/promql.rs` (`clustivo-types`, `clustivo-core`, `clustivo-gui`).
   - `[Quick Win - S]` Add `Instant | Range` toggle, window selector (`15m`, `1h`, `6h`, `24h`), step picker (`15s`, `60s`, `5m`), real `HH:MM` X-axis timestamps, and `MetricUnit::Raw` for ad-hoc queries (`clustivo-types`, `clustivo-core`, `clustivo-gui`).

---

### `F-10.8` — Synchronized Time-Cursor Correlation

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace (`file:line`):**
   - **Backend handler:** Pure GUI cross-view state synchronization via `GuiState.synced_time_cursor_ms`.
   - **Engine:** `parse_log_timestamp_epoch_ms` (`crates/clustivo-gui/src/state.rs`).
   - **GUI view/action:** Time-Cursor preset bar (`views/promql.rs:58-82`), Timeline cursor chip & click-to-pin (`views/timeline.rs:92-120,278`), Logs ±60s sync bar, row highlight & click-to-pin timestamp (`views/logs.rs:300-385,588-645`), `GuiAction::{SetSyncedTimeCursor, ToggleLogTimeCursorFilter}` (`crates/clustivo-gui/src/host.rs:3859-3862`).
   - **Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:1375-1435` (`COV-19` across PromQL, Timeline, and Logs).
3. **Correctness & Edge-Case Audit:**
   - **GAP (`crates/clustivo-gui/src/views/promql.rs:58-82,225-330`, `crates/clustivo-gui/src/views/pulse.rs:300-370`):** There is **no chart hovering or scrubbing** to set the time cursor — only 4 static preset buttons (`now`, `-5m`, `-15m`, `-1h`). Worse, pinning a timestamp does **not** render a vertical cursor line or highlight point on either the PromQL or Pulse `LineChart`!
   - **BUG (`crates/clustivo-gui/src/views/promql.rs:70`, `crates/clustivo-gui/src/views/timeline.rs:106`):** Displays raw epoch milliseconds (`Pinned @1740000000000`) instead of a human-readable `HH:MM:SS UTC` / local timestamp.
   - **BUG (`crates/clustivo-gui/src/views/logs.rs:297,300-315`):** Because `views/logs.rs` slices the last 250 lines *before* checking `near_cursor`, pinning a cursor `-15m` or `-1h` ago on an active pod highlights 0 lines even when matching log lines exist in the 5,000-line buffer.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - `[Quick Win - S]` Format `synced_time_cursor_ms` as human-readable `HH:MM:SS UTC` (`format_rfc3339_utc`) across PromQL/Timeline/Logs, add a draggable timeline scrubber slider (`-1h .. now`), and fix `views/logs.rs:297` pre-slice so ±60s correlation works across the full 5,000-line buffer (`clustivo-gui`).
   - `[Medium - M]` Add interactive hover/click cursor-index callbacks and a vertical cursor overlay line to `LineChart` so scrubbing a metric spike immediately highlights correlated events and logs (`clustivo-gui`).

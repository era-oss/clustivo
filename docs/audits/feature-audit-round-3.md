# Clustivo — Feature Completeness Audit (Round 3 of 3 — FINAL AUDIT)

> **Auditor:** Principal Architect (`@architect`)
> **Audit Date:** December 2026
> **Commit Audited:** `main` @ `2536bd5` (after Round 2 Closure: `c08c726` R2-0 → `b88b191` R2-W2 → `d53da96` R2-W3 → `5ee4d27` R2-D1 → `2536bd5` R2-D2)
> **Scope Audited:** ALL 6 research reports, ALL **114 features** (`F-01.1`–`F-17.7`) in [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md), ALL 9 crates under `crates/`, `.github/workflows/release.yml`, and `packaging/**`.
> **Audit Standard:** Skeptical end-to-end mechanical & line-by-line verification of all 126 `CoreCommand`s, 81 `CoreEvent`s, 293 `GuiAction`s, `SafetyGuard` synchronization, Keychain persistence, F-17 Broomie auto-updater parity, and `/grill-me` policy compliance.

---

## 1. Round 1 → Round 2 → Round 3 Progression Scorecard

### 1.1 Final Research → Spec Completeness Check (`docs/FEATURES.md`)

A final sweep across ALL 6 research reports—[research-oss-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-oss-tools.md) (§5.1–§5.10, §6), [research-commercial-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-commercial-tools.md) (§1–§4), [research-skopos-ide.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-skopos-ide.md) (§2–§3), [research-rust-k8s-crates.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-rust-k8s-crates.md), [tech-stack-reference.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/tech-stack-reference.md), and [research-broomie-updater.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-updater.md)—confirms **0 valuable local-first features remain omitted** from [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md).

- **`added_to_spec` (Round 3):** **0**
- **Final Master Feature Spec Total:** **114 features** (`F-01.1`–`F-17.7`)

### 1.2 Overall Feature Completeness Progression (Rounds 1 → 3)

| Metric | Round 1 (`bdb6bbd`, 106) | Round 2 (`453aba2`, 114) | Round 3 Final (`2536bd5`, 114) | Total Delta (R1 → R3) |
| :--- | :---: | :---: | :---: | :---: |
| **`IMPLEMENTED`** (full end-to-end) | 22 (20.8%) | 75 (65.8%) | **109 (95.6%)** | **+87 (+74.8 pp)** |
| **`PARTIAL`** (micro-bug or polish gap) | 50 (47.2%) | 35 (30.7%) | **5 (4.4%)** | **−45 (−42.8 pp)** |
| **`MISSING`** (unimplemented) | 34 (32.1%) | 4 (3.5%) | **0 (0.0%)** | **−34 (−32.1 pp)** |
| **Total Spec Features** | 106 | 114 | **114** | +8 (`F-17.1`–`F-17.7`, `F-05.8`) |

### 1.3 User `/grill-me` Policy & Invariant Compliance Audit

| Requirement | Status | Exact Verified Evidence |
| :--- | :---: | :--- |
| **Strict 9-Crate Acyclic DAG (`AGENTS.md`)** | **PASS** | `Cargo.toml`/`Cargo.lock` untouched across Round 2; `clustivo-analysis` remains 100% pure in-memory (zero `tokio`/fs/net/process); `clustivo-types` stays zero-runtime pure DTOs. |
| **`GPL-3.0-only` license everywhere** | **PASS** | Consistent across `LICENSE`, root `Cargo.toml`, `.github/workflows/release.yml`, `README.md`, `flake.nix`, `snapcraft.yaml`, and all `packaging/**` manifests. |
| **Canonical Repo Slug (`era-oss/clustivo`)** | **PASS** | Unified across `Cargo.toml`, `clustivo-types/src/update.rs`, `.github/workflows/release.yml`, and all `packaging/**` manifests. |
| **Auto-Prod Read-Only + Dev Writable defaults** | **PASS w/ 1 GUI bug** | `SafetyGuard::is_effective_read_only` & `apply_auto_prod_defaults` are 100% consistent across `clustivo-core` (zero stray `is_cluster_read_only()` calls left in `clustivo-core`); `AppConfig::default().global_read_only == false`. **Found 1 live GUI sync bug:** `host.rs:1788-1824` (`ToggleGlobalReadOnly`/`ToggleClusterReadOnly`) mutate `gui.config` without immediately dispatching `CoreCommand::SaveConfig` (see §4 #1). |
| **Adaptive Dark + EN w/ 1-click VI + Operator Persona defaults** | **PASS** | `crates/clustivo-types/src/config.rs`: `ThemeKind::Adaptive`, `Language::En`, `SidebarPersona::Operator`, **300 compile-time EN+VI `MsgKey` variants at 100% parity** (`crates/clustivo-i18n/src/tables.rs`), 1-click toolbar switcher (`shell.rs`). |
| **Lightweight WASM ABI/manifest loader (`F-15.4`)** | **PASS** | `clustivo-core/src/wasm_abi.rs` wired through `CoreCommand::ListWasmExtensions` in both `RealCoreBackend` & `MockCoreBackend` and rendered live in Settings → `Plugins & MCP` (`views/settings.rs:1150-1255`). |
| **Zero banned patterns (`todo!`, `unimplemented!`, non-test `.unwrap()`)** | **PASS** | Zero `todo!()` or `unimplemented!()` in non-test crate code; `unsafe` strictly confined to minimal OS syscall FFI (`libc::statfs`/`kill`, Win32 `OpenProcess`/`WaitForSingleObject`/`TerminateProcess`) inside `clustivo-platform/src/updater/{origin,trampoline}.rs` with `configure_detached` setting `CREATE_NO_WINDOW`. |

---

## 2. Mechanical Cross-Check: Commands, Events, Actions & Handlers

| Mechanical Check | Round 2 (`453aba2`) | Round 3 (`2536bd5`) | Result |
| :--- | :---: | :---: | :---: |
| **`CoreCommand` handled in `RealCoreBackend`** | 116 / 116 (100%) | **126 / 126 (100%)** | **PASS** |
| **`CoreCommand` handled in `MockCoreBackend`** | 116 / 116 (100%) | **126 / 126 (100%)** | **PASS** |
| **`CoreCommand` dispatched in interactive non-test `clustivo-gui`** | 109 / 116 (7 missing) | **126 / 126 (100%)** | **PASS (0 un-dispatched!)** |
| **`CoreEvent` handled in `clustivo-gui/src/state.rs`** | 73 / 73 (100%) | **81 / 81 (100%)** | **PASS (0 unhandled!)** |
| **`GuiAction` handled in `clustivo-gui/src/host.rs`** | 255 / 255 (100%) | **293 / 293 (100%)** | **PASS** |
| **`GuiAction` emitted in non-test GUI (`views`/`shell`/`state`/`host`)** | 243 / 255 (12 un-emitted) | **292 / 293 (99.7%)** | **1 dead cleanup variant:** `GuiAction::HelmListRepos` (`state.rs:1261`, `host.rs:3014`) — `CoreCommand::HelmListRepos` IS auto-dispatched on `SetHelmSubTab(Catalog)` (`host.rs:1504`), just add a `"Refresh Repos"` button in `views/helm.rs` or prune the variant. |
| **Hollow / toast-only UI handlers in `host.rs`** | 6 bugs | **0** | **PASS** *(all 6 fixed; note 1 silent-discard keychain bug in `AddNetworkProxyProfile` tracked under §4 #3)* |

---

## 3. Verification of All 4 Formerly `MISSING` & 35 Formerly `PARTIAL` Features

### 3.1 All 4 Formerly `MISSING` Features — NOW 100% `IMPLEMENTED`

| ID | Feature | Round 3 Status | Verified End-to-End Implementation Evidence |
| :--- | :--- | :---: | :--- |
| `F-05.6` | **Ecosystem Operator Micro-Views (Auto-Activated)** | **`IMPLEMENTED`** | `crates/clustivo-analysis/src/operators.rs` (1,130 LOC covering all 8 operators: `cert-manager`, `KEDA`, `Karpenter`, `CNPG`, `ESO`, `KubeVirt`, `OLM`, `Prometheus Operator`), wired via `CoreCommand::InspectOperators` in `real.rs:2610`/`mock.rs:3115`, rendered in `views/table.rs:1475-1663` (`render_operators_microview_strip` w/ status pills, tailored columns, Inspect, & SafetyGuard-gated KubeVirt start/stop/restart actions via `host.rs:4554`). |
| `F-05.8` | **Admission Webhooks & `ValidatingAdmissionPolicy` Inspector** | **`IMPLEMENTED`** | `crates/clustivo-k8s/src/webhooks.rs` (`fetch_admission_webhooks` w/ VAP `v1`→`v1beta1` & graceful `403`/`404`) + `crates/clustivo-analysis/src/webhooks.rs` (637 LOC flagging `failurePolicy: Fail` + 0-endpoint/missing Services, wildcard `*/*`, `kube-system` exclusion, `timeoutSeconds > 10s`) + `CoreCommand::InspectWebhooks` (`real.rs:2607`/`mock.rs:3112`) + `views/table.rs:1355-1470` (`render_webhooks_audit_strip`). |
| `F-06.9` | **Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff** | **`IMPLEMENTED`** | `crates/clustivo-helm/src/local_drift.rs` (703 LOC safe `command_no_window` Helm/Kustomize/plain-YAML renderer, volatile-field normalization, `similar` diff, symlink-escape defense) + `CoreCommand::DiffLocalManifests` + `views/inspector.rs` (`InspectorTab::Form` Deployment/Service/Ingress/ConfigMap bidirectional sync & `DiffSubMode::LocalDrift` at `inspector.rs:2012-2110`). |
| `F-17.5` | **macOS Code-Signing Anti-Downgrade & TCC Preservation** | **`IMPLEMENTED`** | `crates/clustivo-platform/src/updater/macos_signing.rs` (1,018 LOC: `codesign -dv --verbose=4` & `-d -r-` parsing, fail-closed Apple Developer ID anti-downgrade guard, local persistent cert inside-out re-sign & verify, `xattr -dr com.apple.quarantine`, `lsregister -f`, cross-OS injectable `MacosSigningOps`) wired into `trampoline.rs:970-1015` AND `clustivo-core/src/updater.rs:947-1098` surfacing `signing_warning` into `UpdateStatusSnapshot` & `views/settings.rs:1340-1356`. |

### 3.2 All 30 Newly Closed Round 2 `PARTIAL` Features — NOW `IMPLEMENTED`

Verified directly in code and tests across `crates/**`:

- **Navigation, Tables & Workloads (5):** `F-02.4` (atomic `SaveKeymaps`/`LoadKeymaps` persistence in `host.rs:242,3780-3815`), `F-03.1` (`UnwatchResourceKind` dispatched on cluster/kind/k9s switch at `host.rs:497,551,636` & `state.rs:3062-3135`), `F-03.5` (`AutoFitTableColumns`/`ResetTableColumnWidths` persisted via `SaveUiWorkspaceState` at `host.rs:4583-4643`), `F-04.6` (Node Taint & Label editor dispatching `PatchNodeTaintsLabels` via `SafetyGuard` at `views/inspector.rs:3250` & `host.rs:4431-4499`), `F-05.4` (auto-`InspectTlsCerts` on Secret open / Security view + manual button at `views/inspector.rs:512` & `host.rs:299,744,811,2417`).
- **Inspector, YAML & Diff (4):** `F-06.1` (click-outside drawer close + Pin toggle in `shell.rs:146`/`inspector.rs:79` + remembered `Collapsible` cards at `inspector.rs:720`), `F-06.3` (clickable YAML cross-resource jump links at `inspector.rs:1414` + >50k-char debounced `WAKE_YAML_VALIDATE`), `F-06.4` (3-way 409 conflict merge diff `(base, user_edited, latest_live)` with Use Mine / Use Live / Dismiss at `inspector.rs:1935` & `state.rs:4348`), `F-06.10` (`ExportFormat::NeatYaml` via `strip_neat_gitops_yaml` preserving headless `clusterIP: None`).
- **Logs, Terminal & Observability (5):** `F-07.1` (`StopLogStream` dispatched on Stop/pause/close/target switch at `host.rs:966,992,1041,4147`), `F-08.1` & `F-08.4` (`×` tab close button in `views/terminal.rs:155` dispatching `CoreCommand::CloseTerminal` so ephemeral `NodeDebugShell` pods are cleaned up cleanly), `F-10.5` (`real_ops.rs:1247-1275` calls `query_cfs_throttling_and_oom` + external PromQL CFS/OOM queries feeding `KubeletNodeStats.cpu_cfs_throttled_percent` rendered in `views/promql.rs:441`), `F-10.8` (`gui.synced_time_cursor_ms` wired in `views/logs.rs:274-354` with ±60s highlight, filter toggle, and click-timestamp pinning).
- **Topology & Time-Machine (4):** `F-11.2` (`.on_hover_change` path dimming + double-click/`Enter` `OpenTopologyNodeInNewTab` in `views/topology.rs:398,581` & `host.rs:3318-3354`), `F-11.4` (`export_topology_png` writes real RGBA PNG `\x89PNG\r\n\x1a\n` + `SVG (Print)` vector export at `host.rs:3356-3405` & `state_models.rs:571`), `F-11.9` (`ListConfigSnapshots` auto-dispatched on Snapshots tab & Refresh in `views/timeline.rs:69` & `host.rs:3570`), `F-11.10` (`ToggleTopologyTrafficOverlay` dispatches `FetchTrafficOverlay` → `promql_hubble_istio_edges` & renders real edge RPS/error badges via `match_traffic_edge`).
- **Helm, Security, Ecosystem & Presets (6):** `F-12.2` & `F-12.5` (`HelmInstall` & `HelmUpgrade` buttons gated by `SafetyGuard` confirmation modal feeding `values.schema.json` form `values_yaml` + auto-`HelmListRepos` on Catalog tab), `F-13.1` (`Export JSON` & `Export SARIF` buttons in `views/sanitizer.rs:41,51`), `F-13.6` (dedicated `Run Local Trivy CLI Scan` button + image target input in `views/security.rs` dispatching real `CoreCommand::RunTrivyScan` at `host.rs:2975`), `F-15.2` (inline `"Ask AI"` button in YAML editor at `views/inspector.rs:1275` + per-agent remembered model picker `ai_agent_models` in `views/ai_panel.rs:254`), `F-15.4` (`ListWasmExtensions` wired end-to-end into Settings `Plugins & MCP`), `F-16.4` (`Import Preset` path/TOML input & button at `views/settings.rs:1027` & `host.rs:3899`).
- **Auto-Updater `F-17` Broomie Parity (6):** `F-17.1` (`InstallOrigin` badge in `views/settings.rs:1303`), `F-17.2` (12-hour `WAKE_UPDATE_CHECK` timer at `host.rs:48,5305,5473` + last/next cooldown chips in `views/settings.rs:1330`), `F-17.3` (`DEFAULT_RELEASE_MINISIGN_PUBKEY` fallback slot + `resolve_release_minisign_pubkey_str` in `crypto.rs:39-66` ready for `v0.1.0` signing keypin), `F-17.4` (`quitting_for_update` reset on `UpdateState::Error`/`Unavailable`/`Idle` & `CoreEvent::Error` at `state.rs:4260,4344`), `F-17.6` (`CancelUpdate` button, `update_modal_pending` deferral, 2-step active-session restart confirmation gate, `Open Update Modal` button in Settings), `F-17.7` (`release.yml` signed builds, `SHA256SUMS.minisig`, CycloneDX SBOM, WinGet + committed Homebrew/Scoop manifests).

---

## 4. Remaining `PARTIAL` Micro-Gaps & Bugs (5 / 114 Features + 1 Dead `GuiAction`)

Skeptical line-by-line inspection caught **3 real live wiring bugs** and **2 minor polish items** (+ **1 dead `GuiAction`**). None are `MISSING` features; all 5 have working underlying engines and can be closed cleanly in a single fast pass before Stage B!

| # | Feature | Severity | Exact Location (`file:line`) | Exact Micro-Gap / Bug Found |
| :-: | :---: | :---: | :--- | :--- |
| 1 | **`F-01.7`** | **High (Bug)** | `crates/clustivo-gui/src/host.rs:1788-1824` | **`ToggleGlobalReadOnly` & `ToggleClusterReadOnly` do NOT dispatch `CoreCommand::SaveConfig`!** Toggling the live topbar/Catalog Read-Only padlock (`shell.rs:1195`, `catalog.rs:331`) mutates `gui.config` locally and sets `settings_dirty = true`, leaving `RealCoreBackend`/`MockCoreBackend` evaluating `SafetyGuard` against the **stale previous `AppConfig`** until the user separately visits Settings and clicks Save! |
| 2 | **`F-01.9`** | **High (Bug)** | `crates/clustivo-gui/src/host.rs:3704-3711` | **Proxy password is silently discarded instead of stored in OS Keychain!** `GuiAction::AddNetworkProxyProfile` sets `keychain_secret_ref = Some(format!("clustivo:proxy:{id}"))` and zeroizes `settings_proxy_password_edit.text` without ever dispatching a `CoreCommand` to write the secret into `KeychainBackend`. When `real.rs:750` later calls `self.keychain.get_secret(...)`, the entry does not exist! (Compare `ConfigureExternalPrometheus` at `real_ops.rs:1325`, which persists `auth_secret` via `KeychainBackend::set_secret`.) |
| 3 | **`F-01.8`** | **Medium (Wiring)** | `crates/clustivo-core/src/real.rs:1349`, `crates/clustivo-types/src/config.rs`, `crates/clustivo-gui/src/views/settings.rs` | `clustivo-k8s` implements `wait_for_interactive_exec_plugin` (15-min ceiling + live `DeviceCodeHint` streaming + `CancellationToken` at `kubeconfig.rs:554`) and `ClusterPool::set_cluster_ca_bundle_path` (`pool.rs:310`), **but neither is wired into `clustivo-core` or `clustivo-gui`**: `CoreCommand::ReauthCluster` (`real.rs:1349`) only calls `handle_connect_cluster` instead of streaming live device-code hints via `reauth_cluster_interactive`, and `ClusterUserSettings` lacks an optional `ca_bundle_path` field wired to `pool.set_cluster_ca_bundle_path` + Settings Network UI. |
| 4 | **`F-04.4`** | **Low (UI Polish)** | `crates/clustivo-gui/src/views/promql.rs:430-465` | `real_ops.rs:1279-1297` already queries `dcgm-exporter` GPU utilization & framebuffer used/free and merges `dcgm_gpu_utilization_percent` / `dcgm_gpu_fb_used_bytes` / `dcgm_gpu_fb_free_bytes` into `CoreEvent::MetricsUpdated`, and Pulse/Capacity show GPU counts — **but `views/promql.rs` Kubelet Node Stats cards do not yet render the live DCGM GPU util % / VRAM chip/bar** from `cs.metrics`! |
| 5 | **`F-02.6`** | **Low (Polish)** | `crates/clustivo-gui/src/host.rs:156`, `views/shell.rs` | Per-cluster workspace state (tabs, filter query, column widths) IS persisted in SQLite `kv_state` (`host.rs:317,526,4649`, 10 call sites). Only secondary OS window tab tear-out (popping a cluster workspace tab into an independent OS window beyond the Tray `OverlayHandle`) remains unimplemented. *(Acceptable to defer or add via Rune multi-window API when needed.)* |
| — | *(Cleanup)* | **Low (Dead Enum)** | `crates/clustivo-gui/src/state.rs:1261`, `host.rs:3014`, `views/helm.rs` | `GuiAction::HelmListRepos` is handled in `host.rs:3014` but never emitted by a UI button (`CoreCommand::HelmListRepos` is dispatched directly on `SetHelmSubTab(Catalog)` at `host.rs:1504`). Add a `"Refresh Repos"` button in `views/helm.rs` Catalog toolbar emitting `GuiAction::HelmListRepos` so un-emitted `GuiAction`s drop to **0 / 293**! |

*(Release-Ops Note — NOT a code gap: `F-17.3` `DEFAULT_RELEASE_MINISIGN_PUBKEY` at `crates/clustivo-platform/src/updater/crypto.rs:39` is intentionally `None` until the canonical `v0.1.0` Minisign keypair is provisioned; CI already injects `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` in `.github/workflows/release.yml`.)*

---

## 5. Single-Pass Micro-Cleanup Plan (`R3-Polish`) → Stage B Entry

Before starting **Stage B (5 Rounds of Code Review + Full Test Coverage)**, a single crisp cleanup pass (**Track `R3-Polish`**, sole writer or 2 fast sequential steps, zero `Cargo.toml` changes) closes **#1, #2, #3, #4, and the dead `GuiAction`** to bring Clustivo to **113 / 114 (`99.1%`) `IMPLEMENTED` / 0 `MISSING` / 0 live wiring bugs / 0 un-dispatched `CoreCommand`s / 0 un-emitted `GuiAction`s**:

1. **Contracts (`crates/clustivo-types`):**
   - Add `CoreCommand::StoreNetworkProfileSecret { secret_ref: String, secret: String }` (or embed `auth_secret: Option<String>` in a `SaveNetworkProfile` command — strictly zeroized on drop, never written to TOML).
   - Add `#[serde(default)] pub ca_bundle_path: Option<String>` to `ClusterUserSettings` (`crates/clustivo-types/src/config.rs`).
2. **Core (`crates/clustivo-core`):**
   - Handle `StoreNetworkProfileSecret` in `RealCoreBackend` (`self.keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &secret_ref, &secret)`) & `MockCoreBackend` (with unit/E2E test verifying `resolve_network_profile_and_secret` retrieves it!).
   - In `RealCoreBackend::handle_connect_cluster` & `handle_save_config`, forward `ClusterUserSettings.ca_bundle_path` into `self.pool.set_cluster_ca_bundle_path(...)`.
   - In `RealCoreBackend` (`CoreCommand::ReauthCluster`), call `self.pool.reauth_cluster_interactive` / `wait_for_interactive_exec_plugin` streaming live `DeviceCodeHint` updates via `CoreEvent::ClusterStateChanged(ClusterConnectionState::SignInNeeded(...))` before reconnecting!
3. **GUI (`crates/clustivo-gui`):**
   - **`host.rs:1788-1824` (`F-01.7`):** Dispatch `CoreCommand::SaveConfig(gui.config.clone())` immediately inside `GuiAction::ToggleGlobalReadOnly` and `GuiAction::ToggleClusterReadOnly` (and add unit test asserting `SaveConfig` is emitted!).
   - **`host.rs:3704-3725` (`F-01.9`):** When `has_password`, take the password into `CoreCommand::StoreNetworkProfileSecret { secret_ref, secret }` BEFORE zeroizing the text edit buffer, and also dispatch `SaveConfig` or keep Save flow consistent.
   - **`views/settings.rs` (`F-01.8`):** Add per-cluster Custom CA Bundle Path input in Settings → Network Profiles & Cluster Overrides.
   - **`views/promql.rs:430-465` (`F-04.4`):** Read latest `dcgm_gpu_utilization_percent` & `dcgm_gpu_fb_used_bytes`/`dcgm_gpu_fb_free_bytes` from `cs.metrics` for the matching node and display a GPU utilization + VRAM chip/bar when present.
   - **`views/helm.rs` (Cleanup):** Add `"Refresh Repos"` button in Repo Browser emitting `GuiAction::HelmListRepos` (0 un-emitted `GuiAction`s!).

---

## 6. Stage A Final Verdict

- **Feature Spec Completeness:** **114 / 114** features finalized (`added_to_spec: 0` in Round 3; every local-first OSS, commercial, SkoposIDE, and Broomie auto-updater feature captured).
- **Implementation Completeness:** **109 `IMPLEMENTED` (95.6%) · 5 `PARTIAL` (4.4%) · 0 `MISSING` (0.0%)**.
- **Mechanical Wiring:** **126 / 126 `CoreCommand`s** (100% live-dispatched), **81 / 81 `CoreEvent`s** (100% handled), **292 / 293 `GuiAction`s** emitted, **300 / 300 EN+VI i18n keys** at 100% parity, **0 hollow/toast-only UI handlers**.
- **Recommendation:** Run the tiny single-pass **`R3-Polish`** cleanup (§5 — fixes the 2 high-value wiring bugs `F-01.7` RO toggle `SaveConfig` sync and `F-01.9` proxy keychain persistence, plus wires `F-01.8` interactive re-auth/`ca_bundle_path`, `F-04.4` DCGM node GPU chip, and `GuiAction::HelmListRepos` button), and then enter **Stage B (5 Rounds of Code Review + Full Test Coverage)** immediately!

# Clustivo — Feature Completeness Audit (Round 2 of 3)

> **Auditor:** Principal Architect (`@architect`)
> **Audit Date:** December 2026
> **Commit Audited:** `main` @ `453aba2` (after Round 1 Waves 1–4 + F-17 Auto-Updater)
> **Scope Audited:** ALL 6 research reports (including [research-broomie-updater.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-updater.md)), ALL **114 features** (`F-01.1`–`F-17.7`) in [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md), ALL 9 crates under `crates/`, `.github/workflows/release.yml`, and `packaging/**`.
> **Audit Standard:** Skeptical end-to-end verification — mechanical cross-check of all 116 `CoreCommand`s, 73 `CoreEvent`s, 255 `GuiAction`s, `SafetyGuard` invariants, F-17 updater choreography, and `/grill-me` user defaults.

---

## 1. Round 1 → Round 2 Progression Scorecard

### 1.1 Research → Spec Re-Check Additions (`docs/FEATURES.md`)

Re-auditing all 6 research documents against `docs/FEATURES.md` (113 features entering Round 2) uncovered **1 net-new feature** and **2 specification tightenings**, applied cleanly to [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) (total now **114 features**):

- **Added `F-05.8` (M2, P1): Admission Webhooks & ValidatingAdmissionPolicy Inspector** — Dedicated inspector for `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, and `ValidatingAdmissionPolicy`, flagging `failurePolicy: Fail` webhooks backed by missing or 0-ready-endpoint Services that risk bricking cluster-wide API writes (from `research-oss-tools.md` §2.12 Rancher & Popeye hygiene).
- **Refined `F-06.10`:** Explicitly specified **Clean GitOps-Ready `Neat` Manifest Export** (stripping `status`, `uid`, `resourceVersion`, `generation`, `creationTimestamp`, `managedFields`, and ephemeral `clusterIP`).
- **Refined `F-17.2`:** Explicitly specified the **periodic 12-hour `WAKE_UPDATE_CHECK` timer** while Clustivo stays open across days (not only at initial boot).

### 1.2 Overall Feature Completeness Progression

| Metric | Round 1 Baseline (`bdb6bbd`, 106 features) | Round 2 Current (`453aba2`, 114 features) | Delta |
| :--- | :---: | :---: | :---: |
| **`IMPLEMENTED`** (full end-to-end) | 22 (20.8%) | **75 (65.8%)** | **+53 (+45.0 pp)** |
| **`PARTIAL`** (backend or UI gap/bug) | 50 (47.2%) | **35 (30.7%)** | **−15 (−16.5 pp)** |
| **`MISSING`** (unimplemented) | 34 (32.1%) | **4 (3.5%)** | **−30 (−28.6 pp)** |
| **Total Spec Features** | 106 | **114** | +8 (`F-17.1`–`F-17.7` + `F-05.8`) |

### 1.3 User `/grill-me` Policy Compliance Audit

| Requirement | Status | Evidence |
| :--- | :---: | :--- |
| **`GPL-3.0-only` license everywhere** | **PASS** | Verified across `LICENSE`, root `Cargo.toml:19`, `.github/workflows/release.yml:979`, `README.md:136`, `flake.nix:40`, `snapcraft.yaml:14`, `packaging/linux/dev.clustivo.app.metainfo.xml:7`, `packaging/linux/flatpak/dev.clustivo.app.yml:1`, `packaging/macos/Info.plist:34`, `packaging/macos/Casks/clustivo.rb:1`, `packaging/windows/winget/*.yaml:10`, `packaging/windows/scoop/clustivo.json:5`. Zero stray `Apache-2.0` refs outside `deny.toml`. |
| **Canonical Repo Slug (`era-oss/clustivo`)** | **PASS** | Unified across `Cargo.toml:20`, `clustivo-types/src/update.rs`, `release.yml`, and every `packaging/**` manifest. |
| **Auto-Prod Read-Only + Dev Writable defaults** | **PASS (minor bug)** | `SafetyGuard::apply_auto_prod_defaults` (`crates/clustivo-core/src/safety.rs`) & `SafetyGuard::is_effective_read_only` implemented; `AppConfig::default().global_read_only == false`. **Minor bug:** `crates/clustivo-core/src/real.rs:645` and `real.rs:842` call `self.config().is_cluster_read_only(...)` instead of `SafetyGuard::is_effective_read_only(...)`. |
| **Adaptive Dark + EN w/ 1-click VI + Operator Persona defaults** | **PASS** | `crates/clustivo-types/src/config.rs`: `ThemeKind::Adaptive`, `Language::En`, `SidebarPersona::Operator`, 332 EN+VI keys at 100% parity, 1-click toolbar language switcher (`shell.rs:header-lang-btn`). |
| **Lightweight WASM ABI/manifest loader (`F-15.4`)** | **PARTIAL** | `crates/clustivo-core/src/wasm_abi.rs` (318 LOC) validates `clustivo-extension.toml`, ABI v1, read-only capabilities, and `.wasm` header — **NOT yet wired to `CoreCommand` or GUI** (`views/settings.rs:942` prints hardcoded `"0 extensions installed"`!). |

---

## 2. Mechanical Cross-Check: Un-Dispatched Commands, Un-Emitted Actions & Hollow Handlers

Every item below was verified directly by inspecting all 116 `CoreCommand`s, 73 `CoreEvent`s, and 255 `GuiAction`s across `crates/clustivo-types`, `crates/clustivo-core`, and `crates/clustivo-gui`.

- **`CoreEvent` coverage in `clustivo-gui/src/state.rs`:** **73 / 73 (100%)** explicitly matched!
- **`CoreCommand` coverage in `clustivo-core/src/real.rs` & `mock.rs`:** **116 / 116 (100%)** explicitly handled!
- **`CoreCommand` variants NEVER dispatched in `clustivo-gui` (7 / 116):**

| # | Un-Dispatched `CoreCommand` | Feature | Exact Impact / Location |
| :-: | :--- | :---: | :--- |
| 1 | `CoreCommand::CloseTerminal` | `F-08.1`, `F-08.4` | **CRITICAL:** `crates/clustivo-gui/src/views/terminal.rs:108-127` renders session tabs with NO `×` close button. Because `RealCoreBackend` deletes ephemeral `NodeDebugShell` pods on `CloseTerminal` (`crates/clustivo-core/src/real.rs:1487-1495`), node debug pods stay orphaned on clusters until app exit! |
| 2 | `CoreCommand::HelmInstall` | `F-12.2`, `F-12.5` | `crates/clustivo-gui/src/views/helm.rs` Repo Browser supports search, README, `values.schema.json` form fields, and `HelmTemplateDryRun`, but has **no `Install Chart` button**! |
| 3 | `CoreCommand::HelmUpgrade` | `F-12.2`, `F-12.5` | `crates/clustivo-gui/src/views/helm.rs` has **no `Upgrade Release` button**! |
| 4 | `CoreCommand::RunTrivyScan` | `F-13.6` | `crates/clustivo-gui/src/views/security.rs:33` (`Run Trivy Scan` button) dispatches `GuiAction::RunSecurityScan` → `host.rs` ONLY dispatches `CoreCommand::ListSecurityReports` (CRD listing), NEVER `CoreCommand::RunTrivyScan` (local `trivy` CLI scan)! |
| 5 | `CoreCommand::PatchNodeTaintsLabels` | `F-04.6` | Backend implemented in `clustivo-k8s` & `real_ops.rs`, but `views/inspector.rs` has no Node Taint/Label editor UI. |
| 6 | `CoreCommand::UnwatchResourceKind` | `F-03.1` | Switching clusters/kinds in `host.rs` never unsubscribes previous watches, risking lingering `WatchManager` entries in long sessions. |
| 7 | `CoreCommand::StopLogStream` | `F-07.1` | Closing/pausing logs in `views/logs.rs` / `host.rs` never explicitly dispatches `StopLogStream`. |

- **Hollow / Broken UI Handlers Found in `clustivo-gui` (6 bugs):**

| # | Location (`file:line`) | Feature | Exact Bug Found |
| :-: | :--- | :---: | :--- |
| 1 | `crates/clustivo-gui/src/host.rs:3041-3056` (`ExportTopologyPng`) | `F-11.4` | Calls `export_topology_svg(graph)` and writes `"clustivo-topology-snapshot.svg"` instead of rasterizing a real PNG (or PDF)! |
| 2 | `crates/clustivo-gui/src/host.rs:3391-3398` (`AddKeymapEntry`) | `F-02.4` | **Toast-only!** Displays `"Bound chord -> action (keymaps.toml ready)"` without storing in `AppConfig` or persisting to `keymaps.toml`! |
| 3 | `crates/clustivo-gui/src/host.rs:3010-3022` (`ToggleTopologyTrafficOverlay`) | `F-11.10` | **Cosmetic toast-only!** Sets `gui.topology_traffic_overlay` boolean without querying Hubble/Istio metrics or rendering edge RPS/error rates! |
| 4 | `crates/clustivo-gui/src/views/settings.rs:942-946` | `F-15.4` | Hardcodes static text `"WASM Extensions: sandboxed capability-scoped ABI ready (0 extensions installed)."` instead of querying `clustivo-core/src/wasm_abi.rs:discover_wasm_extensions`! |
| 5 | `crates/clustivo-gui/src/host.rs:3576-3584` (`ApplyStagedUpdate`) | `F-17.4` | Sets `gui.quitting_for_update = true` eagerly before handoff succeeds; if `ApplyStagedUpdate` errors, `quitting_for_update` is not reset to `false`, breaking subsequent tray-close behavior. |
| 6 | `crates/clustivo-core/src/real_ops.rs:handle_fetch_kubelet_node_stats` | `F-10.5` | `clustivo-k8s/src/metrics.rs:285` (`query_cfs_throttling_and_oom`) is never called from `real_ops.rs`, leaving `KubeletNodeStats.cpu_cfs_throttled_percent` as `None` (`metrics.rs:873`) on live clusters! |

- **Un-Emitted `GuiAction` Variants Wired in `host.rs` but Missing UI Triggers (7 real gaps + 4 dead cleanup variants):**
  - **Missing UI Triggers (7):** `ExportSanitizer` (no JSON/SARIF export button in `views/sanitizer.rs`), `InspectTlsCerts` (never triggered on Secret open or Security view), `ImportWorkspacePreset` (`views/settings.rs:850-878` only has `Export Preset`, missing `Import Preset`), `HelmListRepos` (Repo Browser never auto-lists repos on open), `ListConfigSnapshots` (Time-Machine sub-tab in `views/timeline.rs` never auto-loads snapshots on tab open), `SetCloudProvider` (no provider toggle state wiring), plus Settings edits (`AddNetworkProxyProfile`, `SavePricingSheet`, `SaveKubeBinaryOverride`, `AddExternalLinkTemplate`) lack cluster-to-`network_profile_id` assignment picker & proxy keychain credential input.
  - **Dead `GuiAction` Variants to Prune or Wire (4):** `SelectResourceRow`, `SetYamlDraft`, `InspectHelmRelease`, `ExecuteK9sCommand`, `SetPvcResizeDraft`.

---

## 3. Complete Table of ALL Remaining `MISSING` (4) and `PARTIAL` (35) Features

*(All 75 other features in `docs/FEATURES.md` were verified `IMPLEMENTED` end-to-end across backend, `CoreCommand`/`CoreEvent`, and GUI.)*

### 3.1 Remaining `MISSING` Features (4 / 114)

| ID | Feature | Milestone | Exact Gap |
| :--- | :--- | :---: | :--- |
| `F-05.6` | **Ecosystem Operator Micro-Views (Auto-Activated)** | M3 | No auto-activated status columns/micro-views for `cert-manager`, `KEDA`, `Karpenter`, `CloudNativePG (CNPG)`, `External Secrets Operator (ESO)`, `KubeVirt` (VM start/stop/restart), `OLM (ClusterServiceVersion)`, and `Prometheus Operator`. |
| `F-05.8` | **Admission Webhooks & ValidatingAdmissionPolicy Inspector** *(added Round 2)* | M2 | No dedicated inspector/analyzer for `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, and `ValidatingAdmissionPolicy` flagging `failurePolicy: Fail` webhooks backed by 0-endpoint or missing Services. |
| `F-06.9` | **Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff** | M3 | No structured Form editor synchronized with YAML for common resources (Deployment/Service/Ingress/ConfigMap), and no local directory picker invoking `kustomize build` / `helm template` to diff local manifests against live cluster objects. |
| `F-17.5` | **macOS Code-Signing Anti-Downgrade & TCC Preservation** | M1/M2 | `crates/clustivo-platform/src/updater/trampoline.rs:995` only runs `xattr -dr com.apple.quarantine`. Missing `codesign -dv` / `codesign -d -r-` signature inspection, Apple Developer ID anti-downgrade guard, local persistent cert re-signing, and LaunchServices (`lsregister`) refresh! |

### 3.2 Remaining `PARTIAL` Features (35 / 114)

| ID | Milestone | Exact Existing Code | Specific Remaining Gap (`file:line`) |
| :--- | :---: | :--- | :--- |
| `F-01.7` | M1 | `safety.rs:SafetyGuard`; `shell.rs`; `palette.rs` | `real.rs:645` & `real.rs:842` call `config.is_cluster_read_only()` instead of `SafetyGuard::is_effective_read_only()` |
| `F-01.8` | M1/M2 | `kubeconfig.rs:probe_exec_plugin`; `SignInNeeded` banner | Missing live 15-min interactive re-auth stdout/stderr wait loop, per-cluster CA override UI, and encrypted client-key prompt |
| `F-01.9` | M2 | `pool.rs:SshTunnelHandle`; `ssh_config.rs`; `settings.rs` | Missing per-cluster `network_profile_id` selector & proxy keychain password input in `views/settings.rs` |
| `F-02.4` | M1 | `host.rs:handle_key_capture`; `?` cheat sheet | `host.rs:3391` (`AddKeymapEntry`) is toast-only and never persists to `keymaps.toml` |
| `F-02.6` | M1/M2 | `state.rs:ClusterRuntimeState` | Missing SQLite `kv_state` persistence of per-cluster open tabs/filters and secondary OS window tab tear-out |
| `F-03.1` | M1 | `watch.rs`; `views/table.rs` | `CoreCommand::UnwatchResourceKind` is never dispatched in `clustivo-gui` on cluster/kind switch |
| `F-03.5` | M1/M2 | `views/table.rs` sort + custom label columns | Missing double-click column auto-fit widths persisted in SQLite |
| `F-04.4` | M1/M2 | `views/table.rs` allocatable bars; `metrics.rs` kubelet disk | Missing `dcgm-exporter` GPU utilization PromQL helper & live per-Pod GPU readout |
| `F-04.6` | M2 | `mutations.rs:cordon/drain`; `inspector.rs` Drain dialog | `CoreCommand::PatchNodeTaintsLabels` never dispatched; missing Node Taint/Label editor UI in `views/inspector.rs` |
| `F-05.4` | M1/M2 | `real_helpers.rs:compute_used_by_refs`; `clustivo-analysis/src/tls.rs` | `GuiAction::InspectTlsCerts` is wired in `host.rs` but NEVER emitted by any view or auto-dispatched on Secret inspect |
| `F-06.1` | M1 | `views/inspector.rs` (Back stack, Used-By, hover-to-copy) | Missing click-outside drawer close & remembered `Collapsible` section cards inside Inspector |
| `F-06.3` | M1 | `views/inspector.rs:render_yaml` (`CodeEditor`, `FindBar`) | Missing clickable YAML cross-resource jump links (`configMapRef`, `secretKeyRef`, `claimName`, `serviceAccountName`) & >50k-char debounced validation |
| `F-06.4` | M1 | `apply_yaml` SSA + dry-run; `DiffView` | Missing 3-way conflict merge diff `(base, user_edited, latest_live)` on `409 Conflict` `resourceVersion` mismatch |
| `F-06.10` | M2 | Multi-doc dependency-ordered `apply_yaml` + `Ctrl+s` save | Missing explicit `Neat` GitOps-ready clean manifest toggle stripping `status`/`uid`/`resourceVersion`/`generation`/`creationTimestamp`/`clusterIP` |
| `F-07.1` | M1 | `clustivo-k8s/src/logs.rs` rollout-watching multi-pod logs | `CoreCommand::StopLogStream` is never dispatched in `clustivo-gui` on close/pause |
| `F-08.1` | M1 | `alacritty_terminal` grid + `on_key_capture` raw TTY + resize | **CRITICAL:** No `×` close-tab button in `views/terminal.rs:108-127`; `CoreCommand::CloseTerminal` is never dispatched |
| `F-08.4` | M1/M2 | `NodeDebugShell` + `AttachEphemeralContainer` | Blocked by `CloseTerminal` never being dispatched (ephemeral Node Debug Pods aren't cleaned up on tab close!) |
| `F-10.5` | M2 | `metrics.rs:query_cfs_throttling_and_oom`, kubelet PSI/PVC, Alerts | `real_ops.rs:handle_fetch_kubelet_node_stats` never invokes `query_cfs_throttling_and_oom`, leaving `cpu_cfs_throttled_percent == None` live |
| `F-10.8` | M3 | `synced_cursor_epoch_ms` in `views/promql.rs` & `views/timeline.rs` | Not yet wired into `views/logs.rs` to filter/highlight timestamp-aligned log lines |
| `F-11.2` | M1 | Kind Bridging, Blast Radius, 1,500-node guard | Missing hover path dimming (non-connected nodes dimmed) & double-click/`Enter` open node in new tab |
| `F-11.4` | M2 | `views/topology.rs` + `host.rs:3023-3056` | `ExportTopologyPng` writes an `.svg` file (`host.rs:3041`) instead of rasterizing a real PNG; no PDF export |
| `F-11.9` | M3 | `SaveConfigSnapshot`/`DiffConfigSnapshots` in `views/timeline.rs` | Switching to Time-Machine sub-tab does not auto-dispatch `GuiAction::ListConfigSnapshots` |
| `F-11.10` | M3 | `LaunchKubeshark` plugin hook in `host.rs:3057` | `ToggleTopologyTrafficOverlay` (`host.rs:3010`) is toast-only; does not query Hubble/Istio metrics or draw edge RPS/error badges |
| `F-12.2` | M2 | Rollback/Uninstall/Repo add+search/README/`helm template` | `CoreCommand::HelmInstall` & `HelmUpgrade` never dispatched in `views/helm.rs`; `HelmListRepos` never auto-dispatched |
| `F-12.5` | M3 | `values.schema.json` dynamic form fields in `views/helm.rs` | Form fields feed dry-run preview only until `HelmInstall`/`HelmUpgrade` buttons are wired (`F-12.2`) |
| `F-13.1` | M1 | `clustivo-analysis/src/sanitizer.rs`; `views/sanitizer.rs` | `GuiAction::ExportSanitizer` is wired in `host.rs` but NEVER emitted by any button in `views/sanitizer.rs` |
| `F-13.6` | M3 | `clustivo-core/src/security.rs` (`run_trivy_scan`) + `views/security.rs` | `Run Trivy Scan` button (`views/security.rs:33`) calls `ListSecurityReports` instead of `CoreCommand::RunTrivyScan`! |
| `F-15.2` | M3 | `clustivo-core/src/ai_acp.rs`; `views/ai_panel.rs` | Missing inline **"Ask AI" diff button** inside YAML editor (`views/inspector.rs`) & per-agent remembered model picker |
| `F-15.4` | M3 | `clustivo-core/src/wasm_abi.rs` (318 LOC) | Not exposed via `CoreCommand::ListWasmExtensions`; `views/settings.rs:942` prints hardcoded `"0 extensions installed"` |
| `F-16.4` | M2 | `clustivo-core/src/presets.rs`; `ExportWorkspacePreset` in Settings | `GuiAction::ImportWorkspacePreset` is wired in `host.rs` but NEVER emitted in `views/settings.rs:850-878` |
| `F-17.1` | M1 | `clustivo-platform/src/updater/origin.rs` (all 14 origins) | `views/settings.rs:render_updates` does not display the detected `InstallOrigin` badge |
| `F-17.2` | M1 | `clustivo-core/src/updater.rs` (12h ETag cache, SSRF, `CLUSTIVO_NO_UPDATE_CHECK`) | Missing periodic 12-hour `WAKE_UPDATE_CHECK` timer in `host.rs:poll_app_state` & cache/cooldown readout in `views/settings.rs` |
| `F-17.3` | M1 | `clustivo-platform/src/updater/crypto.rs` (Ed25519 `verify_strict`, SHA-256, zip-slip) | No compiled-in `DEFAULT_RELEASE_MINISIGN_PUBKEY` fallback constant (`crypto.rs:35` checks `option_env!` only) |
| `F-17.4` | M1 | `trampoline.rs`, `cli.rs`, `main.rs`, `host.rs:4183` | `host.rs:3577` sets `quitting_for_update = true` before handoff confirms; must reset on `UpdateState::Error`/`CoreEvent::Error` |
| `F-17.6` | M1 | `views/palette.rs:601` (Markdown changelog, active-session warning, Skip) | Missing `Cancel` button during download (`TaskSlot::Updater`), queued `update_modal_pending` deferral, active-session restart confirmation gate, and Settings `Open Update Modal`/status link |

---

## 4. Round 2 Parallel Closure Plan (Closing 100% of Remaining Gaps)

> **Architecture Invariant:** Preserves the strict **9-crate acyclic DAG** (`AGENTS.md`), `GPL-3.0-only`, zero `unsafe` outside minimal FFI with `// SAFETY:`, zero `todo!()`/`unimplemented!()`, zero `std::thread::sleep`, and zero non-test `.unwrap()`.

```mermaid
flowchart LR
    W1["Wave 1 — Track R2-0 (neon)\nclustivo-types + clustivo-platform + clustivo-i18n"]

    W2A["Wave 2 — Track R2-A (neon)\ncrates/clustivo-k8s"]
    W2B["Wave 2 — Track R2-B (helium)\ncrates/clustivo-analysis + crates/clustivo-helm"]

    W3["Wave 3 — Track R2-C (neon)\ncrates/clustivo-core"]

    W4A["Wave 4 — Track R2-D1 (neon)\nclustivo-gui: host, state, shell, table, inspector, terminal, logs, palette"]
    W4B["Wave 4 — Track R2-D2 (helium)\nclustivo-gui: helm, security, sanitizer, topology, timeline, settings, ai_panel, preview/audits"]

    W1 --> W2A
    W1 --> W2B
    W2A --> W3
    W2B --> W3
    W3 --> W4A
    W4A --> W4B
```

### Exact Non-Overlapping Tracks & Model Assignments

| Track | Model | Exclusively Owned Paths | Exact Gaps Closed |
| :--- | :---: | :--- | :--- |
| **R2-0: Contracts, Platform F-17.5 & Keymaps** | **`neon`** | `crates/clustivo-types/**`, `crates/clustivo-platform/**`, `crates/clustivo-i18n/**` | **Types:** Add `CoreCommand`/`CoreEvent` variants for `ListWasmExtensions`/`WasmExtensionsListed`, `SaveKeymaps`/`LoadKeymaps`, `FetchTrafficOverlay`/`TrafficOverlayReady`, `DiffLocalManifests`/`LocalDriftDiffReady`, `InspectWebhooks`/`WebhooksReady`, `InspectOperators`/`OperatorsReady`, `CancelUpdate`, plus `InstallOrigin` & cooldown fields on `UpdateState`. **Platform:** Implement `F-17.5` (`updater/macos_signing.rs` + `trampoline.rs`: `codesign -dv` & `-d -r-` parsing, Apple Developer ID anti-downgrade guard, persistent local cert re-sign plan, `lsregister` refresh — cross-OS unit tested via injectable probes!); add `DEFAULT_RELEASE_MINISIGN_PUBKEY` fallback slot in `updater/crypto.rs`; add atomic `keymaps.toml` load/save in `store.rs`. **i18n:** 100% EN+VI key parity for all new views/actions. |
| **R2-A: K8s Engine Precision Polish** | **`neon`** | `crates/clustivo-k8s/**` | Add `promql_dcgm_gpu_utilization` (`F-04.4`) & `promql_hubble_istio_edges` (`F-11.10`) to `metrics.rs`; add `strip_neat_gitops_fields` (`F-06.10`) to `codec.rs`; add `fetch_admission_webhooks` helper (`F-05.8`); enhance `kubeconfig.rs` with 15-min interactive device-code stdout/stderr parser, per-cluster custom CA bundle path override, and encrypted private-key clear error detection (`F-01.8`); add unit & `fakekube` tests. |
| **R2-B: Analysis & Helm/Kustomize Engines** | **`helium`** | `crates/clustivo-analysis/**`, `crates/clustivo-helm/**` | **`clustivo-analysis`:** New `webhooks.rs` (`F-05.8`: flags `failurePolicy: Fail` webhooks backed by 0-endpoint/missing Services); new `operators.rs` (`F-05.6`: auto-detects & extracts tailored status summaries/actions for `cert-manager`, `KEDA`, `Karpenter`, `CNPG`, `ESO`, `KubeVirt`, `OLM`, `Prometheus Operator`); add unit tests. **`clustivo-helm`:** Add `local_drift.rs` (`F-06.9`: runs `kustomize build` / `kubectl kustomize` or `helm template` on a local directory and returns parsed multi-doc manifests for live cluster drift diffing); add unit tests. |
| **R2-C: Core Orchestration & Bug Fixes** | **`neon`** | `crates/clustivo-core/**` | Fix `real.rs:645,842` to always use `SafetyGuard::is_effective_read_only`; enrich `real_ops.rs:handle_fetch_kubelet_node_stats` via `query_cfs_throttling_and_oom` + `dcgm-exporter` GPU metrics (`F-10.5`, `F-04.4`); wire `ListWasmExtensions` (calling `wasm_abi::discover_wasm_extensions`!), `SaveKeymaps`/`LoadKeymaps`, `FetchTrafficOverlay`, `DiffLocalManifests`, `InspectWebhooks`, `InspectOperators`, `CancelUpdate` across BOTH `RealCoreBackend` & `MockCoreBackend`; wire `UpdateManager` macOS `F-17.5` anti-downgrade outcome into `UpdateState`; add E2E tests. |
| **R2-D1: GUI Core Bugs, Shell, Inspector, Terminal, Logs & F-17 UX** | **`neon`** | `crates/clustivo-gui/src/{host,state,state_models,shell,widgets}.rs`, `views/{mod,table,inspector,terminal,logs,palette}.rs` | Close ALL critical GUI bugs: (1) Terminal tab `×` button dispatching `CoreCommand::CloseTerminal` (`F-08.1`/`F-08.4`), (2) dispatch `UnwatchResourceKind` & `StopLogStream` (`F-03.1`/`F-07.1`), (3) fix `AddKeymapEntry` persistence via `SaveKeymaps` (`F-02.4`), (4) F-17 periodic 12h `WAKE_UPDATE_CHECK`, `Cancel` download button (`CancelUpdate`), queued `update_modal_pending`, active-session restart confirm gate, reset `quitting_for_update` on error (`F-17.2`/`F-17.4`/`F-17.6`), (5) Node Taint/Label Editor (`PatchNodeTaintsLabels`, `F-04.6`), auto-`InspectTlsCerts` (`F-05.4`), clickable YAML cross-refs + inline **"Ask AI"** YAML button + 3-way conflict merge diff + `Neat` GitOps YAML export + click-outside drawer & `Collapsible` remembered cards + **Bidirectional Form ↔ YAML** + **Local Kustomize/Helm Drift Diff** (`F-06.1`/`F-06.3`/`F-06.4`/`F-06.9`/`F-06.10`/`F-15.2`), (6) Time-Cursor sync into `views/logs.rs` (`F-10.8`), (7) Admission Webhooks & Ecosystem Operator micro-view banners/columns in `views/table.rs` (`F-05.6`/`F-05.8`), persisted per-cluster tabs/filters & column widths (`F-02.6`/`F-03.5`), prune dead `GuiAction` variants. |
| **R2-D2: GUI Specialized Views, Real PNG Export, Settings & Visual Audits** | **`helium`** | `crates/clustivo-gui/src/views/{helm,security,sanitizer,topology,timeline,settings,ai_panel}.rs`, `preview.rs`, `tests/visual_layout_audit.rs` | (1) Fix `ExportTopologyPng` to rasterize a **real PNG** (using `resvg` / pure-Rust RGBA encoder) + hover path dimming + double-click open + real Hubble/Istio edge RPS/error badges (`F-11.2`/`F-11.4`/`F-11.10`), (2) wire `HelmInstall` & `HelmUpgrade` buttons using `values.schema.json` form values + auto-`HelmListRepos` (`F-12.2`/`F-12.5`), (3) wire real `CoreCommand::RunTrivyScan` button in `views/security.rs` (`F-13.6`), (4) add JSON/SARIF `ExportSanitizer` buttons in `views/sanitizer.rs` (`F-13.1`), (5) auto-dispatch `ListConfigSnapshots` in `views/timeline.rs` (`F-11.9`), (6) wire real `ListWasmExtensions` list + `ImportWorkspacePreset` input/button + per-cluster `network_profile_id` picker & keychain password + `InstallOrigin`/cooldown readout & `Open Update Modal` in `views/settings.rs` (`F-01.9`/`F-15.4`/`F-16.4`/`F-17.1`/`F-17.2`/`F-17.6`), (7) add per-agent remembered model picker in `views/ai_panel.rs` (`F-15.2`), (8) update `preview.rs` & sharded `visual_layout_audit.rs` + fresh screenshots! |

### Target Post-Round-2 Exit Criteria (Heading Into Round 3 Final Verification)

- **0** `MISSING` features across all **114** features (`F-01.1`–`F-17.7`).
- **0** un-dispatched `CoreCommand`s, **0** un-emitted live `GuiAction`s, **0** toast-only/hollow UI buttons.
- **100%** of `F-17.1`–`F-17.7` Auto-Updater features `IMPLEMENTED` (including macOS `codesign` anti-downgrade, Cancel download, 12h periodic wake, Install Origin badge, and error reset of `quitting_for_update`).
- Full `bash scripts/verify.sh` + `bash scripts/gui_smoke.sh` green with zero warnings.

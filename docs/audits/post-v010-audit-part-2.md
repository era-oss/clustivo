# Post-`v0.1.0` Feature Re-Audit & Upgrade Review — Part 2 (Pillars 6–10)

> **Commit Audited:** `d225182`
> **Scope:** `docs/FEATURES.md` §3.6–§3.10 — Pillars 6–10 (`F-06.1`–`F-10.8`, **30 features**)
> **Audit Mode:** Strict read-only line-by-line source inspection across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-terminal`, `clustivo-helm`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui`.

---

## 1. Executive Summary

### Feature Verdict Breakdown (30 Features)

| Pillar | Range | Total | Verified Complete | Partial | Bug Found |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Pillar 6** — Inspector Drawer, Live YAML/Diff, SSA, OpenAPI & Templates | `F-06.1`–`F-06.10` | 10 | 4 | 2 | 4 |
| **Pillar 7** — Multi-Pod Stern-Style Streaming Logs | `F-07.1`–`F-07.4` | 4 | 1 | 0 | 3 |
| **Pillar 8** — Embedded Terminal, Pod Exec & Node Debug Shell | `F-08.1`–`F-08.5` | 5 | 1 | 0 | 4 |
| **Pillar 9** — Resilient Port-Forward Manager & HTTP Benchmark | `F-09.1`–`F-09.3` | 3 | 1 | 0 | 2 |
| **Pillar 10** — Control Plane, Cluster Pulse, Metrics, Capacity & PromQL | `F-10.1`–`F-10.8` | 8 | 2 | 1 | 5 |
| **Total** | **`F-06.1`–`F-10.8`** | **30** | **9** | **3** | **18** |

### Bugs & Upgrade Ideas Summary

| Metric | Breakdown | Total |
| :--- | :--- | :---: |
| **Bugs by Severity** | `CRIT`: **1** · `HIGH`: **7** · `MED`: **10** · `LOW`: **4** | **22** |
| **Upgrade Ideas (Matrix)** | `Quick Win [S]`: **31** · `Enhancement [M/L]`: **17** (`M`: 16, `L`: 1) | **48** |

---

## 2. Per-Feature Verification Matrix (ALL 30 Features)

| ID | Feature Name | Verdict | Backend / GUI `file:line` Evidence | Bugs Found | Top 1–2 Concrete Upgrades |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `F-06.1` | Contextual Slide-Out Inspector Drawer + Dirty-YAML Guard | **Verified Complete** | `shell.rs:169-175` (click-outside close), `shell.rs:2816-2885` (dirty-YAML modal), `host.rs:1286,1335,1454` (dirty guards), `inspector.rs:179-218` (Back/Pin/Minimize), `inspector.rs:416-447,1060-1114` (copyable fields/labels), `inspector.rs:1244-1267` (per-GVK collapsible cards) | None | 1. `[S]` Add `Discard` / `Save & Switch` quick button to dirty-YAML guard (`shell.rs:2855`).<br>2. `[M]` Add breadcrumb trail for multi-hop Back navigation stack (`inspector.rs:179`). |
| `F-06.2` | Minimize Drawer → Bottom Dock Tab | **Verified Complete** | `inspector.rs:208-218` (minimize button), `inspector.rs:341-414` (`render_minimized_dock_tab` + Open as Drawer), `host.rs:1444-1450` (minimize/restore/close actions) | None | 1. `[S]` Preserve active `InspectorTab` & unsaved `yaml_draft` when minimizing/restoring (`inspector.rs:384`). |
| `F-06.3` | Live YAML Viewer & Editor + `managedFields` Strip | **Partial** | `mutations.rs:60-76` (`fetch_resource_yaml`), `codec.rs:138-142` (`strip_managed_fields_in_place`), `inspector.rs:1975-2285` (`CodeView`/`CodeEditor`, `FindBar`, cross-ref links, >50k-char debounced validation), `state.rs:2885-2893` | None (spec gaps: `FindBar` `inspector.rs:2125-2156` only counts matching lines with no jump/replace; no fold/format toolbar button) | 1. `[M]` Upgrade YAML `FindBar` with Next/Prev match jump, line highlight, and Find/Replace (`inspector.rs:2125`).<br>2. `[S]` Add 1-click YAML Format / Canonicalize button using `serde-saphyr` (`inspector.rs:1975`). |
| `F-06.4` | Diff-on-Save, 3-Way 409 Conflict Merge, Dry-Run & SSA | **Bug Found** | `mutations.rs:152-246` (`Patch::Apply` + `dry_run()`), `real.rs:3116-3188` (`DryRunApplyYaml`/`ApplyYaml`), `state.rs:5353-5370,5423-5465,6367-6406`, `task_manager.rs:927-938` (`pending_conflict_refetch`), `inspector.rs:2482-2553` | **`BUG-P2-03` (HIGH)**: Forced SSA apply keeps stale `metadata.resourceVersion`, causing infinite 409 Conflict loop | 1. `[M]` Implement real 3-way auto-merge (`base`, `mine`, `live`) with hunk-level accept/reject (`inspector.rs:2482`).<br>2. `[S]` Add `Base vs Live` / `Base vs Mine` view switcher tabs in the 409 Conflict card (`inspector.rs:2497`). |
| `F-06.5` | Cross-Cluster / Cross-Namespace Resource Drift Diff | **Verified Complete** | `real.rs:3073-3115` (`DiffResources` w/ Secret redaction & `strip_neat_gitops_yaml`), `inspector.rs:2655-2707` (peer picker + `DiffView`) | None | 1. `[S]` Replace `.take(6)` peer buttons (`inspector.rs:2681`) with a searchable cross-cluster resource picker. |
| `F-06.6` | Local SQLite Write-Audit Trail & Audit Dock | **Bug Found** | `store.rs:470-487` (`audit_log`), `safety.rs:1065-1099` (`record_mutation_audit_with_diff`), `shell.rs:2495-2562` (expandable UTC Audit dock), `state.rs:5474,5678-5699` | **`BUG-P2-10` (MED)**: Duplicate Audit entries on refresh (`MutationCompleted` vs `AuditHistoryReady` timestamp mismatch) & hardcoded `ok: true` | 1. `[M]` Add 1-click **Revert from Before-YAML** action in Audit dock (`shell.rs:2540`).<br>2. `[M]` Record before/after YAML diffs for Delete, Restart, Cordon/Drain, and Helm mutations (`safety.rs:1080`). |
| `F-06.7` | Live `/openapi/v3` Side-by-Side Field Docs & Autocomplete | **Partial** | `openapi.rs:25-185` (`/openapi/v3` -> `/openapi/v2` + LRU 64), `inspector.rs:2291-2355,5053-5135` (responsive side-by-side/stacked searchable docs, required/deprecated/enum chips), `host.rs:3041-3056` | Impacted by **`BUG-P2-08`** in Draft-Manifest mode (`host.rs:3044` skips fetch when `key` is `None`) | 1. `[M]` Add click-to-insert field/enum snippet buttons on OpenAPI field cards (`inspector.rs:5095`).<br>2. `[L]` Wire inline YAML cursor hover descriptions & key/enum autocomplete in `CodeEditor` (`inspector.rs:2268`). |
| `F-06.8` | 36 Built-In YAML Templates (Cluster-Aware Dimming) + `+ New Manifest` | **Bug Found** | `templates.rs:10-992` (36 templates across 6 groups + `supported_in_cluster`), `inspector.rs:42-151` (Draft-Manifest mode), `inspector.rs:2357-2430` (inline templates panel), `shell.rs:2898-2945` (`+ New Manifest` modal), `host.rs:3080-3108,7146-7162` | **`BUG-P2-08` (HIGH)**: Draft-Manifest mode hides Dry-Run Diff & hangs OpenAPI Docs;<br>**`BUG-P2-19` (LOW)**: `+ New Manifest` modal omits API dimming & Read-Only disable | 1. `[S]` Add category filter pills & search input inside the `+ New Manifest` modal (`shell.rs:2898`).<br>2. `[S]` Auto-substitute active namespace into inserted templates (`host.rs:3080`). |
| `F-06.9` | Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff | **Bug Found** | `local_drift.rs:135-445` (Helm/Kustomize/YAML renderer + canonical drift), `real_ops.rs:2461-2530`, `inspector.rs:1270-1695,2555-2650`, `state.rs:2815-2864`, `state_models.rs:1819-1922`, `host.rs:5308-5477` | **`BUG-P2-09` (MED)**: Stale `Service.type` leaks into Ingress `IngressClassName` & `SyncFormToYaml` ignores `form_service_type_edit` for Ingress | 1. `[M]` Replace line-heuristic YAML patching (`state_models.rs:1819`) with AST/JSON-value patching + support StatefulSet/DaemonSet/Job forms.<br>2. `[S]` Add native folder picker button beside local drift path input (`inspector.rs:2556`). |
| `F-06.10` | Multi-Doc Dependency-Ordered Apply & Clean GitOps `Neat` YAML Export (`Ctrl+s`) | **Verified Complete** | `mutations.rs:78-150` (6-tier topological sort + `List` expansion), `codec.rs:163-209` (`strip_neat_gitops_fields_in_place` preserving headless `clusterIP: None`), `host.rs:2724-2757,8082`, `inspector.rs:2038-2067` | None | 1. `[S]` Show topological apply order preview badge when multi-document `---` YAML is detected (`inspector.rs:2095`). |
| `F-07.1` | Multi-Pod / Multi-Container + `initContainer` Streaming & Rollout Follow | **Bug Found** | `k8s/src/logs.rs:103-790` (rollout informer, 20-stream cap, `X of Y`, `[term]`, `pod_container_names`), `host.rs:1620-1750,3435-3515`, `views/logs.rs:86-210` | **`BUG-P2-06` (HIGH)**: `include_init_containers: false` hardcoded at all 4 GUI call sites (no UI toggle);<br>**`BUG-P2-11` (MED)**: `CronJob` selector falls through to `Deployment` (404) | 1. `[S]` Add `Init Containers` toggle & per-container filter pills to Logs toolbar (`views/logs.rs:100`).<br>2. `[M]` Add label-selector / multi-namespace custom log stream launcher (`LogTarget::LabelSelector`). |
| `F-07.2` | ANSI SGR Parsing, Deterministic Pod/Container Colors & JSON Inspector | **Bug Found** | `terminal/src/logs.rs:29-56,170-220` (`color_index_for_pod`, `parse_ansi_spans`), `k8s/src/logs.rs:1278-1305`, `real.rs:3310-3322,5460-5470`, `views/logs.rs:365-445,513-576,703-755` | **`BUG-P2-01` (CRIT)**: `real.rs:3318,5466` re-parses `raw_text` (with timestamp) into `plain_text`, duplicating timestamps & breaking JSON Inspector + Copy Raw | 1. `[S]` Render `sp.bg_rgb`, `sp.bold`, and `ERROR`/`WARN`/`INFO` severity pills per log line (`views/logs.rs:410,730`).<br>2. `[S]` Use `pretty_format_json_line` structured key/value fields table in JSON drawer (`terminal/src/logs.rs:545`). |
| `F-07.3` | Full-Buffer (5,000-Line) Search / Include-Exclude Regex / Tail / Copy / Export | **Bug Found** | `views/logs.rs:21,159-175,317-370` (full-buffer filter before tail slice), `host.rs:1669,1725,1755-1770,2760-2766` (filtered Copy/Export), `terminal/src/logs.rs:18-24,250-395` | **`BUG-P2-12` (MED)**: `Tail: 1k/5k` uses global static & never re-requests `tail_lines` > 200 from K8s API (also impacted by **`BUG-P2-01`** on Copy Raw) | 1. `[S]` Move `LOG_TAIL_LIMIT` into `LogDockState` & pass it as `tail_lines` when starting/restarting streams (`host.rs:1669`).<br>2. `[S]` Add NDJSON export option alongside PlainText (`terminal/src/logs.rs:475`). |
| `F-07.4` | External Observability Deep Links (`{workload}`, time cursor) | **Verified Complete** | `state_models.rs:396-450` (`derive_workload_name_from_raw_json`, `expand_external_link_template_full`), `inspector.rs:1120-1166` (passes `synced_time_cursor_ms` ±15m / `since_seconds`) | None | 1. `[S]` Add External Deep Links quick menu inside the Logs dock toolbar as well (`views/logs.rs:280`). |
| `F-08.1` | Native VT100/xterm Grid (`alacritty_terminal`, `bracketed_paste`, `DECCKM`, empty rows) | **Bug Found** | `terminal/src/emulator.rs:1-638` (`alacritty_terminal 0.26.0`), `views/terminal.rs:27-96,527-627` (StudioLight contrast palette, fixed-height empty rows), `host.rs:7814-7876,8084-8092` | **`BUG-P2-20` (LOW)**: Single-pass bracketed-paste sanitization in `host.rs:7865` & missing `F1..F12` key arms | 1. `[M]` Auto-compute terminal `cols × rows` from dock viewport pixel bounds instead of 3-preset cycling (`views/terminal.rs:407`).<br>2. `[M]` Add mouse drag cell selection & clickable OSC-8/HTTP URLs in `render_cell_grid` (`views/terminal.rs:527`). |
| `F-08.2` | Interactive Pod `exec` / `attach` (`auto` shell `bash→sh→ash`) | **Bug Found** | `k8s/src/exec.rs:236-315` (`PodExecOptions::interactive_shell`, `exec_pod`, `attach_pod`), `real.rs:2010-2093`, `host.rs:1796-1856`, `state.rs:1479`, `views/terminal.rs:308-405` | **`BUG-P2-02` (HIGH)**: Default `"auto"` shell sends `command: Vec::new()` directly to `exec_pod`, failing 100% of default live Pod Exec calls | 1. `[S]` Add `"auto"` pill to shell selector bar (`views/terminal.rs:332`) so users can switch back from manual shell selection.<br>2. `[S]` Support custom exec command override input in Terminal status bar (`views/terminal.rs:345`). |
| `F-08.3` | Context-Scoped Local Shells (auth hydration, proxy env, multi-tab) | **Bug Found** | `terminal/src/pty.rs:254-570` (`0600` RAII `EphemeralKubeconfigGuard` w/ exec/cert/token/CA), `real.rs:1975-2009,2377-2437` (proxy env + login `PATH`), `host.rs:1857-1881` (multi-tab `local:{cid}:{seq}`) | **`BUG-P2-21` (LOW)**: `OpenLocalShell` (`host.rs:1875`) spawns at `TerminalSize::default()` instead of `gui.terminal.{cols, rows}` | 1. `[S]` Add per-cluster custom env var editor (with keychain-backed secret toggle) in Cluster Settings (`real.rs:1985`). |
| `F-08.4` | Ephemeral Node Debug Shells (`wait_for_pod_running`, custom image) & Distroless Debug | **Bug Found** | `k8s/src/exec.rs:321-620` (`NodeDebugPodSpec`, `wait_for_pod_running`, `delete_node_debug_pod`, `attach_ephemeral_container`), `real.rs:2094-2220`, `host.rs:1882-1915,3603`, `widgets.rs:36,160` | **`BUG-P2-13` (MED)**: `widgets.debug_image_edit` is never rendered in any view — custom debug image is unreachable from GUI | 1. `[S]` Render `debug_image_edit` input + namespace selector popover when launching Node Debug or Ephemeral Debug (`views/terminal.rs:230`). |
| `F-08.5` | CLI `kubectl` / `helm` Version Skew Detection | **Verified Complete** | `real_ops.rs:3331-3365` (`check_cli_version_skew` using `kube_binary_overrides`), `real.rs:2985` (invoked on connect), `config.rs:521`, `host.rs:4878` | None | 1. `[S]` Persist detected `kubectl`/`helm` versions & skew badge in Settings / Cluster header instead of transient toast only (`real_ops.rs:3360`). |
| `F-09.1` | Port-Forward Manager (`:pf`, Restart, `[::1]`, Presets) | **Bug Found** | `portforward.rs:135-245` (loopback check, `EADDRINUSE`-safe restart, active stats), `views/port_forward.rs:21-265,400-530`, `host.rs:1971-2090,3653-3683`, `store.rs:582` | **`BUG-P2-14` (MED)**: Deleting saved preset never deletes from SQLite; `StartPortForwardForKey` hardcodes port `8080` & maps Deployment/StatefulSet to `Pod` | 1. `[S]` Auto-detect first Service/Container port from `summary_json`/`raw_json` & resolve Deployment/StatefulSet to a Ready Pod (`host.rs:1982`).<br>2. `[S]` Preserve `status.bound_local_port` option on Restart & move `PF_IPV6_BIND` out of global static (`views/port_forward.rs:21,490`). |
| `F-09.2` | Service `EndpointSlice` Resolution + Auto-Rebind + `friendly_alias` | **Bug Found** | `portforward.rs:342-382` (auto-rebind), `portforward.rs:604-725` (`resolve_target_pod`), `views/port_forward.rs:34-48` (`format_port_forward_urls`), `host.rs:2006,2074` | **`BUG-P2-04` (HIGH)**: Bare `friendly_alias` produces unresolvable `http://<name>:<port>` instead of `http://<name>.localhost:<port>`;<br>**`BUG-P2-15` (MED)**: `EndpointSlice` matches `targetPort` name instead of `ServicePort.name` | 1. `[M]` Add proactive Pod/EndpointSlice watch rebind so active tunnels rebind immediately on rollout instead of waiting for next connection error (`portforward.rs:342`).<br>2. `[S]` Allow editing `friendly_alias` in `:pf` quick-create bar (`views/port_forward.rs:70`). |
| `F-09.3` | Built-In HTTP Latency/RPS Burst Benchmark (`Ctrl+b`) + `BarChart` Histogram | **Verified Complete** | `benchmark.rs:1-752` (loopback-verified HTTP/1.1 burst, SSRF/CRLF guards, p50/p95/p99, 8-bucket histogram), `views/port_forward.rs:272-385` (`BarChart` + N/C/path controls), `host.rs:3684,8182` | None | 1. `[S]` Add HTTP method selector (`GET`/`POST`/`HEAD`) & custom headers input in benchmark bar (`views/port_forward.rs:355`). |
| `F-10.1` | Control Plane Health Strip (`/livez`/`/readyz` `NotVisible`) | **Bug Found** | `control_plane.rs:27-260` (`/version`, `/livez?verbose`, `/readyz?verbose`, 5 components, `NotVisible` on 403/404), `types/src/metrics.rs:116-167`, `views/pulse.rs:60-154` | **`BUG-P2-05` (HIGH)**: `views/pulse.rs:62-84` reads `livez_ok`/`readyz_ok` instead of `effective_livez_state()`/`effective_readyz_state()`, falsely showing red FAIL on `NotVisible` | 1. `[S]` Add click-to-inspect hover/detail tooltip on each component pill showing `comp.detail` (`views/pulse.rs:86`). |
| `F-10.2` | Triage-First Cluster Pulse (Allocatable Chart, DRA `v1`/`v1beta1`) | **Verified Complete** | `views/pulse.rs:157-745,1165-1200` (KPI tiles, allocatable-normalized `LineChart` + absolute fallback, accessible table toggle, DRA `resource.k8s.io/*` count, degraded workloads + incidents) | None | 1. `[S]` Add clickable KPI tiles (e.g., clicking `PODS HEALTH` jumps to `:po` with Error Zoom ON; clicking `GPU / DRA` opens `ResourceSlice` table) (`views/pulse.rs:258`). |
| `F-10.3` | Unified Resource Capacity Matrix (Pricing Savings, `% of Alloc`, `Headroom`) | **Bug Found** | `analysis/src/capacity.rs:24-715` (5-level tree), `views/capacity.rs:135-465,844-863` (`% of Alloc`, `Headroom`, stacked bars, pricing savings, CSV/JSON export) | **`BUG-P2-16` (MED)**: `views/capacity.rs:146-156` sums savings over both `Node` and `Pod` `overprovisioned_warning` rows, double-counting savings (~2×) | 1. `[M]` Populate per-container `cpu_usage_m`/`mem_usage_bytes` from `PodMetrics.containers` (`k8s/src/metrics.rs:180`, `capacity.rs:495`).<br>2. `[S]` Add sort toggle (`CPU %`, `Mem %`, `Headroom`, `Waste`) in Capacity Matrix (`views/capacity.rs:220`). |
| `F-10.4` | Graceful Metrics Fallback Chain + Prometheus/Mimir Discovery & mTLS | **Partial** | `k8s/src/metrics.rs:133-720` (`metrics.k8s.io`, 6-ns discovery, Service Proxy, `ExternalPrometheusClient` w/ Basic/Bearer/mTLS, `X-Scope-OrgID`, `cluster_label`), `real_ops.rs:1465-1555`, `views/settings.rs:1495-1538`, `host.rs:4658-4682` | None (spec gap: Settings UI `settings.rs:1495-1538` & `host.rs:4658-4682` only expose URL + `X-Scope-OrgID`, omitting Auth Kind, Basic/Bearer/mTLS secrets, `cluster_label`, and Service override) | 1. `[M]` Expose full Prometheus/Mimir auth form (`None`/`Bearer`/`Basic`/`ClientCert` mTLS, `cluster_label`, `path_prefix`, in-cluster Service override) in Settings (`views/settings.rs:1495`).<br>2. `[S]` Add `Test Connection` button calling `/api/v1/status/buildinfo` (`views/settings.rs:1525`). |
| `F-10.5` | Golden-Signal & PSI/CFS Diagnostics, PVC Stats & Prometheus Alerts | **Verified Complete** | `k8s/src/metrics.rs:345-415,2268-2370` (kubelet FS/PVC/PSI, CFS/OOM, DCGM), `real_ops.rs:1375-1455`, `views/promql.rs:490-750` (Alerts & Kubelet/PSI/CFS tabs, accessible tables) | None | 1. `[M]` Render OOMKill memory-wall chart overlay & firing-alert jump-to-Pod action (`views/promql.rs:545,620`).<br>2. `[S]` Auto-fetch kubelet stats for all visible nodes (up to 8) via a `Fetch All Nodes` button (`views/promql.rs:575`). |
| `F-10.6` | Live Events Viewer (`:ev`), Event Burst Histogram & `Warnings Only` | **Bug Found** | `analysis/src/sweep.rs:1065-1115` (`compute_event_burst_histogram`), `views/pulse.rs:764-865,1211-1290`, `views/inspector.rs:3310-3425`, `views/table.rs` | **`BUG-P2-17` (MED)**: `pulse.rs:1246-1247,1272-1273` clamps events >5m old into `-5m` bucket, causing fake spikes & false `"Burst detected"`; `:ev` table lacks `Warnings Only` & burst chart | 1. `[S]` Reuse `clustivo_analysis::compute_event_burst_histogram` & mount `Warnings Only` + burst `BarChart` header on `:ev` table (`views/table.rs:52`). |
| `F-10.7` | Interactive PromQL Explorer (`Instant\|Range`, Snippets `promql.toml`) | **Bug Found** | `views/promql.rs:95-485` (Instant/Range, window/step, peak-norm `LineChart`, accessible table), `host.rs:3832-3862,4188-4209,7044-7078`, `real_ops.rs:1326-1365`, `store.rs:1684` | **`BUG-P2-07` (HIGH)**: `SavePromQlSnippet`/`DeletePromQlSnippet` never persist to `promql.toml` & GUI never loads `promql.toml`;<br>**`BUG-P2-18` (MED)**: `ApplyPromQlSnippet` ignores active Instant/Range/window/step | 1. `[S]` Add `CoreCommand::LoadPromQlSnippets` / `SavePromQlSnippets` wired to `LocalStore` `promql.toml` (`host.rs:7044`).<br>2. `[M]` Add PromQL metric/label autocomplete dropdown via `/api/v1/label/__name__/values` (`views/promql.rs:96`). |
| `F-10.8` | Synchronized Time-Cursor (`HH:MM:SS UTC`) | **Bug Found** | `views/promql.rs:60-85,795`, `views/timeline.rs:93-127`, `views/logs.rs:313-398,646-699` (±60s highlight/filter + click timestamp to pin), `views/inspector.rs:1125-1135` | **`BUG-P2-22` (LOW)**: `promql.rs:795` exact equality against ticking `ctx.now_ms` clears `-5m`/`-15m`/`-1h` pill highlight after 1s (plus no chart-level cursor scrubbing yet) | 1. `[M]` Render vertical cursor line + interactive click-to-scrub on Pulse & PromQL `LineChart`s (`views/pulse.rs:365`, `views/promql.rs:410`). |

---

## 3. Detailed Bug Catalogue (22 Verified Bugs in `d225182`)

### Critical (`CRIT`)

#### `BUG-P2-01` — Live log ANSI enrichment overwrites `plain_text` with `raw_text` (re-injecting RFC3339 timestamps)
- **Feature:** `F-07.2`, `F-07.3`
- **Locations:** `crates/clustivo-core/src/real.rs:3313-3320`, `crates/clustivo-core/src/real.rs:5461-5468`, `crates/clustivo-k8s/src/logs.rs:1278-1305`, `crates/clustivo-gui/src/views/logs.rs:416-432`, `crates/clustivo-gui/src/host.rs:2760-2766`
- **Root Cause:** `clustivo_k8s::logs::parse_log_line` (`logs.rs:1278-1298`) splits the leading Kubernetes RFC3339 timestamp into `timestamp_rfc3339`, strips ANSI escapes from `body` into `plain_text`, and stores the unsplit line (including timestamp) in `raw_text`. Then `RealCoreBackend` (`real.rs:3313-3320` and `5461-5468`) feeds `line.raw_text` into `strip_and_parse_ansi(source_raw)` and assigns `line.plain_text = plain; line.spans = spans;` — overwriting `plain_text` with the timestamp prepended back onto the message body.
- **Repro Scenario:** Stream logs from any live Pod with `Timestamps` enabled (default). Every rendered line displays `HH:MM:SS` followed by `[pod/container]` followed by `2026-...Z <message>`. Clicking `JSON` on a JSON log line fails `serde_json::from_str` (`views/logs.rs:424`) and displays unformatted text; clicking `Copy Raw` (`host.rs:2762`) copies timestamps; toggling `Timestamps` off still leaves timestamps in the line body.
- **Concrete Fix:** In `k8s/src/logs.rs:1296`, store `body` (timestamp already stripped) in `raw_text` (or strip the leading `line.timestamp_rfc3339` prefix in `real.rs:3313,5461` before calling `strip_and_parse_ansi`).

---

### High (`HIGH`)

#### `BUG-P2-02` — Default Pod Exec (`"auto"` shell) fails 100% of the time in Live mode
- **Feature:** `F-08.2`
- **Locations:** `crates/clustivo-gui/src/state.rs:1479`, `crates/clustivo-gui/src/host.rs:1819-1825`, `crates/clustivo-core/src/real.rs:2010-2026`, `crates/clustivo-k8s/src/exec.rs:245-278`
- **Root Cause:** `TerminalDockState::default()` initializes `selected_shell: "auto"` (`state.rs:1479`). `OpenTerminalForPod` (`host.rs:1820-1821`) translates `"" | "auto"` to `command: Vec::new()`, expecting the backend to expand it via `PodExecOptions::interactive_shell`. However, `RealCoreBackend` (`real.rs:2017-2026`) builds a raw `PodExecOptions { command, ... }` struct literal instead of calling `PodExecOptions::interactive_shell(...)`, and `exec_pod` (`k8s/src/exec.rs:274-278`) rejects empty `options.command` with `AppError::validation("exec command must contain at least one argument")`.
- **Repro Scenario:** Connect to any real cluster, select a Running Pod, and press `s` (or click `Exec` in Inspector/Table) without first manually clicking `bash`/`sh`/`ash` in the Terminal dock. Exec immediately fails with a validation error.
- **Concrete Fix:** Replace the struct literal in `crates/clustivo-core/src/real.rs:2017-2026` with `PodExecOptions::interactive_shell(namespace, pod, (!container.is_empty()).then_some(container), command)` (and align probe order to `bash -> sh -> ash` or `bash -> ash -> sh` as desired, plus add an `"auto"` pill in `views/terminal.rs:332`).

#### `BUG-P2-03` — 409 Conflict "Keep Mine & Force SSA Apply" fails repeatedly with HTTP 409
- **Feature:** `F-06.4`
- **Locations:** `crates/clustivo-gui/src/host.rs:5479-5499`, `crates/clustivo-k8s/src/mutations.rs:60-76,226-235`
- **Root Cause:** `fetch_resource_yaml` (`mutations.rs:70`) strips only `metadata.managedFields`, preserving `metadata.resourceVersion` in the YAML editor. When a concurrent server edit causes HTTP 409 and the user clicks **"Keep Mine & Force SSA Apply"** (`ResolveConflictUseMine`, `host.rs:5479-5499`), Clustivo submits `cm.user_edited_yaml` verbatim with `force_conflicts: true`. In Kubernetes Server-Side Apply, `force=true` overrides field-manager conflicts only—it does NOT override a stale `metadata.resourceVersion`, and `apply_yaml` (`mutations.rs:226-232`) never strips or updates `metadata.resourceVersion`.
- **Repro Scenario:** Open a resource in YAML edit mode, modify the same resource via `kubectl` externally, click `Apply` (triggers 409 Conflict banner), then click `Keep Mine & Force SSA Apply`. The API server rejects it with 409 Conflict again.
- **Concrete Fix:** When `force_conflicts` is `true` in `mutations.rs:226` (or inside `ResolveConflictUseMine` in `host.rs:5488`), strip `metadata.resourceVersion` (or replace it with the refetched `cm.latest_live_yaml`'s `resourceVersion`) before executing `Patch::Apply`.

#### `BUG-P2-04` — Port-Forward `friendly_alias` omits `.localhost`, breaking "Open in Browser" (`NXDOMAIN`)
- **Feature:** `F-09.2`
- **Locations:** `crates/clustivo-gui/src/host.rs:2006`, `crates/clustivo-gui/src/host.rs:2074`, `crates/clustivo-gui/src/views/port_forward.rs:34-48,450-455`
- **Root Cause:** `StartPortForwardForKey` (`host.rs:2006`) and `StartQuickPortForward` (`host.rs:2074`) populate `friendly_alias: Some(key.name)` / `Some(name)` (bare Kubernetes object name such as `"web-api"`). `format_port_forward_urls` (`views/port_forward.rs:42-46`) turns `friendly_alias` directly into `http://<alias>:<port>`, producing `http://web-api:54321` instead of RFC 6761 `http://web-api.localhost:54321`.
- **Repro Scenario:** Press `f` on any Pod or Service (or use the `:pf` Quick Create bar), then click `Open in Browser`. The browser navigates to `http://<name>:<port>` and fails DNS lookup.
- **Concrete Fix:** Normalize `friendly_alias` in `format_port_forward_urls` (`views/port_forward.rs:42`) (or at creation in `host.rs:2006,2074`): if the alias has no dot (single DNS label), append `.localhost` (`format!("{alias}.localhost")`).

#### `BUG-P2-05` — Control Plane Health Strip falsely renders red `/livez FAIL` & `/readyz FAIL` on `NotVisible` (403/404)
- **Feature:** `F-10.1`
- **Locations:** `crates/clustivo-gui/src/views/pulse.rs:62-84`, `crates/clustivo-k8s/src/control_plane.rs:53-58,86-90`, `crates/clustivo-types/src/metrics.rs:141-167`
- **Root Cause:** On RBAC 403 or HTTP 404, `ControlPlaneProber` (`control_plane.rs:86-90`) sets `livez_state: Some(ControlPlaneProbeState::NotVisible)` and `livez_ok: false`. Although `ControlPlaneHealth` provides `effective_livez_state()` and `effective_readyz_state()` (`metrics.rs:141-167`), `views/pulse.rs:62-84` ignores those methods and switches solely on the `cp.livez_ok` / `cp.readyz_ok` booleans.
- **Repro Scenario:** Connect to a cluster where the user lacks RBAC for `/livez` or `/readyz` (403 Forbidden). The Control Plane strip shows bright red `/livez FAIL` and `/readyz FAIL` pills despite zero failing probes.
- **Concrete Fix:** Match on `cp.effective_livez_state()` and `cp.effective_readyz_state()` in `views/pulse.rs:62-84`, rendering `ControlPlaneProbeState::NotVisible` with `theme.k8s.neutral` and label `"/livez Not visible"` / `"/readyz Not visible"`.

#### `BUG-P2-06` — `include_init_containers` hardcoded `false` across all GUI log-stream entry points
- **Feature:** `F-07.1`
- **Locations:** `crates/clustivo-gui/src/host.rs:1672,1728,3469,3509`, `crates/clustivo-gui/src/views/logs.rs:86-295`, `crates/clustivo-k8s/src/logs.rs:1194-1210`
- **Root Cause:** Although `LogStreamSpec.include_init_containers` and `k8s/src/logs.rs:1194` implement init-container log fan-out, `LogDockState` has no `include_init_containers` boolean, `views/logs.rs` renders no toggle button, and all four `CoreCommand::StartLogStream` dispatch sites in `host.rs` hardcode `include_init_containers: false`.
- **Repro Scenario:** Inspect a Pod failing in `Init:CrashLoopBackOff` and press `l` to view logs. Only main containers are queried; init-container logs cannot be streamed from the GUI.
- **Concrete Fix:** Add `include_init_containers: bool` (plus optional container filter) to `LogDockState`, expose an `Init Containers` toggle in `views/logs.rs`, and wire it into all four `StartLogStream` call sites in `host.rs`.

#### `BUG-P2-07` — PromQL snippets (`promql.toml`) are never loaded on startup or persisted on save/delete
- **Feature:** `F-10.7`
- **Locations:** `crates/clustivo-gui/src/host.rs:7044-7078`, `crates/clustivo-gui/src/state.rs:2497`, `crates/clustivo-core/src/real_ops.rs:1326-1335`, `crates/clustivo-platform/src/store.rs:1684`
- **Root Cause:** `SavePromQlSnippet` and `DeletePromQlSnippet` (`host.rs:7044-7078`) only mutate `gui.promql_snippets` in memory and emit no `CoreCommand`. Meanwhile `GuiState::new` (`state.rs:2497`) seeds `default_promql_snippets()` without ever reading `promql.toml`, even though `RealCoreBackend::load_promql_snippets` / `save_promql_snippets` (`real_ops.rs:1326-1335`) already exist.
- **Repro Scenario:** Save a custom snippet in PromQL Explorer (or edit `promql.toml` externally), restart Clustivo, and open PromQL Explorer. The saved snippet is gone and disk edits are ignored.
- **Concrete Fix:** Add `CoreCommand::LoadPromQlSnippets` / `CoreCommand::SavePromQlSnippets(Vec<SavedPromQlSnippet>)` + `CoreEvent::PromQlSnippetsLoaded`, dispatch load on startup in `host.rs`, and dispatch save from `SavePromQlSnippet` / `DeletePromQlSnippet`.

#### `BUG-P2-08` — `+ New Manifest` Draft-Manifest mode hides Dry-Run Diff and stalls OpenAPI Docs
- **Feature:** `F-06.8`, `F-06.4`, `F-06.7`
- **Locations:** `crates/clustivo-gui/src/views/inspector.rs:42-151`, `crates/clustivo-gui/src/state.rs:5456`, `crates/clustivo-gui/src/host.rs:3041-3056`
- **Root Cause:** When `+ New Manifest` (`StartBlankManifest` / `InsertYamlTemplate` with closed inspector) opens the drawer, `gui.inspector.key` is `None`. `inspector.rs:42-151` renders a special draft branch that hardcodes `.child(render_yaml(ctx, &draft_key, ro))` with no tab bar and no `InspectorTab::Diff` branch. When `CoreEvent::DryRunResult` succeeds, `state.rs:5456` sets `self.inspector.tab = InspectorTab::Diff`, which `inspector.rs:146` ignores—so the dry-run diff is completely invisible. Additionally, `GuiAction::ToggleOpenApiDocs` (`host.rs:3044`) requires `gui.inspector.key.clone()`, so clicking `OpenAPI Docs` in Draft-Manifest mode leaves the side panel permanently stuck on `"Loading /openapi/v3 schema documentation…"`.
- **Repro Scenario:** Open `+ New Manifest` -> choose `Deployment (Hardened)` -> click `Dry-Run` (toast says passed, no diff appears) or click `OpenAPI Docs` (panel stays stuck loading).
- **Concrete Fix:** In `inspector.rs:140-151`, add `YAML` / `Diff` tabs and dispatch `render_diff(ctx, &draft_key)` when `gui.inspector.tab == InspectorTab::Diff`; in `host.rs:3041-3056`, parse `apiVersion` and `kind` from `gui.inspector.yaml_draft` when `gui.inspector.key` is `None`.

---

### Medium (`MED`)

#### `BUG-P2-09` — Ingress `IngressClassName` leaks stale `Service.type` & is skipped in `SyncFormToYaml`
- **Feature:** `F-06.9`
- **Locations:** `crates/clustivo-gui/src/state.rs:2849-2860`, `crates/clustivo-gui/src/views/inspector.rs:1544-1565`, `crates/clustivo-gui/src/host.rs:5341-5356`
- **Root Cause:** The Ingress form (`inspector.rs:1544`) reuses `gui.widgets.form_service_type_edit` for `IngressClassName`, but `sync_form_from_inspector_yaml()` (`state.rs:2849-2860`) never initializes `widgets.form_service_type_edit` for the `StructuredResourceForm::Ingress` arm (only for `Service`). Furthermore, `SyncFormToYaml` (`host.rs:5341-5356`) does not copy `widgets.form_service_type_edit.text` into `ingress_class`.
- **Repro Scenario:** Open a `Service` (Form tab sets `form_service_type_edit = "ClusterIP"`), then open an `Ingress` (`ingressClassName: traefik`) and switch to Form tab. The `Class` input erroneously displays `"ClusterIP"` instead of `"traefik"`.
- **Concrete Fix:** In `state.rs:2855`, set `self.widgets.form_service_type_edit = rune::TextEdit::new(ingress_class.clone());` and in `host.rs:5341`, read `form_service_type_edit.text.trim()` into `*ingress_class`.

#### `BUG-P2-10` — Audit Dock shows duplicate entries on Refresh and hardcodes `ok: true`
- **Feature:** `F-06.6`
- **Locations:** `crates/clustivo-gui/src/state.rs:5474`, `crates/clustivo-gui/src/state.rs:5678-5699`
- **Root Cause:** `CoreEvent::MutationCompleted` (`state.rs:5474`) pushes an in-memory `AuditEntry` with GUI `now_epoch_ms()` and summary-only text (no diff). When `LoadAuditHistory` returns `CoreEvent::AuditHistoryReady` (`state.rs:5678-5699`), deduplication checks `e.timestamp_epoch_ms == item.created_at_epoch_ms`—which differs by milliseconds from the SQLite write timestamp—inserting a duplicate row for every mutation done in the current session. Line `5692` also hardcodes `ok: true`.
- **Repro Scenario:** Apply a YAML edit, open the Audit dock (1 row without diff), click `Refresh` (`LoadAuditHistory`). Two rows now appear for the same Apply (one without diff, one with diff).
- **Concrete Fix:** Replace `self.audit_log` (preserving in-memory `ok: false` SafetyGuard blocks) from authoritative SQLite rows in `AuditHistoryReady`, or return the SQLite row ID / `created_at_epoch_ms` inside `MutationCompleted`.

#### `BUG-P2-11` — Streaming logs for `CronJob` fails with HTTP 404 (falls through to `Deployment`)
- **Feature:** `F-07.1`
- **Locations:** `crates/clustivo-k8s/src/logs.rs:1126-1137`, `crates/clustivo-gui/src/views/inspector.rs:3817`
- **Root Cause:** `inspector.rs:3817` includes `"CronJob"` in `supports_logs`, dispatching `LogTarget::Workload { kind: "CronJob", name }`. In `k8s/src/logs.rs:1126-1137`, `resolve_workload_selector` handles Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and Service, falling through `_ => ("apps", "v1", "deployments")` for `CronJob`.
- **Repro Scenario:** Open any `CronJob` in the Inspector -> Actions tab -> click `Logs`. Backend requests `apps/v1 Deployment/<cronjob-name>` and fails with 404 Not Found.
- **Concrete Fix:** Add a `"cronjob" | "cronjobs"` branch in `resolve_workload_selector` (`k8s/src/logs.rs:1126`) that reads `batch/v1 CronJob` -> `spec.jobTemplate.spec.template.metadata.labels` (or lists Jobs owned by the CronJob and aggregates their Pods).

#### `BUG-P2-12` — Logs `Tail: 1k / 5k` selector never fetches more than 200 historical lines from Kubernetes
- **Feature:** `F-07.3`
- **Locations:** `crates/clustivo-gui/src/views/logs.rs:21,159-175`, `crates/clustivo-gui/src/host.rs:1669,1725,3466,3506`
- **Root Cause:** `views/logs.rs:21` stores the tail limit in a process-global `static LOG_TAIL_LIMIT: AtomicUsize` that only slices already-buffered lines locally, while `host.rs:1669,1725` hardcode `tail_lines: Some(200)` in `LogStreamSpec`.
- **Repro Scenario:** Open logs for a noisy Pod with 2,000 lines of history and click `Tail: 5k`. Only the 200 lines initially fetched from the API server are ever available unless new lines arrive later.
- **Concrete Fix:** Move `tail_limit: usize` onto `LogDockState`, pass `Some(gui.logs.tail_limit as i64)` in `LogStreamSpec.tail_lines`, and restart the stream when the user increases the tail window.

#### `BUG-P2-13` — Custom Node Debug / Ephemeral Debug container image input is never rendered in UI
- **Feature:** `F-08.4`
- **Locations:** `crates/clustivo-gui/src/widgets.rs:36,160`, `crates/clustivo-gui/src/host.rs:1888,3603`, `crates/clustivo-gui/src/views/terminal.rs:229-250`
- **Root Cause:** `widgets.debug_image_edit` is initialized in `widgets.rs:160` (`"nicolaka/netshoot:latest"`) and read by `OpenNodeDebugShell` (`host.rs:1888`) and `AttachDebugContainer` (`host.rs:3603`), but zero `TextInput` widgets in `crates/clustivo-gui/src/views/**` bind to `debug_image_edit`.
- **Repro Scenario:** In an air-gapped cluster using an internal mirror (e.g., `registry.corp.local/netshoot:1.0`), try to launch `+ Node Debug` or `Debug Container`. There is no UI field to override `nicolaka/netshoot:latest`.
- **Concrete Fix:** Render a compact `TextInput::new(&gui.widgets.debug_image_edit)` (in `views/terminal.rs` status bar or inside the Node Debug / Ephemeral Debug launch confirmation modal).

#### `BUG-P2-14` — Deleting saved Port-Forward presets doesn't persist to SQLite & `StartPortForwardForKey` hardcodes port `8080`
- **Feature:** `F-09.1`
- **Locations:** `crates/clustivo-gui/src/views/port_forward.rs:254-262`, `crates/clustivo-platform/src/store.rs:582`, `crates/clustivo-gui/src/host.rs:1982-1991`, `crates/clustivo-gui/src/views/inspector.rs:3819`
- **Root Cause:** (a) Clicking `×` on a saved preset (`views/port_forward.rs:257-260`) mutates `gui.saved_port_forwards` in RAM without sending a `CoreCommand` to call `LocalStore::delete_port_forward` (`store.rs:582`). (b) `StartPortForwardForKey` (`host.rs:1982-1991`) hardcodes port `8080` for all Services and Pods, and maps non-Service kinds (including `Deployment`/`StatefulSet`, which `inspector.rs:3819` marks as `supports_pf`) to `PortForwardTarget::Pod { name: key.name, remote_port: 8080 }`.
- **Repro Scenario:** (a) Save a preset, click `×`, restart Clustivo—the deleted preset returns. (b) Press `f` on a Service exposing port `80` or on a Deployment `web`—forwarding fails or targets wrong port `8080`.
- **Concrete Fix:** Add `CoreCommand::DeletePortForwardPreset(PortForwardId)` calling `store.delete_port_forward`; in `StartPortForwardForKey`, read the first exposed port from `summary_json`/`raw_json` and resolve Deployments/StatefulSets to a ready child Pod (or matching Service).

#### `BUG-P2-15` — Service `EndpointSlice` resolution matches `targetPort` name instead of `ServicePort.name`
- **Feature:** `F-09.2`
- **Locations:** `crates/clustivo-k8s/src/portforward.rs:614-656`
- **Root Cause:** `resolve_target_pod` extracts `target_port_name` from `sp.target_port` (`portforward.rs:624-628`) but discards `sp.name` (the Service port's own name). In Kubernetes, `EndpointSlice.ports[].name` is populated from `Service.spec.ports[].name`, not `targetPort`. On a multi-port Service where `ServicePort { name: "http", port: 80, targetPort: "app-http" }` is preceded by another port (e.g., `metrics: 9090`), `ports.iter().find(...)` (`portforward.rs:640-650`) misses and falls back to `ports.first()`, forwarding to port `9090` instead of `8080`.
- **Repro Scenario:** Port-forward a multi-port Service on port `80` (`name: "web"`, `targetPort: "container-http"`) when `EndpointSlice.ports[0]` is `metrics: 9090`. Traffic is forwarded to port `9090`.
- **Concrete Fix:** Save `service_port_name = sp.name.clone()` at `portforward.rs:618` and match `p.name.as_deref() == service_port_name.as_deref()` (before checking `target_port_name` or `target_port_num`) when selecting `slice_port`.

#### `BUG-P2-16` — Capacity Matrix double-counts `EST. MONTHLY SAVINGS` across `Node` and `Pod` levels
- **Feature:** `F-10.3`
- **Locations:** `crates/clustivo-gui/src/views/capacity.rs:146-156,844-863`, `crates/clustivo-analysis/src/capacity.rs:475-483,526-532`
- **Root Cause:** `append_cluster_capacity` marks BOTH overprovisioned `Pod` rows (`capacity.rs:475`) AND their aggregated parent `Node` rows (`capacity.rs:526`) with `overprovisioned_warning = true`. `views/capacity.rs:146-156` filters `gui.capacity_rows` on `r.overprovisioned_warning` without restricting to a single hierarchy level (e.g., `CapacityRowLevel::Pod`), summing each Pod's wasted CPU/memory once on the Pod row and a second time on its parent Node row.
- **Repro Scenario:** Open Capacity Matrix on a cluster with overprovisioned pods on a node. Both the node and its pods have `overprovisioned_warning = true`, inflating `EST. MONTHLY SAVINGS` by ~2× and overstating the `OVERPROVISIONED` count.
- **Concrete Fix:** Filter `overprov` in `views/capacity.rs:146-156` to `r.level == CapacityRowLevel::Pod && r.overprovisioned_warning` when computing the savings total and pod waste count.

#### `BUG-P2-17` — Pulse Event Burst Histogram clamps all >5m-old events into `-5m`, causing false `"Burst detected"` alerts
- **Feature:** `F-10.6`
- **Locations:** `crates/clustivo-gui/src/views/pulse.rs:1211-1285`, `crates/clustivo-gui/src/views/table.rs:52`
- **Root Cause:** `compute_pulse_event_burst` (`pulse.rs:1246-1247` and `1272-1273`) computes `idx = (N_BUCKETS - 1).saturating_sub(age_buckets.min(N_BUCKETS - 1))` over 6 one-minute buckets (`-5m..now`). Every Kubernetes Event between 5 and 60 minutes old gets clamped into bucket `0` (`-5m`), producing a huge artificial spike in `-5m` that satisfies `peak >= 3 && peak >= avg * 2.0` (`pulse.rs:1280`) and triggers a false `"Burst detected"` badge. Additionally, the dedicated `:ev` Events table (`views/table.rs`) renders neither the `Warnings Only` toggle nor the burst histogram.
- **Repro Scenario:** Open Cluster Pulse on any cluster with ≥3 normal events older than 5 minutes. The `-5m` bar spikes and displays `"Burst detected"`.
- **Concrete Fix:** Skip events where `now_ms - ev_ts >= (N_BUCKETS as i64) * BUCKET_MS` (or reuse `clustivo_analysis::compute_event_burst_histogram` from `analysis/src/sweep.rs:1065`), and mount the `Warnings Only` + burst `BarChart` header strip when `gui.active_kind.kind == "Event"` in `views/table.rs`.

#### `BUG-P2-18` — Clicking a PromQL snippet ignores active `Instant | Range`, window, and step settings
- **Feature:** `F-10.7`
- **Locations:** `crates/clustivo-gui/src/host.rs:4188-4209`, `crates/clustivo-gui/src/host.rs:3832-3862`
- **Root Cause:** `GuiAction::RunPromQlQuery` (`host.rs:3832-3862`) honors `gui.promql_window_mode`, `gui.promql_range_secs`, and `gui.promql_step_secs`, whereas `GuiAction::ApplyPromQlSnippet` (`host.rs:4188-4209`) hardcodes `kind: PromQlQueryKind::Range, start_epoch_ms: None, end_epoch_ms: None, step_secs: Some(60)`.
- **Repro Scenario:** Select `Instant` mode (or `24h` / `5m` step) in PromQL Explorer, then click any saved snippet pill. The query executes as a `Range` query with default step `60s`.
- **Concrete Fix:** Extract a shared helper `build_promql_query_spec(gui, cid, query)` used by both `RunPromQlQuery` and `ApplyPromQlSnippet`.

---

### Low (`LOW`)

#### `BUG-P2-19` — `+ New Manifest` launcher modal omits cluster-aware API dimming and Read-Only guard
- **Feature:** `F-06.8`
- **Locations:** `crates/clustivo-gui/src/shell.rs:2909-2923`, `crates/clustivo-gui/src/views/inspector.rs:2376-2394`
- **Root Cause:** Unlike the inline Templates panel (`inspector.rs:2376-2394`), `shell.rs:2909-2923` renders all 36 template buttons at full opacity with no `(API N/A)` indicator when `!tpl.supported_in_cluster` and without disabling in Read-Only mode.
- **Repro Scenario:** Open `+ New Manifest` on a cluster without Gateway API or cert-manager CRDs; unsupported templates appear identical to supported ones.
- **Concrete Fix:** Apply `.opacity(if tpl.supported_in_cluster { 1.0 } else { 0.45 })`, `(API N/A)` suffix, and `.disabled(read_only)` in `shell.rs:2909-2923`.

#### `BUG-P2-20` — GUI TTY encoder uses single-pass bracketed-paste sanitization & lacks `F1..F12` arms
- **Feature:** `F-08.1`
- **Locations:** `crates/clustivo-gui/src/host.rs:7814-7876`, `crates/clustivo-terminal/src/emulator.rs:173-175`
- **Root Cause:** `encode_key_event_to_tty_with_modes` (`host.rs:7865`) calls `.replace("\x1b[201~", "").replace("\x1b[200~", "")` once (allowing nested re-assembly like `\x1b[20\x1b[201~1~` to reconstruct `\x1b[201~`, whereas `emulator.rs:173-175` uses an iterative `while` loop), and omits `F1..F12` key encoding despite its doc comment (`host.rs:7815`).
- **Repro Scenario:** Paste a crafted string containing `\x1b[20\x1b[201~1~` in Raw TTY mode with bracketed paste enabled, or press `F10` in `htop`.
- **Concrete Fix:** Delegate paste wrapping to `clustivo_terminal::emulator::encode_bracketed_paste` and map Rune function-key variants in `encode_key_event_to_tty_with_modes`.

#### `BUG-P2-21` — `OpenLocalShell` ignores user's resized terminal dimensions
- **Feature:** `F-08.3`
- **Locations:** `crates/clustivo-gui/src/host.rs:1857-1878`
- **Root Cause:** `OpenLocalShell` (`host.rs:1875`) passes `size: TerminalSize::default()` (`80x24`) rather than `TerminalSize { cols: gui.terminal.cols, rows: gui.terminal.rows }` (unlike `OpenTerminalForPod` at `host.rs:1850`).
- **Repro Scenario:** Resize the terminal dock to `160x42`, then click `+ Local Shell`. The new shell spawns at `80x24` until manually resized again.
- **Concrete Fix:** Pass `size: TerminalSize { cols: gui.terminal.cols, rows: gui.terminal.rows }` in `host.rs:1875`.

#### `BUG-P2-22` — PromQL Time-Cursor relative buttons (`-5m`/`-15m`/`-1h`) lose active highlight after 1 second
- **Feature:** `F-10.8`
- **Locations:** `crates/clustivo-gui/src/views/promql.rs:80-83,795`
- **Root Cause:** `cursor_btn` checks `ctx.gui.synced_time_cursor_ms == ts` where `ts` is `Some(ctx.now_ms - 300_000)`. As `ctx.now_ms` ticks every second, exact equality fails immediately after the click.
- **Repro Scenario:** Open PromQL Explorer and click `-5m`. The button briefly highlights and turns inactive 1 second later.
- **Concrete Fix:** Match within a small tolerance (e.g., `(cur - target).abs() <= 5_000`) or track the selected relative preset alongside `synced_time_cursor_ms`.

---

## 4. Top 10 Highest-ROI Feature Upgrades for Pillars 6–10

| Rank | Feature(s) | Upgrade Proposal | User Impact | Effort | Key Files |
| :---: | :---: | :--- | :---: | :---: | :--- |
| **1** | `F-07.1`, `F-07.2`, `F-07.3` | **Unified Logs Dock Upgrade:** Fix timestamp overwrite (`BUG-P2-01`), add `Init Containers` toggle + per-container pills, sync `Tail: 200/1k/5k` to `LogStreamSpec.tail_lines`, and render `ERROR`/`WARN`/`INFO` severity pills + ANSI background/bold spans | Very High | **S** | `real.rs:3313`, `host.rs:1669`, `views/logs.rs:100,410,730` |
| **2** | `F-10.4` | **Full External Prometheus / Mimir Auth & Service Override UI in Settings:** Expose `PrometheusAuthKind` (`None`/`Bearer`/`Basic`/`ClientCert` mTLS), keychain secret input, `cluster_label`, `path_prefix`, in-cluster Service override, and a `Test Connection` button | Very High | **M** | `views/settings.rs:1495`, `host.rs:4658`, `real_ops.rs:1465` |
| **3** | `F-09.1`, `F-09.2` | **Smart Port-Forwarding & Persistent Presets:** Auto-detect actual Service/Container port (zero hardcoded `8080`), fix `*.localhost` alias (`BUG-P2-04`) and `EndpointSlice` port matching (`BUG-P2-15`), wire SQLite preset deletion, and add proactive Pod rollout rebind | Very High | **M** | `host.rs:1982`, `views/port_forward.rs:42,257`, `portforward.rs:342,618` |
| **4** | `F-08.1`, `F-08.2`, `F-08.4` | **Zero-Friction Pod Exec & Auto-Sizing Terminal:** Fix `"auto"` shell (`BUG-P2-02`), render `debug_image_edit` input (`BUG-P2-13`), and measure dock pixel dimensions to auto-send `ResizeTerminal` instead of 3-preset manual cycling | High | **M** | `real.rs:2017`, `views/terminal.rs:230,407` |
| **5** | `F-10.7` | **Persistent `promql.toml` Sync + Metric Name Autocomplete:** Persist/load PromQL snippets via `LocalStore` (`BUG-P2-07`), honor Instant/Range/window/step on snippet click (`BUG-P2-18`), and query `/api/v1/label/__name__/values` for inline metric autocomplete | High | **M** | `host.rs:4188,7044`, `views/promql.rs:96`, `real_ops.rs:1326` |
| **6** | `F-06.4`, `F-06.8` | **True 3-Way Conflict Auto-Merge + Full Draft-Manifest Diff/OpenAPI Support:** Strip stale `resourceVersion` on force-apply (`BUG-P2-03`), compute 3-way hunk merges (`base`/`mine`/`live`), and add `YAML`/`Diff` tabs + draft OpenAPI lookup to `+ New Manifest` (`BUG-P2-08`) | High | **M** | `mutations.rs:226`, `inspector.rs:140,2482`, `host.rs:3044,5488` |
| **7** | `F-06.3`, `F-06.7` | **YAML Editor Power-Up (Match Jump, Replace, Format & OpenAPI Insert):** Add Next/Prev match navigation & Replace to `FindBar`, 1-click YAML Format, and click-to-insert field/enum snippets from the OpenAPI v3 side panel | High | **M** | `views/inspector.rs:2125,5095` |
| **8** | `F-10.8` | **Interactive Chart Time-Cursor Scrubbing:** Draw a synchronized vertical crosshair on Pulse and PromQL `LineChart`s with click-to-pin timestamps that live-filter Timeline and Logs (`±60s`) | High | **M** | `views/pulse.rs:365`, `views/promql.rs:410`, `views/logs.rs:646` |
| **9** | `F-06.6` | **One-Click Audit Trail Revert & Full Mutation Diff Coverage:** Fix Audit deduplication (`BUG-P2-10`), attach before/after YAML diffs for Delete/Restart/Drain/Helm mutations, and add a `Revert to Before-YAML` button (routed through Dry-Run + SafetyGuard) | Medium-High | **M** | `safety.rs:1080`, `shell.rs:2540`, `state.rs:5678` |
| **10** | `F-10.3`, `F-10.6` | **Per-Container Live Usage in Capacity Matrix & Dedicated `:ev` Burst Header:** Fix Capacity savings double-counting (`BUG-P2-16`), propagate per-container `PodMetrics` into `Container` rows, fix Pulse burst windowing (`BUG-P2-17`), and add `Warnings Only` + burst `BarChart` to `:ev` table | Medium-High | **S** | `views/capacity.rs:146`, `k8s/src/metrics.rs:180`, `views/pulse.rs:1246`, `views/table.rs:52` |

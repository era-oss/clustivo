# Deep Feature Audit — Part 3 (Pillars 11–15: `F-11.1` through `F-15.4`)

> **Audit Scope:** Every feature individually in Pillars 11–15 of `docs/FEATURES.md` — **29 distinct features** (`F-11.1`–`F-11.10` [10], `F-12.1`–`F-12.5` [5], `F-13.1`–`F-13.7` [7], `F-14.1`–`F-14.3` [3], `F-15.1`–`F-15.4` [4]), audited line-by-line on HEAD `2dfdb52` with zero skipping or grouping.
> **Method:** Specification-to-production-code trace across `clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui` (`src/` and `tests/`).

---

## Executive Summary

### Verdict & Defect Tally

| Pillar | Feature Range | Features | `COMPLETE & VERIFIED` | `WORKS WITH GAPS / BUGS` | `PARTIAL / SCOPED` | Concrete `BUG`s | Concrete `GAP`s | Total Items |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pillar 11** — Topology, Heatmap, Reachability & Timeline | `F-11.1`–`F-11.10` | 10 | 1 | 9 | 0 | 13 | 18 | 31 |
| **Pillar 12** — Helm v3/v4 & GitOps (Argo CD / Flux) | `F-12.1`–`F-12.5` | 5 | 0 | 4 | 1 | 6 | 11 | 17 |
| **Pillar 13** — Sanitizer, Triage, RBAC, Upgrade, IAM, Trivy & Policy | `F-13.1`–`F-13.7` | 7 | 1 | 6 | 0 | 5 | 12 | 17 |
| **Pillar 14** — Local-First FinOps & Rightsizing | `F-14.1`–`F-14.3` | 3 | 0 | 3 | 0 | 7 | 5 | 12 |
| **Pillar 15** — Plugins, Ask-First AI, Read-Only MCP & WASM ABI | `F-15.1`–`F-15.4` | 4 | 0 | 3 | 1 | 11 | 5 | 16 |
| **Total (Pillars 11–15)** | **`F-11.1`–`F-15.4`** | **29** | **2** | **25** | **2** | **42** | **51** | **93** |

> **Highest-Severity Production Bugs Discovered (Fix Before Tagging `v0.1.0`):**
> 1. **`BUG-15.3-1` (CRITICAL SECURITY — `clustivo-core/src/mcp.rs:568-634`):** Local MCP server enforces `Host`, `Origin`, and OS-CSPRNG Bearer token authentication **only** when the request starts with `POST ` or `GET `; raw TCP newline-delimited JSON-RPC completely bypasses Bearer auth.
> 2. **`BUG-13.6-1` (HIGH — `clustivo-gui/src/host.rs:3551` + `clustivo-core/src/security.rs:68, 212`):** GUI Trivy image scan hardcodes `include_sbom: true`, forcing `--format cyclonedx` which always returns `critical=0, high=0, items=[]` — GUI image scans never report CVEs.
> 3. **`BUG-13.7-1` (HIGH — `clustivo-gui/src/views/security.rs:391`, `host.rs:4058, 4095` vs `clustivo-core/src/real_ops.rs:1633-1639`):** GUI dispatches pack ID `"default-guardrails"`, while backend built-in pack ID is `"builtin-pss-restricted"` (accepting only `"" | "default" | "builtin-pss-restricted"`). Clicking "Run Default Guardrail Pack" always fails with `NotFound`, and `ExportSarifPack` silently drops all policy violations.
> 4. **`BUG-11.2-1` (HIGH — `clustivo-gui/src/host.rs:1941-1944` + `views/topology.rs:629`):** Toggling Blast Radius in the default topology view (`ego_hops == 0`) highlights zero nodes because `ego_center` is `None` when `BuildTopology` runs, and unrelated nodes are never dimmed.
> 5. **`BUG-11.4-1` (HIGH — `clustivo-gui/src/state_models.rs:1018-1035`):** `export_topology_png` draws solid colored placeholder bars (`fill_rect`) instead of text glyphs — exported PNGs contain zero readable resource names or group titles.
> 6. **`BUG-15.2-1` (HIGH — `clustivo-core/src/ai_acp.rs:463` + `views/ai_panel.rs` + `views/settings.rs`):** `run_ai_prompt_inner` rejects requests unless `ai_config.enabled == true`, yet there is no UI toggle to enable AI, select provider, configure endpoint URL, or save a BYOK API key to Keychain.
> 7. **`BUG-15.1-1` / `BUG-11.10-3` (HIGH — `clustivo-gui/src/state.rs:2189` vs `clustivo-core/src/real_ops.rs:1873-1879`):** GUI seeds `kubectl-neat` and `kubeshark-tap` in memory, but `RealCoreBackend` loads plugins strictly from `plugins.toml` on disk — clicking "Kubeshark" or default Settings plugins fails with `NotFound` on fresh installs.

---

### Top 10 Highest-ROI Quick-Win Upgrades Across Pillars 11–15

| Rank | Feature | Quick-Win Upgrade (`[Quick Win - S]`) | Primary Crate(s) | Impact |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `F-15.3` | Require Bearer auth on all MCP connections (reject raw unauthenticated TCP or enforce token header/envelope) + fix `namespace_opt_allowed` to enforce `allow_cluster_scoped` even when `allowed_namespaces` is empty + display `:{port}` and copyable Bearer token in Settings. | `clustivo-core`, `clustivo-gui` | Closes critical local auth bypass and makes MCP immediately usable from Settings. |
| **2** | `F-13.6` | Add a CVE / SBOM / Both scan mode toggle (defaulting to CVE JSON scan, or running both JSON + CycloneDX) in `views/security.rs` and `host.rs:3551` instead of hardcoding `include_sbom: true`. | `clustivo-gui`, `clustivo-core` | Restores real Trivy CVE detection in GUI image scans in ~20 LOC. |
| **3** | `F-13.7` | Align built-in policy pack ID (`"builtin-pss-restricted"` or accept `"default-guardrails"` alias in `real_ops.rs:1636` and `1674`) and wire `ExportSarifPack` to save via `perform_atomic_export`. | `clustivo-core`, `clustivo-gui` | Unbreaks Default Guardrail Pack execution and SARIF policy export immediately. |
| **4** | `F-11.2` | Make `ToggleTopologyBlastRadius` compute blast radius directly from `topology_selected_node_id` (or dispatch `BuildTopology` with blast center) and dim non-blast nodes (`opacity: 0.18`) in `views/topology.rs:629`. | `clustivo-gui`, `clustivo-analysis` | Makes Blast Radius highlighting actually work in the default topology map. |
| **5** | `F-11.5` | Render `cs.node_topology` (already computed by `CoreCommand::BuildNodeTopology` via `clustivo_analysis::build_node_topology`) in `views/topology.rs:render_node_topology` instead of duplicating inline logic with fabricated 4-CPU/16-GB fallbacks; surface taints, conditions, GPU, and DRA pills. | `clustivo-gui` | Eliminates fabricated capacities and exposes rich node intelligence already computed in `clustivo-analysis`. |
| **6** | `F-11.6` | Switch `views/heatmap.rs` to consume `clustivo_analysis::heatmap::{build_pod_heatmap, build_node_heatmap}` with a custom label `TextInput`, namespace scoping, `"n/a"` for missing metrics, and `+N more` pagination. | `clustivo-gui` | Fixes false-green `0%` metrics, silent 120-tile truncation, and unlocks arbitrary label grouping. |
| **7** | `F-13.3` | Replace substring matching in `views/rbac.rs:88-127` with `clustivo_analysis::rbac::who_can` and render `detect_rbac_escalation_risks` badges (`RBAC-ESCALATE`, `RBAC-EXEC`). | `clustivo-gui`, `clustivo-analysis` | Fixes false negatives where `"delete pods"` misses `cluster-admin` and `*` wildcard roles. |
| **8** | `F-15.1` | Seed built-in default plugins (`kubectl-neat`, `kubeshark-tap`) as fallback in `clustivo-core/src/plugins.rs` (or write starter `plugins.toml` on first run) and add a dedicated `MutationAction::RunPlugin` audit variant. | `clustivo-core`, `clustivo-types` | Fixes out-of-the-box `NotFound` errors on Kubeshark and starter plugins. |
| **9** | `F-11.10` | Fix `histogram_quantile(0.95, ...)` in `clustivo-k8s/src/metrics.rs:917-943` (or rename field to `p99_latency_ms`) and display latency alongside RPS & error rate on topology edge badges in `views/topology.rs:514-527`. | `clustivo-k8s`, `clustivo-gui` | Fixes p99/p95 metric mislabeling and exposes latency on live traffic edges. |
| **10** | `F-15.4` | Replace hand-rolled line parser in `clustivo-core/src/wasm_abi.rs:97-157` with `toml::from_str` (`serde`) and enforce strictly ascending non-custom WASM section order in `verify_wasm_binary_header`. | `clustivo-core` | Fixes multi-line TOML arrays, inline comments, and table-overwrite bugs cleanly. |

---

## Pillar 11 — 4-Layout Resource Map, Node Topology, Pod Heatmap, Reachability Matrix & Change Timeline (`F-11.1`–`F-11.10`)

### `F-11.1` — GPU-Accelerated 4-Layout Resource Map (`:topo`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/topology.rs:9-16` (`TopologyLayoutKind`), `47-99` (`TopologyNode`, `TopologyEdge`, `TopologyGroupBox`, `TopologyGraph`).
   - **Engine:** `crates/clustivo-analysis/src/topology.rs:61-215` (`build_topology`), `690-740` (`layout_architecture`), `815-842` (`layout_lanes`), `845-895` (`layout_grouped`), `898-1009` (`layout_force`, `FORCE_LAYOUT_MAX_NODES = 400` fallback at lines `152-163`).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:2918-2943` (`CoreCommand::BuildTopology` via `spawn_blocking`); `crates/clustivo-core/src/mock.rs:2254-2281`.
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/topology.rs:20-799` (`render`, `build_topology_canvas` using `rune_kit::zoom_pan::Canvas` + `rune::canvas(Shape)`); `crates/clustivo-gui/src/host.rs:1838-1860` (`GuiAction::SetTopologyLayout`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs` (4 layouts + 400-node Force fallback + finite coordinates), `crates/clustivo-gui/tests/visual_layout_audit.rs:145` (`audit_shard_2_topology_and_node_topology`).
3. **Correctness & Edge-Case Audit:**
   - All 4 layout modes execute deterministically, sanitize non-finite coordinates, render smoothly inside `ZoomPan` canvas with directional arrowheads, and auto-fallback `Force` → `Architecture` above 400 nodes with a visible banner.
   - **`GAP-11.1-1` (`crates/clustivo-analysis/src/topology.rs:815-842`):** `layout_lanes` groups nodes strictly by `kind` into single-kind horizontal rows (`lane:{kind}`), NOT "horizontal swimlanes across namespace columns" as specified in `F-11.1`. Multi-namespace clusters lose namespace alignment in `Lanes` mode.
   - **`GAP-11.1-2` (`crates/clustivo-analysis/src/topology.rs:845-895` + `crates/clustivo-gui/src/views/topology.rs:543-582`):** `layout_grouped` only buckets by `gitops_owner` (`argo:*`, `flux:*`) or namespace. It does NOT create nested `app.kubernetes.io/part-of`, Helm release (`app.kubernetes.io/instance` without Argo/Flux labels), or controller owner sub-boxes, does NOT wrap Argo CD `ApplicationSet` outer frames, does NOT render Pod rows inside workload boxes, and has no live quick scale stepper on workload group headers (comment at `views/topology.rs:543` notes an inert badge was removed without wiring a real stepper).
   - **`GAP-11.1-3` (`crates/clustivo-analysis/src/topology.rs:918-925`):** `layout_force` always cold-starts from a fresh circle/spiral seed rather than warm-starting from previous node coordinates on live delta refreshes, causing visual jitter when refreshing in Force mode.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Medium - M]` True Hierarchical Nested Grouping & Live Scale Stepper in `Grouped` Layout** (`clustivo-analysis`, `clustivo-gui`): Emit parent-child `TopologyGroupBox` nesting (`ApplicationSet` → `Application` → Namespace → `part-of`/Helm release → Deployment/StatefulSet with inline `− / +` `ScaleWorkload` stepper gated by `SafetyGuard`).
   - **`[Quick Win - S]` Namespace-Column Aligned Swimlanes in `Lanes` Layout** (`clustivo-analysis`): Assign each namespace a deterministic X-column span in `layout_lanes` so ingress/service/workload/config rows align vertically per namespace.
   - **`[Quick Win - S]` Warm-Start Coordinate Seeding for `Force` Layout** (`clustivo-analysis`, `clustivo-core`): Accept an optional `previous_positions: HashMap<String, (f32, f32)>` in `TopologyOptions` so incremental informer updates settle smoothly with minimal movement.

---

### `F-11.2` — Smart Topology Semantics, Blast Radius & Scale Safeguards

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/topology.rs:82-116` (`MAX_TOPOLOGY_NODES = 1_500` safeguard + `over_limit_namespaces`), `121-149` (`bridge_hidden_kinds`, `compute_blast_radius_indices`), `291-600` (`build_petgraph` semantic edge builder); `crates/clustivo-analysis/src/helpers.rs:223-246` (`is_platform_namespace`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/topology.rs:106-163` (Kind Bridge & Blast Radius buttons), `265-279` (1,500-node safeguard banner), `629-670` (selection halo, hover dimming, double-click & `Enter` open-in-new-tab); `crates/clustivo-gui/src/host.rs:1861-1944`, `3905-3930` (`OpenTopologyNodeInNewTab`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round3_domain_fixes.rs:313` (`dom09_topology_emits_netpol_edges_for_pod_selector_and_match_all`), `crates/clustivo-analysis/tests/analysis_suite.rs` (kind bridging, 1,500-node guard, blast radius).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-11.2-1` (`crates/clustivo-gui/src/host.rs:1941-1944` + `crates/clustivo-analysis/src/topology.rs:138-149`):** `GuiAction::ToggleTopologyBlastRadius` flips `gui.topology_blast_radius` without dispatching `BuildTopology` or computing blast radius client-side. Because `build_topology` only sets `node.in_blast_radius = true` when `opts.ego_center` is `Some(...)`, and clicking a node in the default view (`ego_hops == 0`) does NOT set `topology_ego_center` (`views/topology.rs:644`), toggling **Blast Radius** in the default full map highlights **zero nodes**!
   - **`BUG-11.2-2` (`crates/clustivo-gui/src/views/topology.rs:629`):** Even when `in_blast_radius` is populated (e.g., in Ego mode), unrelated nodes are NOT dimmed (`opacity(if in_ego && in_focus { 1.0 } else { 0.22 })` ignores `topology_blast_radius && !node.in_blast_radius`).
   - **`GAP-11.2-1` (`crates/clustivo-analysis/src/helpers.rs:223-246`):** `is_platform_namespace` is a hardcoded 20-name match list. It does NOT dynamically detect custom Ingress controller or `GatewayClass` controller namespaces from cluster resources as specified in `F-11.2`.
   - **`GAP-11.2-2` (`crates/clustivo-analysis/src/topology.rs:410-599`):** Several `F-11.2`-specified edges are missing from `build_petgraph`:
     - `Gateway` → `HTTPRoute` / `GRPCRoute` / `TCPRoute` / `TLSRoute` (only `HTTPRoute` → `Service` exists).
     - `ServiceAccount` → `RoleBinding` / `ClusterRoleBinding` → `Role` / `ClusterRole` (only `Pod → SA` exists).
     - `PVC` / `PV` → `StorageClass`.
     - `CiliumClusterwideNetworkPolicy` → `Pod`.
     - `Pod` / Workload `envFrom` (`configMapRef` / `secretRef`) and `env[].valueFrom` (`configMapKeyRef` / `secretKeyRef`) — only `volumes` are scanned for ConfigMap/Secret edges!
   - **`GAP-11.2-3` (`crates/clustivo-gui/src/views/topology.rs:265-279` + `host.rs:1866`):** When the `>1,500` safeguard triggers, the banner renders static text with no clickable namespace filter pills and no 1-click "Hide Pods & ReplicaSets" button (`ToggleTopologyKindBridging` only hides `"ReplicaSet"`, never `"Pod"`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Wire Interactive Blast Radius + Dimming on Selected/Hovered Node** (`clustivo-gui`): Compute downstream + upstream impacted IDs directly over `graph.edges` from `topology_selected_node_id` whenever `topology_blast_radius` is active, and dim non-impacted nodes/edges to `0.18` opacity.
   - **`[Quick Win - S]` Complete Edge Coverage & Dynamic Platform Namespace Detection** (`clustivo-analysis`): Add `Gateway`→`*Route`, `SA`→`RBAC`, `PVC`/`PV`→`StorageClass`, `envFrom`/`valueFrom` ConfigMap/Secret edges, and detect `IngressClass`/`GatewayClass` controller namespaces automatically.
   - **`[Quick Win - S]` Actionable 1,500-Node Safeguard Banner** (`clustivo-gui`): Render clickable top-N namespace pills and a 1-click **"Hide Pods & ReplicaSets"** button directly inside the safeguard banner.

---

### `F-11.3` — 1/2-Hop Object Ego Map & Interactive XRay Tree (`:xray`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **XRay Engine & Backend:** `crates/clustivo-analysis/src/xray.rs:11-266` (`build_xray_tree`, cycle-safe `active_path` + `visited_global`, depth limit 32, health rollup); `crates/clustivo-core/src/real.rs:2944-2960` (`CoreCommand::BuildXRayTree`); `crates/clustivo-gui/src/views/xray.rs:15-293` (expand/collapse all, per-node toggle, restart badges, health rollups, click-to-inspect).
   - **Ego Map Engine & Backend:** `crates/clustivo-analysis/src/topology.rs:126-135` (`collect_ego_nodes`); `crates/clustivo-gui/src/host.rs:1083-1096`, `2745-2765` (`TaskSlot::EgoMapBuild` → `CoreCommand::BuildTopology { ego_center, ego_hops }`); `crates/clustivo-gui/src/task_manager.rs:838-845` (`apply_ego_map_ready` isolated from main topology); `crates/clustivo-gui/src/views/inspector.rs:2341-2485` (`render_ego_map`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round3_domain_fixes.rs:1395` (`dom29_snapshot_diff_and_xray_fixes`), `crates/clustivo-gui/tests/round4_state_cli.rs:1474` (`gui11_toggle_log_prev_topology_ego_base64_download_and_namespace_refresh`), `crates/clustivo-gui/tests/visual_layout_audit.rs:259` (`audit_shard_5_xray_rbac_reachability_timeline`).
3. **Correctness & Edge-Case Audit:**
   - XRay Tree (`:xray`) works cleanly end-to-end with deterministic sorting, cycle protection, rolled-up worst health, restart counts, and expand/collapse controls.
   - **`BUG-11.3-1` (`crates/clustivo-gui/src/views/inspector.rs:2412`):** `let is_center = node.key.uid == key.uid || node.key.name == key.name;` marks **any** neighbor sharing the same `name` (e.g., `Service/api` and `Deployment/api`) with the `★` center star, even when `uid` and `kind` differ! Should compare `node.key == *key` (or fallback `(kind, namespace, name)` only when `uid` is empty).
   - **`GAP-11.3-1` (`crates/clustivo-gui/src/views/inspector.rs:2400-2465`):** The Inspector Ego Map tab renders a flat vertical list of up to 24 cards (`take(24)`) without displaying **any edges or relationship types** (`Owner`, `Route`, `Selector`, `Mount`, `NetPol`) — only a numeric `N edges` chip — nor a mini visual canvas.
   - **`GAP-11.3-2` (`crates/clustivo-gui/src/views/inspector.rs:2440-2457`):** Each neighbor card only exposes an `Inspect` button; there is no inline node selection action bar (Logs / Exec / YAML / Focus on Full Map) as specified in `F-11.3`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Medium - M]` Mini Canvas + Edge-Grouped Ego Map in Inspector** (`clustivo-gui`): Render a compact radial/tiered `Shape` canvas (or relation-grouped sections: *Owned By*, *Owns*, *Routes / Services*, *Mounts & Config*, *RBAC & Policies*) with inline Logs/YAML/Focus-in-Map quick actions.
   - **`[Quick Win - S]` XRay Tree Reference Nodes (ConfigMap / Secret / PVC / Ingress)** (`clustivo-analysis`): Extend `build_xray_tree` beyond `ownerReferences` + `Service→Pod` to include `Ingress→Service` and `Pod→ConfigMap/Secret/PVC` leaf refs (matching `F-11.3` "`ownerReferences` + refs XRay Tree").

---

### `F-11.4` — Map Export (PNG / SVG / PDF)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Exporters:** `crates/clustivo-gui/src/state_models.rs:527-627` (`export_topology_svg`), `653-818` (`export_topology_pdf` pure-Rust `%PDF-1.4` with Type1 Helvetica fonts & xref table), `823-1052` (`export_topology_png` RGBA PNG via `image::codecs::png::PngEncoder`).
   - **GUI Actions & Controls:** `crates/clustivo-gui/src/views/topology.rs:192-220` (PDF / SVG / PNG buttons); `crates/clustivo-gui/src/host.rs:3931-4001` (`ExportTopologyPdf`, `ExportTopologySvg`, `ExportTopologyPng` via `perform_atomic_export`).
   - **Verified Tests:** `crates/clustivo-gui/tests/round5_feature_coverage.rs:479` (`cov20_pure_rust_topology_pdf_and_svg_exports_are_valid`), `1436` (`cov20_topology_pdf_svg_png_actions_and_png_magic_bytes`).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-11.4-1` (`crates/clustivo-gui/src/state_models.rs:1018-1035`):** `export_topology_png` does **not** render any readable text glyphs! Instead, lines `1020-1034` draw two solid horizontal rectangles (`kind_bar_w`, `name_bar_w`) as wireframe placeholders, and group titles / traffic badge text are completely omitted. Any PNG exported by a user for an incident doc or architecture diagram is unreadable.
   - **`GAP-11.4-1` (`crates/clustivo-gui/src/views/topology.rs:192-220` + `host.rs:3931-4001`):** `F-11.4` requires both **Whole Map** (100% bounds honoring active filters) and **Current Viewport** export modes. Only Whole Map export exists; `topology_zoom` viewport bounds are never passed to exporters, and active Ego / Focus / Blast Radius visual states are ignored in SVG and PDF exports.
   - **`GAP-11.4-2` (`crates/clustivo-gui/src/state_models.rs:570-597`):** `export_topology_svg` draws straight `<line>` elements without arrowheads (`<marker>`), omits group/node badges, and does not accept `traffic_edges` (unlike `export_topology_png`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Medium - M]` Real Bitmap/Rune `CpuPainter` Text Rasterization for PNG Export** (`clustivo-gui`): Rasterize the topology stage through Rune's headless `CpuPainter` (already used in `visual_layout_audit.rs`) or an embedded crisp bitmap font so PNG exports render real node names, badges, group headers, and traffic RPS labels.
   - **`[Quick Win - S]` Add SVG Arrowhead `<marker>`, Traffic Overlay Labels & Current-Viewport Crop** (`clustivo-gui`): Add `<defs><marker id="arrow">...</marker></defs>` + orthogonal polylines + traffic pills to `export_topology_svg` and add a **Whole Map / Viewport** toggle feeding `topology_zoom.viewport_rect()` into all three exporters.

---

### `F-11.5` — Node Topology View (`Nodes › Topology`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/topology.rs:212-286` (`ResourceRatio`, `NodePodSummary`, `NodeTopologyCard`, `ZoneTopologyGroup`, `RegionTopologyGroup`, `NodeTopology`).
   - **Engine:** `crates/clustivo-analysis/src/node_topology.rs:106-377` (`build_node_topology` — parses `topology.kubernetes.io/{region,zone}` + legacy `failure-domain.beta.kubernetes.io/*`, `status.allocatable`, node pools, `node-role.kubernetes.io/*` roles, `spec.taints`, GPU & DRA `ResourceSlice` counts).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:3204-3206` → `crates/clustivo-core/src/real_ops.rs:598-610` (`handle_build_node_topology`); `crates/clustivo-core/src/real_helpers.rs:625` (`convert_node_topology`).
   - **GUI View:** `crates/clustivo-gui/src/views/topology.rs:890-1168` (`render_node_topology`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs` (`build_node_topology`), `crates/clustivo-gui/tests/visual_layout_audit.rs:145`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-11.5-1` (`crates/clustivo-gui/src/views/topology.rs:922-1042`):** `render_node_topology` completely ignores `cs.node_topology` (which `BuildNodeTopology` already computes and stores in `ClusterRuntimeState::node_topology`!) and recomputes grouping inline from raw `/v1/Node` records:
     - Lines `1013-1017` fabricate `4000m` CPU and `16 GB` memory allocatable whenever `node.cpu_limit_m` / `node.mem_limit_bytes` is `None` (unlike `extract_node_allocatable` in `node_topology.rs:313-348`).
     - Lines `948-956` miss legacy `failure-domain.beta.kubernetes.io/{region,zone}` labels.
     - Lines `1039-1044` miss standard `node-role.kubernetes.io/<role>` labels (checking only `kubernetes.io/role` / `extra_columns["roles"]`).
   - **`BUG-11.5-2` (`crates/clustivo-gui/src/views/topology.rs:1045-1155`):** `F-11.5` specifies displaying "health, roles, **taints, conditions**, CPU & Memory donuts vs. allocatable, and Pod status micro-squares." `render_node_topology` never renders **taints**, **active conditions** (`MemoryPressure`, `DiskPressure`, `PIDPressure`, `SchedulingDisabled`), **node pool**, **GPU count**, or **DRA device count**, even though `NodeTopologyCard` already carries `taints`, `schedulable`, `node_pool`, `gpu_allocatable`, and `dra_devices`.
   - **`GAP-11.5-1` (`crates/clustivo-gui/src/views/topology.rs:1029-1037`):** Pod micro-squares are non-interactive `a11y_hidden()` colored boxes with no hover tooltip or click-to-inspect (clicking anywhere on the card inspects the Node only).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Bind `render_node_topology` Directly to `cs.node_topology`** (`clustivo-gui`): Consume `cs.node_topology` (with fallback to `build_node_topology`), render taint pills, `SchedulingDisabled`/pressure condition badges, GPU/DRA badges, and accurate allocatable donuts.
   - **`[Quick Win - S]` Clickable Pod Micro-Squares with Hover Summary** (`clustivo-gui`): Turn each Pod micro-square into a focusable button showing `<ns>/<pod> · <status>` tooltip and opening the Pod Inspector on click.

---

### `F-11.6` — High-Density Pod/Node Tile Heatmap

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/heatmap.rs:78-380` (`build_pod_heatmap`, `build_node_heatmap`, `HeatmapGroupBy::{Node, Namespace, Zone, Label(String)}`, `HeatmapColorBy::{Status, CpuPercent, MemoryPercent, Restarts}`, hottest-first sorting, node-allocatable fallback, `"n/a"` when metrics absent).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/heatmap.rs:23-312` (`render`, `tile_color_and_badge`); `crates/clustivo-gui/src/state.rs` (`SetHeatmapGroupBy`, `SetHeatmapColorBy`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1569` (`pod_and_node_heatmap_grouping_and_coloring`), `crates/clustivo-gui/tests/visual_layout_audit.rs:330` (`audit_shard_7_promql_and_heatmap`).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-11.6-1` (`crates/clustivo-gui/src/views/heatmap.rs:252-277`):** `views/heatmap.rs` bypasses `clustivo_analysis::heatmap::build_pod_heatmap` completely and uses `tile_color_and_badge`:
     - Uses `pod.cpu_usage_m.unwrap_or(0)` and `pod.mem_usage_bytes.unwrap_or(0)` against fabricated defaults (`500m` CPU / `512 MiB` RAM) when metrics or limits are absent. Pods without metrics server data silently render as **`0% CPU` / `0% MEM` in bright green (`Healthy`)** instead of `"n/a"` (`Unknown`).
   - **`BUG-11.6-2` (`crates/clustivo-gui/src/views/heatmap.rs:147`):** `for pod in group_pods.iter().take(120)` silently truncates groups larger than 120 pods with **zero** `+N more` indicator or pagination, contradicting the "thousands of Pods" specification.
   - **`BUG-11.6-3` (`crates/clustivo-gui/src/views/heatmap.rs:29-39, 108-136`):** Ignores the active namespace filter (`gui.selected_single_namespace()`), only checks `topology.kubernetes.io/zone` (missing legacy beta zone label), and never sorts hottest/unhealthy tiles first.
   - **`GAP-11.6-1` (`crates/clustivo-gui/src/views/heatmap.rs:122-127`):** `HeatmapGroupBy::Label` hardcodes `"app"` / `"app.kubernetes.io/name"` — there is no `TextInput` to enter an arbitrary custom label key (despite `clustivo_analysis::heatmap::HeatmapGroupBy::Label(String)` supporting it).
   - **`GAP-11.6-2` (`crates/clustivo-gui/src/views/heatmap.rs`):** No Pods vs. Nodes target switcher in the GUI (even though `build_node_heatmap` exists in `clustivo-analysis/src/heatmap.rs:172`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Wire GUI Heatmap to `clustivo_analysis::heatmap` + Custom Label Input + Node Mode** (`clustivo-gui`): Route `views/heatmap.rs` through `build_pod_heatmap` / `build_node_heatmap`, add a Pods/Nodes toggle and custom label-key `TextInput`, honor active namespace scope, and display `"n/a"` neutrally when metrics are unavailable.
   - **`[Medium - M]` True GPU Canvas Tile Density Mode (`10,000+` Pods)** (`clustivo-gui`): Offer a compact `12×12 px` GPU `Shape` canvas tile mode alongside card mode so 2,000+ pods render on one screen at 60 fps without truncation or element-tree bloat.

---

### `F-11.7` — Network › Reachability Matrix (Zero-Agent)

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/topology.rs:110-141` (`ReachabilityVerdict`, `ReachabilityCell`, `ReachabilityMatrix`).
   - **Engine:** `crates/clustivo-analysis/src/reachability.rs:38-525` (`compute_reachability` — Kubernetes `NetworkPolicy` default-allow vs isolated ingress/egress, `podSelector`/`namespaceSelector`/`ipBlock`, null-peer handling, disjoint port intersection; `CiliumNetworkPolicy` & `CiliumClusterwideNetworkPolicy` `ingressDeny`/`egressDeny`, L4 `toPorts`, L7 HTTP `method`+`path` extraction; standalone Pod + controller deduplication).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:2980-2995` (`CoreCommand::ComputeReachability`); `crates/clustivo-core/src/mock.rs:2327-2341`.
   - **GUI View:** `crates/clustivo-gui/src/views/reachability.rs:16-321` (summary pills, `scroll_xy` Source × Destination matrix with `ALLOW`/`ISOLATED`/`DENY` + port hints, clickable Policy Explanation Drawer displaying L4 ports, L7 HTTP rules, and matched policy names).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1198`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:410` (`dom10_reachability_semantics_cilium_deny_disjoint_ports_additive_standalone_and_null_peer`), `crates/clustivo-gui/tests/visual_layout_audit.rs:259`.
3. **Correctness & Edge-Case Audit:**
   - End-to-end flow from cached snapshot → pure-Rust static policy evaluator → scrollable GUI matrix → clickable explanation drawer works accurately with zero bugs. Correctly distinguishes `Allow`, `Partial` (L4 port / L7 HTTP constrained), and `Deny`, handles Cilium explicit denies overriding allows, and deduplicates ReplicaSet-owned pods under their Deployment.
   - Minor known scope boundary (not a defect): evaluates intra-namespace workload pairs for the selected namespace; cross-namespace pairs and Cilium `toEntities`/`toFQDNs`/`toCIDR` are outside the current single-namespace matrix.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Medium - M]` Cross-Namespace & External (`world` / `kube-apiserver` / `DNS`) Reachability Mode** (`clustivo-analysis`, `clustivo-gui`): Allow comparing Source Namespace × Destination Namespace (plus synthetic `External (0.0.0.0/0)` and `kube-dns` columns) and parse Cilium `toEntities` / `toFQDNs` / `k8s:io.kubernetes.pod.namespace` selectors.
   - **`[Quick Win - S]` Clickable Matched Policies in Explanation Drawer** (`clustivo-gui`): Turn policy names in `views/reachability.rs:304` into clickable buttons that open the `NetworkPolicy` / `CiliumNetworkPolicy` YAML in the Inspector Drawer.

---

### `F-11.8` — Reconstructed Change & Event Timeline (`:timeline`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/topology.rs:191-210` (`ChangeTimelineKind`, `ChangeTimelineEntry`).
   - **Engine:** `crates/clustivo-analysis/src/timeline.rs:21-312` (`build_change_timeline`, `compact_timeline_entries`, `correlate_timeline`).
   - **Persistence & Backend:** `crates/clustivo-platform/src/store.rs` (`upsert_timeline_events`, `list_timeline_events` in SQLite); `crates/clustivo-core/src/real_ops.rs:558-596` (`handle_build_change_timeline`).
   - **GUI View:** `crates/clustivo-gui/src/views/timeline.rs:19-307` (`render_live_timeline` with kind filter pills, collision compaction `×N` badges, synchronized time-cursor pin button).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1435` (`timeline_compacts_collisions_and_correlates_failures`), `crates/clustivo-gui/tests/visual_layout_audit.rs:259`, `crates/clustivo-gui/tests/round5_feature_coverage.rs:1375`.
3. **Correctness & Edge-Case Audit:**
   - SQLite persistence survives K8s's 1-hour Event TTL cleanly, kind filter pills work, and synchronized time-cursor pinning connects with Metrics/Logs.
   - **`GAP-11.8-1` (`crates/clustivo-analysis/src/timeline.rs:21-178`):** `build_change_timeline` only ingests `Event`, `ReplicaSet`/`ControllerRevision`/`Deployment` creation timestamps, `sh.helm.release.v1.*` Secrets, and `ConfigMap`s. It does **not** extract Argo CD `Application` syncs (`status.history` / `status.operationState.finishedAt`), Flux `Kustomization`/`HelmRelease` reconciliations, or Pod restart spikes.
   - **`GAP-11.8-2` (`crates/clustivo-analysis/src/timeline.rs:76-119`):** For `ReplicaSet`/`ControllerRevision`, `build_change_timeline` only prints container 0's image name — it does **not** diff consecutive revisions (env var changes, resource request/limit deltas, or multi-container image diffs) as specified in `F-11.8`.
   - **`GAP-11.8-3` (`crates/clustivo-core/src/real_ops.rs:558-596` + `views/timeline.rs:124-307`):** `clustivo_analysis::timeline::correlate_timeline` (`timeline.rs:235-311`) is never called by `RealCoreBackend` or the GUI, so the correlation notes (`"Occurred Ns after Deployment rollout rev 4"`) never appear in the timeline UI! Also, `views/timeline.rs:210-226` re-compacts entries without a time window, merging identical summary events hours apart.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Wire `correlate_timeline` Badges & Argo/Flux Sync Ingestion** (`clustivo-analysis`, `clustivo-core`, `clustivo-gui`): Ingest Argo CD `status.history` and Flux `lastAppliedRevision` timestamps into `build_change_timeline`, and display `correlation_note` pills on Warning/Error timeline cards.
   - **`[Medium - M]` Consecutive ReplicaSet / ControllerRevision Spec Diff Cards** (`clustivo-analysis`, `clustivo-gui`): Diff adjacent revisions per owning Deployment/StatefulSet to surface concise `"image: v1.2 → v1.3 · env +FEATURE_X · mem limit 512Mi → 1Gi"` summaries right on timeline rollout entries.

---

### `F-11.9` — Local SQLite Config Snapshot Time-Machine (Point-in-Time Diff)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/snapshot_diff.rs:36-330` (`diff_cluster_snapshots`, `strip_volatile_json` stripping `status` + volatile metadata/annotations + redacting Secrets, deterministic `render_canonical_yaml`).
   - **Persistence & Backend:** `crates/clustivo-platform/src/store.rs:835-940` (`save_config_snapshot`, `list_config_snapshots`, `get_config_snapshot`); `crates/clustivo-core/src/real_ops.rs:639-725` (`handle_save_config_snapshot`, `handle_list_config_snapshots`, `handle_diff_config_snapshots`); `crates/clustivo-core/src/real_helpers.rs:496` (`redact_snapshot_for_storage`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/timeline.rs:309-488` (`render_snapshots_tab`); `crates/clustivo-gui/src/host.rs:4179-4226`.
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1670`, `crates/clustivo-core/tests/safety_and_mock.rs:1461, 3942`, `crates/clustivo-core/tests/real_backend_e2e.rs:1059`, `crates/clustivo-core/tests/live_k3d_e2e.rs:1701` (live k3d E2E!).
3. **Correctness & Edge-Case Audit:**
   - Backend capture, secret redaction (including `last-applied-configuration`), SQLite persistence, and structural diff engine are thoroughly verified including live `k3d` E2E.
   - **`BUG-11.9-1` (`crates/clustivo-gui/src/views/timeline.rs:451-478`):** When rendering `ConfigSnapshotDiff`, the GUI only displays `entry.right_yaml` inside a `CodeView` — it **never** renders a `DiffView` comparing `left_yaml` vs. `right_yaml`! Worse, for `SnapshotChangeKind::Removed` entries (where `right_yaml` is `None` and `left_yaml` is `Some(...)`), **zero YAML is displayed**, completely hiding what was removed.
   - **`GAP-11.9-1` (`crates/clustivo-gui/src/views/timeline.rs:437`):** `for entry in diff.entries.iter().take(12)` truncates large cluster diffs at 12 objects with no `+N more` indicator, kind/namespace filter, or expandable list.
   - **`GAP-11.9-2` (`crates/clustivo-core/src/real_ops.rs:639` + `real.rs`):** `F-11.9` specifies "Periodically capture sanitized resource snapshots in local SQLite while connected", yet capture is purely manual (`SaveConfigSnapshot` button) with no periodic background auto-snapshot interval or retention pruning in SQLite.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Interactive `DiffView` Per Entry + Removed-YAML Support & Filtering** (`clustivo-gui`): Let users click any diff entry in `render_snapshots_tab` to inspect `left_yaml` vs `right_yaml` in `rune_kit::diff::DiffView` (showing full `left_yaml` for `Removed` entries) and remove the hard 12-item cap.
   - **`[Medium - M]` Opt-In Periodic Auto-Snapshot Scheduler with Ring Retention** (`clustivo-core`, `clustivo-platform`, `clustivo-types`): Capture an automatic sanitized snapshot every `N` minutes (e.g., 15m, skipped when structural hash unchanged) and prune beyond a configurable cap (e.g., 48 snapshots/cluster).

---

### `F-11.10` — Live Traffic Flow Overlay (Hubble / Istio) & Kubeshark Companion

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/topology.rs:288-323` (`TrafficOverlaySource`, `TrafficEdgeMetric`).
   - **Metrics Engine:** `crates/clustivo-k8s/src/metrics.rs:407-415`, `820-845`, `902-975` (`build_hubble_istio_promql`, `promql_hubble_istio_edges`), `1157-1300` (`parse_hubble_istio_traffic_edges`); `crates/clustivo-k8s/src/pool.rs:1664-1686`.
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:3667-3674` → `crates/clustivo-core/src/real_ops.rs:2223-2246` (`handle_fetch_traffic_overlay`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/topology.rs:165-190` (Traffic Overlay + Kubeshark buttons), `502-531`, `701-733`, `752-768` (edge & node traffic badges); `crates/clustivo-gui/src/host.rs:3871-3896`, `4002-4025` (`LaunchKubeshark`).
   - **Verified Tests:** `crates/clustivo-k8s/src/metrics.rs:2409` (`builds_and_parses_hubble_and_istio_traffic_edge_metrics`), `crates/clustivo-k8s/src/fakekube_tests.rs:733`, `crates/clustivo-gui/src/state.rs:7138`, `crates/clustivo-gui/tests/visual_layout_audit.rs:482`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-11.10-1` (`crates/clustivo-k8s/src/metrics.rs:917, 923, 936, 943, 1264, 1283`):** `build_hubble_istio_promql` queries `histogram_quantile(0.99, ...)` (**p99** latency) into `hubble_p99_latency_ms` / `istio_p99_latency_ms`, and `parse_hubble_istio_traffic_edges` assigns that p99 value directly into `TrafficEdgeMetric.p95_latency_ms`! Operators inspecting p95 latency actually see p99 values.
   - **`BUG-11.10-2` (`crates/clustivo-gui/src/views/topology.rs:514-527, 725-732`):** Neither edge badges nor node cards render `p95_latency_ms` — only `requests_per_sec` and `error_rate_percent` are shown (omitting latency required by `F-11.10`).
   - **`BUG-11.10-3` (`crates/clustivo-gui/src/host.rs:4002-4025` + `crates/clustivo-core/src/real_ops.rs:1873-1879`):** Clicking the **Kubeshark** button dispatches `RunPluginAction { plugin_id: "kubeshark-tap" }`. While `clustivo-gui/src/state.rs:2189` seeds `"kubeshark-tap"` in GUI memory, `RealCoreBackend::handle_run_plugin_action` loads plugins exclusively from `plugins.toml` on disk — so clicking Kubeshark fails with `AppError::not_found("plugin 'kubeshark-tap' not found")` on any fresh install!
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Fix `0.95` Quantile Query + Render Latency on Edge Badges** (`clustivo-k8s`, `clustivo-gui`): Change `histogram_quantile(0.99, ...)` to `0.95` (or expose both `p95` and `p99`), and append `· {lat:.0}ms p95` to edge traffic pills.
   - **`[Quick Win - S]` Built-In Kubeshark Companion Launcher Fallback** (`clustivo-core`): Register `"kubeshark-tap"` (and `"kubectl-neat"`) as built-in fallback plugin specs when absent from `plugins.toml`, with binary-presence detection and a helpful install link if `kubeshark` is not in `PATH`.

---

## Pillar 12 — Native Helm v3/v4 Inspection, Helm CLI & GitOps (`F-12.1`–`F-12.5`)

### `F-12.1` — Zero-CLI Native Helm v3/v4 Release Inspector (`:helm`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Pure-Rust Decoder & Diff Engine:** `crates/clustivo-helm/src/decoder.rs:17-469` (`parse_helm_storage_name`, `decode_helm_secret_data`, `decode_helm_configmap_data`, `decode_helm_storage_object`, `MAX_HELM_RELEASE_BYTES = 64 MiB`, supports gzipped and uncompressed Helm v3/v4 payloads); `crates/clustivo-helm/src/diff.rs:19-186` (`diff_helm_revisions`, `diff_hunks`).
   - **Backend Handlers & Redaction:** `crates/clustivo-core/src/real.rs:1118-1129` (`ensure_helm_cache`), `2807-2893` (`ListHelmReleases`, `InspectHelmRelease`, `DiffHelmRevisions`); `crates/clustivo-core/src/real_helpers.rs:250-340` (`load_helm_releases_for_cluster` supporting both Secret and ConfigMap drivers), `533-544` (`redact_helm_release_detail`).
   - **GUI View:** `crates/clustivo-gui/src/views/helm.rs:137-263` (`render_releases_list`), `1100-1565` (`render_detail_pane` with Diff / Values / Manifest / Notes tabs and `DiffView`).
   - **Verified Tests:** `crates/clustivo-helm/tests/helm_tests.rs:94-275`, `crates/clustivo-core/tests/safety_and_mock.rs:4103` (`helm_inspect_diff_and_template_dry_run_redact_secret_manifests_and_values`), `crates/clustivo-core/tests/real_backend_e2e.rs:211`, `crates/clustivo-core/tests/live_k3d_e2e.rs` (verified live against `helm v4.3.2`).
3. **Correctness & Edge-Case Audit:**
   - Pure-Rust decoding, zip-bomb cap, Secret/ConfigMap driver support, uncompressed payload handling, and mandatory `SafetyGuard` redaction of manifests and values are rock-solid.
   - **`BUG-12.1-1` (`crates/clustivo-core/src/real.rs:1118-1129`):** `ensure_helm_cache` only inserts newly loaded entries into `self.helm_cache` (`entry.insert(k, v)`) and **never prunes removed/uninstalled releases** (for the queried namespace or cluster). After `helm uninstall`, `ListHelmReleases` continues to serve stale uninstalled releases from the in-memory cache for the remainder of the session!
   - **`GAP-12.1-1` (`crates/clustivo-core/src/real_helpers.rs:250-325`):** `load_helm_releases_for_cluster` lists Secrets & ConfigMaps and performs an N+1 `fetch_resource_yaml` per Helm revision on every refresh instead of maintaining a live watch on `sh.helm.release.v1.*` (with 60s poll fallback when watch is forbidden).
   - **`GAP-12.1-2` (`crates/clustivo-gui/src/views/helm.rs:1249-1255`):** The header shows a static `Rev {rev_from} vs Rev {rev_to}` chip with no dropdown/stepper to pick arbitrary revisions from `detail.available_revisions` (users cannot diff rev 1 vs rev 5, only `rev-1` vs `rev`).
   - **`GAP-12.1-3` (`crates/clustivo-gui/src/views/helm.rs:1380-1560`):** `render_detail_pane` has no tab/section for **Helm Hooks** (`detail.hooks`) and no toggle between **User Values**, **Default Values**, and **Computed Values** (only `computed_values_yaml` is shown).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Prune Stale Releases in `ensure_helm_cache` + Add Revision Picker, Hooks Tab & Values Scope Toggle** (`clustivo-core`, `clustivo-gui`): Replace matching-namespace entries in `helm_cache` on refresh, render `available_revisions` from/to selectors in `views/helm.rs`, add a **Hooks** tab, and add `User | Default | Computed` pills on the Values tab.
   - **`[Medium - M]` Label-Filtered Informer Watch (`owner=helm`) with 60s Poll Fallback** (`clustivo-k8s`, `clustivo-core`): Watch Secrets/ConfigMaps with `labelSelector=owner=helm` to eliminate N+1 fetches and update Helm releases in real time.

---

### `F-12.2` — Helm v3/v4 CLI Lifecycle Actions & Repo Browser

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **CLI Wrapper:** `crates/clustivo-helm/src/cli.rs:195-1150` (`HelmCli` — `repo_list`, `repo_add`, `repo_update`, `search_repo`, `install`, `upgrade`, `rollback`, `uninstall`, `template_dry_run_result`, `template_dry_run_diff`, `show_chart_readme`; Helm v4 `detect_major_version`, `--rollback-on-failure` vs `--atomic`, `slog` `level=WARN` parsing, `--` flag-injection guard, `command_no_window`, 32 MiB output cap, timeout + `AbortOnDrop`).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:790-1108` (`handle_helm_list_repos`..`handle_helm_template_dry_run`); `SafetyGuard` Prod confirmation on `HelmUninstall`.
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/helm.rs:640-1010` (`render_repo_browser` with safe `Markdown` README), `1257-1340` (Upgrade / Rollback / Uninstall buttons); `crates/clustivo-gui/src/host.rs:3657-3721`.
   - **Verified Tests:** `crates/clustivo-helm/tests/helm_tests.rs:279-358, 808-1510` (option injection, timeouts, Helm v4 slog warnings & `--rollback-on-failure`), `crates/clustivo-helm/tests/local_drift_tests.rs:454`.
3. **Correctness & Edge-Case Audit:**
   - The `clustivo-helm::cli` layer is exceptionally well-hardened (zero shell invocation, `--` delimiter, Helm v3+v4 compatibility, pipe-reader cancellation safety).
   - **`BUG-12.2-1` (`crates/clustivo-gui/src/views/helm.rs:1126, 1265`):** The Upgrade button inside the Release Detail pane passes `chart_ref: rel.chart_name.clone()` (e.g., `"nginx"` without `<repo>/` prefix or `oci://...` reference). Invoking `helm upgrade my-rel nginx` fails unless a local `./nginx` directory happens to exist in CWD!
   - **`GAP-12.2-1` (`crates/clustivo-gui/src/views/helm.rs:1322-1335`):** Uninstall hardcodes `keep_history: false` — there is no `--keep-history` toggle in the UI or confirmation dialog despite `F-12.2` requiring it and `ConfirmActionKind::HelmUninstall { keep_history }` supporting it.
   - **`GAP-12.2-2` (`crates/clustivo-gui/src/host.rs:3683, 3714` + `views/helm.rs:780-810`):** GUI Install and Upgrade always submit `dry_run: false` directly to `ConfirmActionKind` without first running a `--dry-run=server` manifest diff preview against the live release (even though `HelmCli::template_dry_run_diff` and `HelmInstallSpec::dry_run` / `HelmUpgradeSpec::dry_run` already exist!).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Editable Chart Ref + `--keep-history` Toggle + Pre-Upgrade Dry-Run Diff** (`clustivo-gui`): Add an editable chart reference field (auto-matching `<repo>/<chart_name>` from cached `helm_repos`/`helm_chart_hits` or accepting `oci://`), a `--keep-history` checkbox in the Uninstall confirmation modal, and a **"Preview Diff (`--dry-run=server`)"** step before Install/Upgrade.
   - **`[Medium - M]` OCI Registry Chart Browsing & Version Selector** (`clustivo-helm`, `clustivo-gui`): Add `helm search repo --versions` version picker per chart hit and direct `oci://` chart URL input for `show_chart_readme` + Install/Upgrade.

---

### `F-12.3` — Argo CD Native CRD Views

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **CRD Parsers & Patch Builders:** `crates/clustivo-helm/src/gitops.rs:60-154` (`parse_argocd_application`), `398-655` (`parse_argocd_application_set`, `parse_argocd_app_project`), `326-336` (`argocd_refresh_patch`), `659-755` (`argocd_sync_patch`, `argocd_terminate_patch`).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:1110-1240` (`handle_gitops_sync`, `handle_gitops_reconcile`, `handle_gitops_suspend`, `apply_gitops_patch_object`); `crates/clustivo-core/src/real_helpers.rs:545-610` (`collect_gitops_apps_from_snapshot`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/helm.rs:265-590` (`render_gitops_list`, `render_argo_sync_dialog`); `crates/clustivo-gui/src/host.rs:3722-3765`.
   - **Verified Tests:** `crates/clustivo-helm/tests/helm_tests.rs:359-645, 1310`, `crates/clustivo-gui/tests/round4_state_cli.rs:1145` (`gui03_argo_sync_dialog_tracks_exact_clicked_object_key`).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-12.3-1` (`crates/clustivo-gui/src/views/helm.rs:329-400`):** `render_gitops_list` chains `ApplicationSet` and `AppProject` into the same action row as `Application`, rendering active **Reconcile** and **Suspend** buttons on `ApplicationSet` and `AppProject` with `GitOpsTool::ArgoCd`! Clicking Suspend on an `AppProject` or `ApplicationSet` sends `spec.syncPolicy: null`, which is invalid schema for those CRDs.
   - **`BUG-12.3-2` (`crates/clustivo-core/src/real_ops.rs:1203-1240`):** `apply_gitops_patch_object` applies merge-patch JSON bodies (`argocd_sync_patch`, `argocd_refresh_patch`, `spec.syncPolicy: null`, `flux_suspend_patch`) through **Server-Side Apply** (`self.pool.apply_yaml(..., force=true)`) instead of a JSON Merge Patch (`Patch::Merge`). Minimal partial objects submitted via SSA against strict CRDs (e.g., `Application` requiring `spec.source`/`spec.destination`/`spec.project`) fail API schema validation or trigger controller field-manager conflicts.
   - **`GAP-12.3-1` (`crates/clustivo-gui/src/views/helm.rs:95-99`):** When viewing the GitOps sub-tab (and not opening the Sync dialog), the right pane falls back to `render_detail_pane` — which renders **Helm releases**, NOT the selected Argo CD `Application`! There is no Argo CD detail pane displaying the Application **resource tree** (`managed_resources`), **sync windows**, **operation history**, or **Rollback**.
   - **`GAP-12.3-2` (`crates/clustivo-core/src/real_ops.rs:1143-1170` + `crates/clustivo-helm/src/gitops.rs:754`):** **Hard Refresh** (`argocd_refresh_patch(true)`), **Terminate Operation** (`argocd_terminate_patch()`), and **Argo Rollback** are not wired to any `CoreCommand` or GUI control (`handle_gitops_reconcile` always calls `argocd_refresh_patch(false)`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Switch `apply_gitops_patch_object` to True JSON Merge Patch + Gate Non-`Application` Buttons** (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`): Add `pool.merge_patch_object(key, patch_json, dry_run)` using `Patch::Merge` and hide Reconcile/Suspend on `AppProject`/`ApplicationSet`.
   - **`[Medium - M]` Dedicated Argo CD Detail Pane (Resource Tree, Operation History, Hard Refresh, Terminate & Rollback)** (`clustivo-core`, `clustivo-gui`): Render `parse_argocd_application` details in the GitOps right pane with clickable managed resources, Hard Refresh, Terminate, and revision Rollback actions.

---

### `F-12.4` — Flux CD Native CRD Views & Multi-Cluster GitOps Matrix

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **CRD Parsers & Fleet Matrix:** `crates/clustivo-helm/src/gitops.rs:157-350` (`parse_flux_kustomization`, `parse_flux_helm_release`, `parse_flux_git_repository`, `flux_reconcile_patch`, `flux_suspend_patch`), `760-810` (`build_gitops_fleet_matrix`).
   - **Backend Handlers:** `crates/clustivo-core/src/real.rs:3315-3320`, `crates/clustivo-core/src/real_ops.rs:1143-1280` (`handle_gitops_reconcile`, `handle_gitops_suspend`, `handle_build_gitops_fleet_matrix`).
   - **GUI View:** `crates/clustivo-gui/src/views/helm.rs:289-300` (Flux list items), `1012-1097` (`render_fleet_matrix`); `crates/clustivo-gui/src/host.rs:3765-3775`.
   - **Verified Tests:** `crates/clustivo-helm/tests/helm_tests.rs:646-707, 1310`, `crates/clustivo-gui/tests/visual_layout_audit.rs:444` (`audit_shard_10_helm_catalog_and_gitops_fleet`).
3. **Correctness & Edge-Case Audit:**
   - Multi-cluster GitOps Fleet Matrix (`Apps × Clusters` sync status across Argo CD & Flux) works cleanly end-to-end.
   - **`BUG-12.4-1` (`crates/clustivo-core/src/real_ops.rs:1150, 1203-1240`):** Shares `BUG-12.3-2` (uses Server-Side Apply instead of JSON Merge Patch for `flux_reconcile_patch` and `flux_suspend_patch`, risking required-field rejection on Flux CRDs), and writes raw integer epoch milliseconds (`current_epoch_ms().to_string()`) instead of an RFC 3339 timestamp to `reconcile.fluxcd.io/requestedAt`.
   - **`GAP-12.4-1` (`crates/clustivo-gui/src/views/helm.rs:289-300`):** Only reads `kustomize.toolkit.fluxcd.io/v1/Kustomization` and `helm.toolkit.fluxcd.io/v2/HelmRelease`. Flux source CRDs (`GitRepository`, `OCIRepository`, `HelmRepository`) are never listed in the GitOps view (even though `parse_flux_git_repository` exists in `gitops.rs:285`), and older Flux CRD versions (`v1beta2`, `v2beta1`, `v2beta2`) are silently ignored!
   - **`GAP-12.4-2` (`crates/clustivo-gui/src/views/helm.rs`):** No GitOps pipeline lineage map (`GitRepository`/`OCIRepository` → `Kustomization`/`HelmRelease` → managed Kubernetes resources) as described in `F-12.4`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Dynamic Flux CRD Version Lookup + Source Cards (`GitRepository`/`OCIRepository`/`HelmRepository`)** (`clustivo-gui`, `clustivo-core`): Match `resources_by_kind` by `(group suffix, kind)` rather than hardcoded `v1`/`v2` strings, render Flux source cards with Reconcile/Suspend controls, and format `reconcile.fluxcd.io/requestedAt` as RFC 3339.
   - **`[Medium - M]` Flux & Argo Pipeline Lineage View** (`clustivo-analysis`, `clustivo-gui`): Connect `sourceRef` / `chartRef` → `Kustomization` / `HelmRelease` → `status.inventory.entries` as an interactive lineage view inside the GitOps right pane.

---

### `F-12.5` — Dynamic Helm Form UI from `values.schema.json`

1. **Status Verdict:** `PARTIAL / SCOPED`
2. **End-to-End Code Trace:**
   - **Schema Extractor & Validator:** `crates/clustivo-helm/src/schema.rs:1-593` (`extract_values_form_schema`, `validate_values_against_schema` — full support for `$ref` with cycle detection, nested objects, arrays, `enum`, `nullable`, `minimum`/`maximum`, `minLength`/`maxLength`, bounded regex `pattern`, 16-depth / 2,000-field caps); `crates/clustivo-helm/src/cli.rs:580-615` (`show_schema` + `extract_schema_json_from_show_all`).
   - **GUI View & Action:** `crates/clustivo-gui/src/views/helm.rs:897-946` (static 6-field preview inside Repo Browser README card); `crates/clustivo-gui/src/host.rs:3646-3656` (`GuiAction::SetHelmSchemaField`).
   - **Verified Tests:** `crates/clustivo-helm/tests/helm_tests.rs:708-805, 1169-1305` (comprehensive schema extraction & validation tests), `crates/clustivo-gui/tests/round5_feature_coverage.rs:1477` (`cov21_helm_values_schema_form_edits_sync_yaml_into_install_and_upgrade`).
3. **Correctness & Edge-Case Audit:**
   - The pure-Rust `clustivo-helm::schema` engine is production-grade and thoroughly tested, **but the GUI never uses it!**
   - **`BUG-12.5-1` (`crates/clustivo-gui/src/host.rs:3646-3656`):** `SetHelmSchemaField` serializes entries as raw `format!("{k}: {v}\n")` without YAML quoting/escaping and replaces the entire `helm_dry_run_values_edit` buffer, wiping out any manual YAML overrides or nested keys the user typed!
   - **`GAP-12.5-1` (`crates/clustivo-gui/src/views/helm.rs:897-946`):** Instead of calling `extract_values_form_schema`, the GUI manually iterates raw JSON `properties.iter().take(6)` (capped at 6 top-level properties, ignoring `$ref`, nested objects, arrays, enums, descriptions, and `required`) and renders only read-only `chip_pill`s plus an `"Apply Default"` button — there are **zero editable input widgets** (`TextInput`, toggle, enum picker) per field.
   - **`GAP-12.5-2` (`crates/clustivo-gui/src/views/helm.rs`):** `validate_values_against_schema` is never invoked in the GUI, so invalid user values are never flagged inline before running `helm template`/`install`/`upgrade`, and manual edits in the YAML box never sync back into form state.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Medium - M]` Full Schema-Driven Recursive Form Renderer + Live Validation** (`clustivo-gui`, `clustivo-helm`): Wire `extract_values_form_schema` into `views/helm.rs` to render typed controls (Checkbox for `Boolean`, Select pills for `Enum`, numeric/string `TextInput` with range/pattern hints, collapsible cards for nested `Object`), validate live with `validate_values_against_schema`, and merge edits into YAML via `serde_saphyr` / `serde_json` tree patching without clobbering sibling keys.
   - **`[Quick Win - S]` Load `values.schema.json` for Installed Releases Too** (`clustivo-helm`, `clustivo-core`): Extract `chart.schema` (base64-encoded inside Helm release secrets when present) in `decoder.rs` so upgrading an existing release also offers its schema-driven form.

---

## Pillar 13 — Cluster Sanitizer (Popeye), Pod Triage, Security/Trivy, Upgrade Pre-Checks & RBAC Explorer (`F-13.1`–`F-13.7`)

### `F-13.1` — Pure-Rust Cluster Sanitizer (`:popeye`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/sanitizer.rs` (`SanitizerSeverity`, `SanitizerFinding`, `SanitizerReport`).
   - **Engine:** `crates/clustivo-analysis/src/sanitizer.rs:1-1659` (`run_sanitizer`, `run_sanitizer_with_options`, `SanitizerOptions`, 15 rule structs `CLV-101`..`CLV-599` covering probes, requests/limits, unpinned/`:latest` images, privileged/root/hostNetwork/hostPath/PSS, broken ConfigMap/Secret/PVC/SA refs, 0-endpoint Services, TLS expiry, orphaned resources, wildcard RBAC, weighted 0–100% score & Grade A–F).
   - **Persistence & Backend:** `crates/clustivo-platform/src/store.rs:273, 584-635` (`sanitizer_suppressions` SQLite table, `upsert_sanitizer_suppression`, `list_sanitizer_suppressions`); `crates/clustivo-core/src/real_helpers.rs:430-450` (`load_sanitizer_suppressions`); `crates/clustivo-core/src/real.rs:2895-2916` (`CoreCommand::RunSanitizer`).
   - **GUI View:** `crates/clustivo-gui/src/views/sanitizer.rs:16-341` (score ring, category progress bars, severity filter pills, findings cards with `Inspect` jump, JSON & SARIF export buttons).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:170`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:698, 1198`, `crates/clustivo-platform/src/store.rs:1823`, `crates/clustivo-gui/tests/visual_layout_audit.rs:221`.
3. **Correctness & Edge-Case Audit:**
   - The pure-Rust rule engine, weighted scoring normalization (`sqrt(denom)` scaling), suppression filtering, and GUI dashboard work cleanly end-to-end.
   - **`GAP-13.1-1` (`crates/clustivo-platform/src/store.rs:584` + `crates/clustivo-types/src/command.rs` + `crates/clustivo-gui/src/views/sanitizer.rs:265-330`):** Although SQLite `sanitizer_suppressions` and `load_sanitizer_suppressions` are implemented and tested, **no `CoreCommand` and no GUI control** exist to add, list, or delete suppression rules! `LocalStore::upsert_sanitizer_suppression` is never invoked outside unit tests, so users cannot suppress noisy findings per cluster or per object from the UI.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Wire Per-Finding & Per-Rule Suppression CRUD (`SuppressSanitizerRule` / `UnsuppressSanitizerRule`)** (`clustivo-types`, `clustivo-platform`, `clustivo-core`, `clustivo-gui`): Add `Suppress` button on every finding card (with scope choice: *This Object* vs *Whole Rule*) and a collapsible **Suppressed Rules** drawer to view/restore suppressions.
   - **`[Quick Win - S]` Namespace & Category Filter Bar + Text Search on Sanitizer View** (`clustivo-gui`): Let operators filter findings by category (`workloads`, `rbac`, `networking`, `storage`, `config`, `nodes`, `resilience`) and search by `CLV-xxx` code or resource name.

---

### `F-13.2` — Deterministic Pod Troubleshooting Cards

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/sanitizer.rs:68` (`PodTriageCard`, `PodTriageCause`).
   - **Engine:** `crates/clustivo-analysis/src/triage.rs:377-922` (`triage_pod`, `triage_pod_with_events` — analyzes stuck `Terminating`, `OOMKilled`/exit `137`, `SIGTERM`/`143`, `Segfault`/`139`, `CrashLoopBackOff`, `ImagePullBackOff`/`ErrImagePull`, `CreateContainerConfigError`, `Unschedulable` Pending with Event correlation, failing probes, and K8s 1.33–1.35 `PodResize*` states).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:2295-2320` (computes `triage_pod_with_events` during `FetchResourceFull` for `Pod`); `crates/clustivo-core/src/mock_seed.rs:195`.
   - **GUI View:** `crates/clustivo-gui/src/views/inspector.rs:441-486` (`inspector-triage-card` inside Overview tab).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:622-710`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:1551`, `crates/clustivo-analysis/tests/f20_analysis_suite.rs:1597`, `crates/clustivo-core/tests/safety_and_mock.rs:617`.
3. **Correctness & Edge-Case Audit:**
   - Deterministic zero-LLM cause classification and exit-code analysis in `triage.rs` are comprehensive and guard against false positives on currently healthy/ready containers with historical `lastState`.
   - **`GAP-13.2-1` (`crates/clustivo-gui/src/views/inspector.rs:441-486`):** The rendered triage card displays `headline`, `explanation`, `exit_code`, and `suggested_actions`, **but omits**:
     1. A 1-click **"Previous Logs"** (`previous: true`) jump button directly inside the triage card (explicitly specified in `F-13.2`: *"bundling last termination state, previous logs jump, and actionable remediation steps"*).
     2. The failing `triage.container_name` badge.
   - **`GAP-13.2-2` (`crates/clustivo-core/src/real.rs:2307` + `crates/clustivo-analysis/src/triage.rs:387`):** `triage_pod_with_events` returns `None` for any kind other than `Pod`, so failing **Workload** drawers (`Deployment`, `StatefulSet`, `DaemonSet`, `Job`) never display a rolled-up triage card for their worst failing child Pod (even though `F-13.2` specifies *"inside failing Pod/Workload drawers"*).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Actionable Buttons Inside Triage Card + Workload Child-Pod Triage Rollup** (`clustivo-analysis`, `clustivo-core`, `clustivo-gui`): Add 1-click **"Previous Logs"**, **"Live Logs"**, and **"Events"** buttons (scoped to `triage.container_name`) directly inside `inspector-triage-card`, and run `triage_pod_with_events` on the worst failing child Pod when inspecting a degraded `Deployment`/`StatefulSet`/`DaemonSet`/`Job`.
   - **`[Quick Win - S]` Last Termination Timestamp & Signal Breakdown** (`clustivo-analysis`, `clustivo-types`): Include `finished_at` and signal decoding (`137 = SIGKILL/OOM`, `143 = SIGTERM`, `139 = SIGSEGV`, `126/127 = exec/command not found`) directly in `PodTriageCard`.

---

### `F-13.3` — Fast RBAC Discovery & Effective Permissions Explorer (`:rbac`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Live K8s Discovery:** `crates/clustivo-k8s/src/rbac.rs:1-485` (`RbacEvaluator` — 1-SSAR `*/*` cluster-admin fast-path, per-namespace `SelfSubjectRulesReview` with targeted SSAR fallback, 60s LRU cache, `rules_allow` rejecting `resourceNames`-scoped rules and matching `pods/*` wildcard subresources).
   - **Subject Tree & Reverse Lookup Engine:** `crates/clustivo-analysis/src/rbac.rs:38-335` (`build_rbac_subject_tree`, `who_can`, `detect_rbac_escalation_risks`).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:2996-3004` (`CoreCommand::BuildRbacSubjectTree`); `RbacEvaluator` invoked on cluster connect & namespace switches.
   - **GUI View:** `crates/clustivo-gui/src/views/rbac.rs:15-329` (subject tree cards, "Who Can" query bar, Wildcard/Admin filter toggle).
   - **Verified Tests:** `crates/clustivo-k8s/src/rbac.rs:424-484`, `crates/clustivo-k8s/tests/fakekube_integration.rs:636`, `crates/clustivo-analysis/tests/analysis_suite.rs:1265`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:1198`.
3. **Correctness & Edge-Case Audit:**
   - Fast RBAC discovery (`1-SSAR` / `SSRR` / 60s LRU) and `clustivo-analysis::rbac` (`who_can` + `detect_rbac_escalation_risks`) are solid and well-tested.
   - **`BUG-13.3-1` (`crates/clustivo-gui/src/views/rbac.rs:88-127`):** The GUI's **"Who Can"** bar does **not** use `clustivo_analysis::rbac::who_can`! Instead it checks `rules_blob.contains(tok)` using raw substring matching. As a result, typing `"delete pods"` or `"get secrets"` **completely misses** both `cluster-admin` subjects (line `125` only matches `has_cluster_admin` if the token is literally `"*"` or `"admin"`) AND subjects bound to wildcard `*` Roles (`verbs: ["*"]`, `resources: ["*"]`)! That produces dangerous false negatives during security audits.
   - **`GAP-13.3-1` (`crates/clustivo-gui/src/views/rbac.rs:130-260`):** `detect_rbac_escalation_risks` (`RBAC-ESCALATE` for `impersonate`/`bind`/`escalate` verbs and `RBAC-EXEC` for `pods/exec`) is never called or displayed in the RBAC Explorer view.
   - **`GAP-13.3-2` (`crates/clustivo-gui/src/views/rbac.rs`):** The current authenticated user's own `RbacEffectiveSummary` (cluster-admin status, checked namespace, and `denied_resources` badges) is not surfaced in `:rbac` (only used silently to disable individual buttons).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Wire Real `who_can` Semantics & Escalation Risk Pills Into `views/rbac.rs`** (`clustivo-gui`, `clustivo-analysis`): Parse `<verb> <resource> [namespace]` queries through `who_can` semantics (treating `cluster-admin`, `*` verbs, `*` resources, and `<parent>/*` subresources accurately) and surface `RBAC-ESCALATE` / `RBAC-EXEC` badges alongside `cluster-admin` and `wildcard *`.
   - **`[Quick Win - S]` "My Effective Permissions" Banner in `:rbac`** (`clustivo-gui`): Display `cs.rbac_summary` at the top of `:rbac` showing green/red capability pills (`list namespaces`, `read secrets`, `pods/exec`, `port-forward`, `mutate workloads`) with a 1-click refresh button.

---

### `F-13.4` — Offline Upgrade Readiness & API-Deprecation Scanner

1. **Status Verdict:** `COMPLETE & VERIFIED`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/upgrade.rs:1-789` (`parse_k8s_version` stripping distro suffixes `-eks-*`/`+k3s1`/`-gke.*`, `API_DEPRECATION_MATRIX` covering `v1.22`–`v1.37` including DRA `v1alpha2`/`v1alpha3`/`v1beta1`/`v1beta2`, `ValidatingAdmissionPolicy`, `VolumeAttributesClass`, `ServiceCIDR`/`IPAddress`, `Endpoints`, `scan_upgrade_readiness` checking live `apiVersion`, `last-applied-configuration`, kubelet >2-minor skew, PDB `disruptionsAllowed == 0`, and single-replica non-platform workloads).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs` (`CoreCommand::RunUpgradeReadinessScan` → `real_ops.rs`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/upgrade.rs:15-239` (target version pills `v1.32`–`v1.36`, Ready/Blocked verdict badge, Removed/Deprecated/Drain Blocker counts, kubelet skew strip, finding cards with replacement APIs & remediation); `crates/clustivo-gui/src/host.rs:4026-4039`.
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:247, 292`, `crates/clustivo-gui/tests/visual_layout_audit.rs:368` (`audit_shard_8_upgrade_and_security`).
3. **Correctness & Edge-Case Audit:**
   - Works cleanly end-to-end with zero concrete bugs: version parsing handles cloud/k3s suffixes, live and `last-applied-configuration` APIs are both checked against the chosen target version, kubelet skew nodes are enumerated, and PDB/single-replica drain blockers are flagged accurately.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Clickable `Inspect` Jump Button & Export Report on Upgrade Findings** (`clustivo-gui`): Add an `Inspect` button on each finding card (when `f.target` is `Some(key)`) to open the offending resource's YAML directly, plus Markdown/JSON export for upgrade change tickets.
   - **`[Medium - M]` Scan Decoded Helm Release Manifests for Deprecated APIs** (`clustivo-analysis`, `clustivo-core`): Cross-check rendered `manifest_yaml` inside cached Helm v3/v4 releases (`F-12.1`) to catch deprecated APIs stored inside Helm release secrets before `helm upgrade` fails post-upgrade (matching Pluto / `kubectl-mapkubeapis`).

---

### `F-13.5` — Cloud IAM ↔ RBAC Insights & ServiceAccount Kubeconfig Export

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Cloud IAM Engine:** `crates/clustivo-analysis/src/cloud_iam.rs:1-586` (`analyze_cloud_iam` — correlates AWS EKS IRSA, AWS EKS Pod Identity annotations + `PodIdentityAssociation` CRDs, `kube-system/aws-auth` `mapRoles`/`mapUsers`, GCP GKE Workload Identity, and Azure AKS Workload Identity with ServiceAccounts, Pods, and RBAC bindings).
   - **SA Kubeconfig Minting:** `crates/clustivo-k8s/src/mutations.rs:1897` (`export_service_account_kubeconfig` via Kubernetes `TokenRequest` API with path-traversal validation); `crates/clustivo-core/src/real_ops.rs:1521-1568` (`handle_export_sa_kubeconfig`, gated by `SafetyGuard` `MutationAction::ExportServiceAccountKubeconfig`, redacted SQLite audit log); `crates/clustivo-gui/src/state.rs:944, 1106` (memory zeroization on clear).
   - **GUI Views & Actions:** `crates/clustivo-gui/src/views/security.rs:290-375` (`render_cloud_iam`); `crates/clustivo-gui/src/views/inspector.rs:3587-3634` (ServiceAccount Inspector mint/copy card with 30s clipboard auto-clear); `crates/clustivo-gui/src/host.rs:3132-3155`, `4045-4075`.
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:675`, `crates/clustivo-k8s/src/mutations.rs:2472`, `crates/clustivo-k8s/tests/fakekube_integration.rs:1369`, `crates/clustivo-core/tests/safety_and_mock.rs:1763, 3908`, `crates/clustivo-gui/tests/round4_state_cli.rs:322`.
3. **Correctness & Edge-Case Audit:**
   - Cloud IAM correlation and `SafetyGuard`-protected `TokenRequest` SA kubeconfig minting (with memory zeroization & clipboard auto-clear) are strong.
   - **`BUG-13.5-1` (`crates/clustivo-gui/src/views/security.rs:325-374`):** `render_cloud_iam` renders `provider`, `service_account`, `has_cluster_admin`, `cloud_identity`, and `k8s_roles`, **but completely ignores `b.notes`!** All rich misconfiguration warnings computed by `cloud_iam.rs` (malformed IAM ARN/UUID/GCP email, `default` SA risk, `automountServiceAccountToken=false`, missing `azure.workload.identity/use=true` pod label, `system:masters` RBAC bypass, direct `mapUsers` warning, and pod count) are silently dropped on the floor.
   - **`GAP-13.5-1` (`crates/clustivo-gui/src/views/inspector.rs:3587-3634` + `views/rbac.rs`):** Cloud IAM identity badges are only visible in Security Center → Cloud IAM — not surfaced on the ServiceAccount Inspector Overview or inside the `:rbac` Subject Tree (as specified in `F-13.5`).
   - **`GAP-13.5-2` (`crates/clustivo-gui/src/host.rs:3148` + `views/inspector.rs:3595-3632`):** SA Kubeconfig export hardcodes `expiration_seconds: 3600` (no TTL selector like `15m`/`1h`/`8h`/`24h`) and offers only Copy to Clipboard (no `Save to File` with `0o600` permissions).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Render `b.notes` Warnings, SA Overview IAM Badge & Kubeconfig TTL + File Save** (`clustivo-gui`): Display `b.notes` warning strips in `render_cloud_iam`, show IRSA/Pod Identity/WIF/AKS pills in ServiceAccount Inspector & `:rbac`, add a TTL selector (`15m`/`1h`/`8h`) and `0o600` Save-to-File button alongside Copy.
   - **`[Quick Win - S]` Jump From Cloud IAM Card to ServiceAccount Inspector or Export** (`clustivo-gui`): Add `Inspect SA` and `Mint Kubeconfig` quick buttons right on each `CloudIamBinding` card in Security Center.

---

### `F-13.6` — Security Center: Local Trivy CLI + Trivy Operator CRDs + SBOM

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-core/src/security.rs:1-515` (`run_trivy_cli_scan` with `command_no_window`, `--` injection guard, `0o600` temp manifest + `TempManifestGuard`, 120s timeout, graceful `TrivyNotInstalled`; `parse_trivy_cli_json` for CVE JSON, config misconfigs & CycloneDX SBOM; `extract_trivy_operator_reports` & `parse_trivy_operator_crd` for `VulnerabilityReport`, `ConfigAuditReport`, `RbacAssessmentReport`, `SbomReport`).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:1571-1617` (`handle_run_trivy_scan`, `handle_list_security_reports`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/security.rs:42-288` (`render_reports`); `crates/clustivo-gui/src/host.rs:3530-3560` (`GuiAction::RunLocalTrivyScan`).
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2088, 3375`, `crates/clustivo-core/tests/concurrency_regressions.rs:1361` (`trivy_scan_cancellation_kills_child_and_removes_temp_manifest`), `crates/clustivo-gui/src/state.rs:7197`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-13.6-1` (`crates/clustivo-gui/src/host.rs:3551` + `crates/clustivo-core/src/security.rs:68-86, 212-235`):** **Critical functional bug:** `GuiAction::RunLocalTrivyScan` hardcodes `include_sbom: true`. Inside `run_trivy_cli_scan` (`security.rs:68`), `include_sbom == true` switches the CLI flag from `--format json` to `--format cyclonedx` and sets `report_kind = SecurityReportKind::SbomReport`! Then `parse_trivy_cli_json` (`security.rs:212-235`) takes the CycloneDX early-return branch with `critical: 0, high: 0, medium: 0, low: 0, items: Vec::new()`. Consequently, **every container image scan triggered from the GUI returns ZERO CVEs** and displays `CRIT 0 HIGH 0 MED 0 LOW 0` even on critically vulnerable images!
   - **`GAP-13.6-1` (`crates/clustivo-gui/src/views/security.rs:269`):** Vulnerability/check items inside each report card are hard-truncated at `rep.items.iter().take(4)` with no expand/drill-down, no fixed-version display (`item.fixed_version`), no severity filter, and no clickable CVE `primary_url`.
   - **`GAP-13.6-2` (`crates/clustivo-core/src/security.rs:68`):** Only CycloneDX SBOM format is supported; SPDX (`spdx-json`) mentioned in `F-13.6` is not supported, and there is no button to save/export the raw SBOM JSON artifact.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Separate CVE Scan vs SBOM Scan (or Run Both) in GUI + Fix Default** (`clustivo-gui`, `clustivo-core`): Default `RunLocalTrivyScan` to `include_sbom: false` (real CVE JSON scan), add a dedicated **"Generate SBOM (CycloneDX / SPDX)"** toggle/button, and support `spdx-json` parsing in `security.rs`.
   - **`[Quick Win - S]` Full Expandable CVE Table with Fix-Available Filter & Pod Image Quick-Scan** (`clustivo-gui`): Remove the `take(4)` cap behind a collapsible CVE list showing `vuln_id`, `pkg_name`, `installed → fixed`, and add a 1-click **"Scan Image with Trivy"** button directly inside the Pod/Container Inspector.

---

### `F-13.7` — Custom Policy / Guardrail Rule Packs & SARIF Export

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/policy.rs:1-760` (`evaluate_policy_pack`, `evaluate_policy_pack_with_options`, `default_pod_security_policy_pack` with `id = "builtin-pss-restricted"`, all 7 `PolicyRuleKind`s including `CustomJsonPathEquals`, `export_sarif_2_1_0` / `export_sarif_2_1_0_string`).
   - **Persistence & Backend:** `crates/clustivo-platform/src/store.rs:1759` (`load_policies_or_default`, `save_policies_atomic`); `crates/clustivo-core/src/real_ops.rs:1619-1695` (`handle_run_custom_policy_pack`, `handle_export_sarif`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/security.rs:377-490` (`render_policy_sarif`); `crates/clustivo-gui/src/host.rs:4054-4101`, `2540-2560`.
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:1136`, `crates/clustivo-analysis/tests/round3_domain_fixes.rs:1027`, `crates/clustivo-core/tests/safety_and_mock.rs:1801, 1811`, `crates/clustivo-core/tests/real_backend_e2e.rs:1144`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-13.7-1` (`crates/clustivo-gui/src/views/security.rs:391`, `host.rs:4058, 4095` vs `crates/clustivo-analysis/src/policy.rs:103` + `crates/clustivo-core/src/real_ops.rs:1633-1639, 1673-1676`):** **Critical Pack ID Mismatch:**
     - The GUI dispatches `pack_id = "default-guardrails"` on both sub-tab entry (`host.rs:4058`), button click (`views/security.rs:391`), and SARIF export (`host.rs:4095`).
     - Meanwhile, `default_pod_security_policy_pack()` has `id = "builtin-pss-restricted"`, and `handle_run_custom_policy_pack` (`real_ops.rs:1636`) only accepts `pack_id.is_empty() || pack_id == "builtin-pss-restricted" || pack_id == "default"`.
     - Result on `RealCoreBackend` (with no custom `policies.toml`): clicking **"Run Default Guardrail Pack"** ALWAYS fails with `AppError::not_found("policy pack 'default-guardrails' not found")`, and **"Export SARIF"** (`real_ops.rs:1674`) filters `p.id == "default-guardrails"`, silently dropping **100%** of policy pack violations from the generated SARIF report!
   - **`BUG-13.7-2` (`crates/clustivo-analysis/src/policy.rs:254`):** SARIF `tool.driver.informationUri` points to stale `"https://github.com/clustivo/clustivo"` instead of canonical `"https://github.com/era-oss/clustivo"` (per `F-17.7` / `F-18.6`).
   - **`GAP-13.7-1` (`crates/clustivo-gui/src/views/security.rs:377-490`):** No UI exists to list/select custom policy packs from `policies.toml`, create/edit packs, or validate **local YAML manifests** against policy packs (specified in `F-13.7`).
   - **`GAP-13.7-2` (`crates/clustivo-gui/src/views/security.rs:437`):** Policy violations are truncated at `pol.violations.iter().take(12)` with no `+N more` indicator or `Inspect` button.
   - **`GAP-13.7-3` (`crates/clustivo-gui/src/host.rs:4088-4101` + `views/security.rs:463-482`):** `ExportSarifPack` only populates an inline `CodeView` preview (`cs.last_sarif_json`) with no Save-to-File or Copy button (unlike `ExportSanitizer { sarif: true }`).
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Fix Built-In Pack ID Alias, Stale SARIF URI & Add Save-to-File on SARIF Preview** (`clustivo-core`, `clustivo-analysis`, `clustivo-gui`): Normalize `"default-guardrails"` → `"builtin-pss-restricted"` in both GUI and `real_ops.rs`, update `informationUri`, remove `take(12)` cap, and add Save `.sarif.json` + Copy buttons.
   - **`[Medium - M]` Policy Pack Picker & Local YAML Policy Check Mode** (`clustivo-core`, `clustivo-gui`): Expose `ListPolicyPacks` in Settings/Security Center to switch among user `policies.toml` packs and validate the active YAML Editor draft against selected packs before Server-Side Apply.

---

## Pillar 14 — Local-First FinOps & Rightsizing Estimator (`F-14.1`–`F-14.3`)

### `F-14.1` — Zero-Install Rightsizing & Overprovisioning Insights

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/rightsizing.rs:18-235` (`parse_vpa_recommendations`, `generate_rightsizing_patch_yaml`); `crates/clustivo-analysis/src/capacity.rs:95-290` (`compute_rightsizing_recommendations` comparing requests/limits/usage & VPA `target`, emitting `MissingRequests`, `OomRisk`, `Overprovisioned`, `Idle` with strategic-merge patches).
   - **Backend Handler:** `crates/clustivo-core/src/real_ops.rs:1728-1755` (`handle_compute_rightsizing`); `crates/clustivo-core/src/mock_ops.rs:1569-1589`.
   - **GUI View & Helpers:** `crates/clustivo-gui/src/views/capacity.rs:413-575` (`render_rightsizing` with Preview Patch & Copy Patch buttons), `150-165` (Matrix tab savings KPI); `crates/clustivo-gui/src/state_models.rs:1139-1150` (`build_rightsizing_patch_yaml`).
   - **Verified Tests:** `crates/clustivo-analysis/tests/analysis_suite.rs:1343`, `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:854` (`rightsizing_vpa_patch_yaml_and_pdb_reliability_guardrails`), `crates/clustivo-gui/tests/visual_layout_audit.rs:221`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-14.1-1` (`crates/clustivo-gui/src/state_models.rs:1139-1150`):** When `rec.patch_yaml` is `None` (which `capacity.rs:143` intentionally sets for immutable `Job`s!), `build_rightsizing_patch_yaml` fabricates a broken `kind: Deployment` YAML patch using `metadata.name: rec.pod_name` (a Pod name, not a Deployment name!) and hardcoded container name `app`.
   - **`BUG-14.1-2` (`crates/clustivo-analysis/src/capacity.rs:136`):** `if cpu_req == 0 && mem_req == 0` misses Pods that define CPU request without Memory request (or Memory request without CPU request) — those pods silently skip the `MissingRequests` check!
   - **`BUG-14.1-3` (`crates/clustivo-gui/src/views/capacity.rs:150-165`):** The Matrix tab's `EST. MONTHLY SAVINGS` KPI card computes `(waste_cpu_m / 100) * 3 + waste_mem_gb * 4` using hardcoded `$3` / `$4` constants, completely ignoring the user's configured `gui.config.pricing` sheet!
   - **`GAP-14.1-1` (`crates/clustivo-analysis/src/capacity.rs:122-134` + `rightsizing.rs:20-70`):** Recommendations rely exclusively on instantaneous `metrics.k8s.io` usage + VPA `target` — there is no Prometheus historical `p95`/`p99` query integration, and no Goldilocks-style **Guaranteed** (`target` for requests & limits) vs **Burstable** (`lowerBound` / `upperBound`) QoS mode toggle (even though `ParsedVpa` already parses `lower_*` and `upper_*`!).
   - **`GAP-14.1-2` (`crates/clustivo-analysis/src/capacity.rs:126`):** For multi-container Pods (e.g., app + Envoy/Istio sidecar), `compute_rightsizing_recommendations` applies the total Pod-level CPU/Mem suggestion onto `primary_container_name(pod)` alone, over-sizing the first container.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Fix Immutable-Job Fallback, Single-Sided Missing Requests & Unified Pricing Formula** (`clustivo-analysis`, `clustivo-gui`): Display an explicit immutability note instead of fabricating a `Deployment` patch when `patch_yaml` is `None`, flag partial missing requests (`cpu_req == 0 || mem_req == 0`), and drive the Matrix savings KPI from `gui.config.pricing`.
   - **`[Medium - M]` Goldilocks Guaranteed vs Burstable QoS Toggle + Prometheus 7d p95/p99 Rightsizing** (`clustivo-k8s`, `clustivo-analysis`, `clustivo-gui`): Query 7d `quantile_over_time(0.95/0.99, ...)` per container when Prometheus is connected and let users toggle Guaranteed vs Burstable patch generation from VPA bounds.

---

### `F-14.2` — Optional OpenCost API + Offline Cloud Pricing Sheet

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Client & Local Estimator:** `crates/clustivo-core/src/opencost.rs:1-244` (`build_opencost_allocation_url` with percent-encoded `window`, `fetch_opencost_allocations`, `parse_opencost_allocation_json`, `estimate_local_allocations` with `estimated = true`).
   - **Backend Handler:** `crates/clustivo-core/src/real.rs:3424-3426` → `crates/clustivo-core/src/real_ops.rs:1757-1774` (`handle_fetch_opencost_allocation`).
   - **GUI Views & Settings:** `crates/clustivo-gui/src/views/capacity.rs:577-680` (`render_opencost` with `Estimated` vs `OpenCost` badge); `crates/clustivo-gui/src/views/settings.rs:1309-1370` (editable CPU/Mem/GPU pricing sheet); `crates/clustivo-gui/src/host.rs:4114-4165, 4520-4535`.
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2324, 4257` (`layer2_opencost_live_http_and_local_fallback`, `opencost_url_encodes_window_parameter`).
3. **Correctness & Edge-Case Audit:**
   - **`BUG-14.2-1` (`crates/clustivo-core/src/real_ops.rs:1764` + `crates/clustivo-core/src/opencost.rs:41-75`):** `handle_fetch_opencost_allocation` passes `endpoint_url = None` and **never** queries an in-cluster OpenCost service via **K8s API Service Proxy** (`/api/v1/namespaces/<ns>/services/<svc>:<port>/proxy/allocation`, explicitly specified in `F-14.2`)! Unless the user sets the undocumented `CLUSTIVO_OPENCOST_URL` environment variable to a directly reachable URL, Clustivo always falls back to local estimates even when OpenCost is running in-cluster!
   - **`BUG-14.2-2` (`crates/clustivo-core/src/opencost.rs:175-196`):** In `estimate_local_allocations`, the GPU accumulator `entry.2` (`gpus`) is initialized to `0.0` and **never incremented** (never reads `nvidia.com/gpu` / `amd.com/gpu` / `google.com/tpu` from Pod specs). Thus `gpu_cost_usd` is **always `$0.00`** in local estimates even when the user configures `GPU $/hr` in Settings!
   - **`BUG-14.2-3` (`crates/clustivo-core/src/opencost.rs:220-233`):** In `window_to_hours`, `if let Some(d) = trimmed.strip_suffix('d')` runs **before** `if trimmed == "month" || trimmed == "30d"`, so `"30d"` always returns `720.0` instead of `pricing.hours_per_month` (`730.0`), leaving `"30d"` unreachable dead code.
   - **`GAP-14.2-1` (`crates/clustivo-core/src/opencost.rs:34` + `crates/clustivo-gui/src/host.rs:4119, 4161`):** Both `aggregate=namespace` and `window="7d"` are hardcoded — there is no GUI selector for time window (`24h` / `7d` / `30d`) or aggregation dimension (`Cluster` / `Namespace` / `Workload` / `Label`), nor an OpenCost endpoint URL field in Settings.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Auto-Discover In-Cluster OpenCost via K8s API Service Proxy + Fix GPU Estimation & `"30d"` Branch** (`clustivo-k8s`, `clustivo-core`): Probe `opencost`/`kubecost` Services via `kube::Client` API Service Proxy (just like `F-10.4` Prometheus discovery), extract Pod GPU requests in `estimate_local_allocations`, and reorder `window_to_hours`.
   - **`[Quick Win - S]` Window (`24h`/`7d`/`30d`) & Aggregation (`Namespace`/`Workload`/`Label`) Controls + Cloud Instance Presets** (`clustivo-core`, `clustivo-gui`): Add window & aggregation pills in `render_opencost` and one-click AWS/GCP/Azure regional pricing presets in Settings → Pricing Sheet.

---

### `F-14.3` — PDB & Single-Replica Reliability Guardrails on Rightsizing & Drains

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-analysis/src/rightsizing.rs:329-505` (`assess_workload_reliability`, `assess_drain_pdb_risks`, `summarize_reliability_guardrails`); `crates/clustivo-k8s/src/mutations.rs:1572-1775` (`drain_node` / `drain_node_with_force` with Eviction dry-run & PDB 429 handling).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:354-400` (`handle_drain_node_cmd` running `assess_drain_pdb_risks` on `dry_run`), `1728-1755` (`handle_compute_rightsizing`).
   - **GUI Views:** `crates/clustivo-gui/src/views/inspector.rs:3318-3375` (Node Inspector `Preview Drain` showing `Evictable` + `PDB/Replica Risks` list); `crates/clustivo-gui/src/views/capacity.rs:480-495` (`Single-Replica Risk` / `PDB Protected` / `No PDB` badges on Rightsizing cards).
   - **Verified Tests:** `crates/clustivo-analysis/tests/round1_intelligence_suite.rs:854`, `crates/clustivo-k8s/src/mutations.rs:2631`, `crates/clustivo-k8s/src/fakekube_tests.rs:297`.
3. **Correctness & Edge-Case Audit:**
   - PDB blocking detection (`disruptionsAllowed == 0`, `maxUnavailable == 0`, `minAvailable == 100%` or `>= replicas`) and single-replica warnings work cleanly across both Rightsizing and Node Drain previews.
   - **`BUG-14.3-1` (`crates/clustivo-analysis/src/rightsizing.rs:395-495`):** `assess_workload_reliability` carefully computes `has_pod_anti_affinity` (lines `395-409`), **but never adds an anti-affinity warning to `warnings`, never checks it in `assess_drain_pdb_risks`, and never exposes it on `RightsizingRecommendation` or `DrainPdbRisk`!** Consequently, pod anti-affinity constraints (explicitly required by `F-14.3`) are completely invisible in both Node Drain previews and Rightsizing recommendations!
   - **`GAP-14.3-1` (`crates/clustivo-core/src/real_ops.rs:360-380`):** When `options.dry_run == true`, `handle_drain_node_cmd` returns snapshot-only `assess_drain_pdb_risks` and skips calling `self.pool.drain_node(..., dry_run=true)` (`clustivo-k8s/src/mutations.rs:1572`), bypassing live API-server Eviction `dryRun=All` PDB validation and leaving `evicted_pods` empty (`Vec::new()`) so the GUI always shows **`Evictable: 0`** in Drain Preview!
   - **`GAP-14.3-2` (`crates/clustivo-gui/src/views/inspector.rs:3358`):** Drain preview truncates risks at `rep.risks.iter().take(5)` without a `+N more` indicator when draining a node with >5 risky pods.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Combine Live Eviction Dry-Run + Static PDB/Anti-Affinity Analysis in Drain Preview** (`clustivo-analysis`, `clustivo-core`, `clustivo-gui`): Populate `evicted_pods` via live `pool.drain_node(dry_run=true)` merged with `assess_drain_pdb_risks`, emit `podAntiAffinity` rescheduling warnings (flagging `requiredDuringSchedulingIgnoredDuringExecution` when remaining schedulable nodes < replicas), and display all risks with a collapsible list.
   - **`[Quick Win - S]` Surface `PodAntiAffinity` Badge on Rightsizing Cards** (`clustivo-types`, `clustivo-analysis`, `clustivo-gui`): Add `has_pod_anti_affinity: bool` to `RightsizingRecommendation` so operators know before resizing/restarting tightly pinned workloads.

---

## Pillar 15 — Extensibility, Declarative Plugins, "Ask First" AI Agent Panel & Read-Only MCP (`F-15.1`–`F-15.4`)

### `F-15.1` — Declarative Action Plugins (`plugins.toml`)

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/ecosystem.rs` (`PluginActionDef`, `PluginExecutionResult`).
   - **Engine:** `crates/clustivo-core/src/plugins.rs:1-449` (`load_plugins`, `save_plugins`, `validate_plugin` blocking shell wrappers, combined flags `-ec`/`/c`, interpreters `env`/`python`/`node`/`osascript`, and metacharacters; single-pass `expand_plugin_arg`; UTF-8-safe `truncate_plugin_output`; `execute_plugin_action` enforcing `SafetyGuard` RO locks & Prod typed confirmation + `command_no_window` + detached background reaper).
   - **Backend Handler:** `crates/clustivo-core/src/real_ops.rs:1865-1935` (`handle_run_plugin_action`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/settings.rs:1181-1236` (Plugins card with Reload + Run); `crates/clustivo-gui/src/host.rs:4540-4590`.
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2019, 3575, 3632, 3680, 3693`, `crates/clustivo-core/tests/concurrency_regressions.rs:1302`.
3. **Correctness & Edge-Case Audit:**
   - Security hardening of `plugins.rs` is exemplary (shell-wrapper blocking, single-pass expansion, read-only enforcement unless `read_only_safe = true`, Prod confirmation, background reaper).
   - **`BUG-15.1-1` (`crates/clustivo-gui/src/state.rs:2189` vs `crates/clustivo-core/src/real_ops.rs:1873-1879`):** The GUI seeds two default plugins in memory (`kubectl-neat` and `kubeshark-tap`), showing them with active `Run` buttons in Settings and wiring Topology's `Kubeshark` button to `kubeshark-tap`. However, `handle_run_plugin_action` loads plugins exclusively from `<config_dir>/plugins.toml` (`PluginsFile::default()` = empty `Vec`). On any fresh install without a user-authored `plugins.toml`, clicking **Run** on those visible plugins fails with `AppError::not_found`!
   - **`BUG-15.1-2` (`crates/clustivo-core/src/real_ops.rs:1915`):** Auditing a `confirm = true` plugin execution records `MutationAction::ApplyYaml { force_conflicts: false }` (`"apply_yaml"`) in SQLite instead of a dedicated plugin action variant, polluting the write-audit trail.
   - **`GAP-15.1-1` (`crates/clustivo-gui/src/views/settings.rs:1181` + `shell.rs` + `views/table.rs` + `views/inspector.rs`):** `F-15.1` specifies *"binding hotkeys and context-menu entries to local commands/scripts"*. Currently plugins can ONLY be launched from Settings → Plugins — `PluginActionDef::shortcut` and `scopes` are never bound to keyboard hotkeys or rendered in table row context menus / Inspector quick actions!
   - **`GAP-15.1-2` (`crates/clustivo-gui/src/host.rs:4564, 4580`):** GUI always sends `container: None`, so `$CONTAINER` / `CLUSTIVO_CONTAINER` is always empty even when inspecting a Pod with a selected container.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Seed Built-In Fallback Plugins, Dedicated Audit Action & Pass Active Container** (`clustivo-core`, `clustivo-gui`): Provide built-in fallback defs for `kubectl-neat` and `kubeshark-tap` in `plugins.rs`, add `MutationAction::RunPlugin`, and pass the active Pod container from Inspector/Logs.
   - **`[Medium - M]` Scope-Filtered Context Menu, Inspector Actions & Hotkey Dispatch for Plugins** (`clustivo-gui`): Match `PluginActionDef::scopes` against the active GVK to inject matching plugins into table row context menus, Inspector Actions, Command Palette (`Cmd/Ctrl+K`), and `shell.rs` hotkey dispatch (suppressing when `tx.text_focused()`).

---

### `F-15.2` — ACP & BYOK/Ollama "Ask First" AI Agent Panel

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Engine:** `crates/clustivo-core/src/ai_acp.rs:1-908` (`discover_ai_agents`, `build_redacted_ai_context`, `create_scoped_agent_kubeconfig`, `AiApprovalStore` bounded to 64 proposals / 15m TTL, `run_ai_prompt_with_keychain_arc`, `call_ollama_generate`, `call_openai_compatible`, `validate_ai_http_auth_transport`, `call_local_acp_cli`, `run_acp_child_with_stdin_timeout`, `detect_requested_mutation_proposal`).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:1985-2111` (`handle_list_ai_agents`, `handle_send_ai_prompt`, `handle_approve_ai_action`, `handle_deny_ai_action`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/ai_panel.rs:1-377` (Discover Agents, per-agent model picker, pending proposal side-by-side redacted diff with `Approve` / `Deny`, transcript); `crates/clustivo-gui/src/views/inspector.rs:1332` (`AskAiAboutResource`); `crates/clustivo-gui/src/host.rs:3560-3595, 4630-4672, 4889-4926`.
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2384, 4230`, `crates/clustivo-core/tests/concurrency_regressions.rs:1654`, `crates/clustivo-gui/tests/round4_state_cli.rs:1553`, `crates/clustivo-gui/tests/visual_layout_audit.rs:406`.
3. **Correctness & Edge-Case Audit:**
   - Secret redaction (`SafetyGuard`), non-loopback plaintext HTTP refusal (`validate_ai_http_auth_transport`), bounded TTL approval store, and Ask-First diff preview gating are well-engineered.
   - **`BUG-15.2-1` (`crates/clustivo-core/src/ai_acp.rs:463` + `views/ai_panel.rs` + `views/settings.rs`):** `run_ai_prompt_inner` rejects every prompt with *"enable `ai_config.enabled` in Settings to opt in"* when `ai_config.enabled == false` (the default), **yet no UI control exists anywhere in Settings or AI Panel** to toggle `ai_config.enabled`, select `ai_config.provider` (`AcpCli` / `Ollama` / `OpenAiCompatible` / `Anthropic`), enter `endpoint_url`, or save a BYOK API key into Keychain! Real users must hand-edit `config.toml` to enable AI.
   - **`BUG-15.2-2` (`crates/clustivo-core/src/ai_acp.rs:488-508`):** `AiProviderKind::Anthropic` routes directly into `call_openai_compatible(...)`, posting OpenAI `/v1/chat/completions` JSON with `Authorization: Bearer` — which is rejected by the Anthropic Messages API (`/v1/messages`, `x-api-key`, `anthropic-version`).
   - **`BUG-15.2-3` (`crates/clustivo-core/src/ai_acp.rs:640`):** `call_local_acp_cli` hardcodes `cmd.arg("--print")` for **every** CLI in `KNOWN_ACP_CLI_BINARIES` (`claude`, `codex`, `gemini`, `aider`, `opencode`, `ollama`). While `claude --print` works, `codex --print`, `ollama --print`, `aider --print`, and `opencode --print` fail as invalid CLI flags — and it does not speak ACP JSON-RPC (`agent-client-protocol`)! Additionally, `discover_ai_agents` only checks `PATH` (omitting `~/.local/bin`, `~/.bun/bin`, nvm/fnm, Homebrew fallback paths, and `kiro` CLI, and not flagging CLIs without ACP adapters).
   - **`BUG-15.2-4` (`crates/clustivo-core/src/ai_acp.rs:321-339` + `real_ops.rs:2010-2025`):** `create_scoped_agent_kubeconfig` emits an ephemeral kubeconfig with `client_cert_data_b64: None`, `client_key_data_b64: None`, and `token: None`. Any local CLI agent attempting a read-only `kubectl` query using that `KUBECONFIG` immediately gets `401 Unauthorized`.
   - **`BUG-15.2-5` (`crates/clustivo-gui/src/host.rs:4636-4657` + `real_ops.rs:2084`):** (a) `SelectAiAgentModel` mutates `gui.config.ai_config.model` locally without dispatching `SaveConfig` to `RealCoreBackend`, and `CoreCommand::SendAiPrompt` carries no `model` override, so selecting a model in the AI Panel has zero effect on the backend until the user manually saves Settings; (b) Approving an AI-proposed `DeleteResource` on a Production cluster fails `SafetyGuard::check_command` (`real_ops.rs:2084`) because `detect_requested_mutation_proposal` (`ai_acp.rs:782`) sets `confirmation_name: None` and the AI Panel has no typed-confirmation input.
   - **`GAP-15.2-1` (`crates/clustivo-types/src/config.rs` + `views/ai_panel.rs`):** No per-cluster AI policy (**Ask every time** / **Read only** / **Don't ask**) as specified in `F-15.2`.
   - **`GAP-15.2-2` (`crates/clustivo-gui/src/host.rs:4889-4926`):** `AskAiAboutResource` switches away from the Inspector to `ActiveView::AiPanel` with a prefilled prompt rather than showing an inline YAML diff suggestion inside the YAML editor.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Add AI Opt-In & Provider Config Card in Settings + Fix Per-CLI Flags & Anthropic Messages API** (`clustivo-core`, `clustivo-gui`): Add `Enable AI`, Provider selector, Endpoint URL, Keychain API-key input, and `allowed_namespaces` editor in Settings; dispatch `SaveConfig` on `SelectAiAgentModel`; route `Anthropic` to `/v1/messages` with `x-api-key`; map per-CLI non-interactive flags (`claude --print`, `codex exec`, `gemini -p`, `ollama run <model>`, `opencode run`) until native ACP JSON-RPC lands.
   - **`[Major - L]` True `agent-client-protocol` (ACP) Stdio JSON-RPC Client & Scoped Read-Only Proxy Kubeconfig** (`clustivo-core`): Implement ACP JSON-RPC streaming (tool calls, progress, session resume) and back the agent's ephemeral `KUBECONFIG` with a localhost read-only K8s reverse proxy (allowing only `GET`/`LIST` to the attached cluster + allowed namespaces while redacting Secrets!).

---

### `F-15.3` — Optional Local Read-Only MCP Server

1. **Status Verdict:** `WORKS WITH GAPS / BUGS`
2. **End-to-End Code Trace:**
   - **Server Engine:** `crates/clustivo-core/src/mcp.rs:1-1131` (`LocalMcpServer` strictly `127.0.0.1` + `read_only = true`, `MAX_MCP_CONCURRENT_CONNECTIONS = 64`, `DEFAULT_MCP_IO_TIMEOUT = 10s`, `MAX_MCP_REQUEST_BYTES = 512 KiB` → `413`, OS-CSPRNG Bearer token via `fill_os_random` + `Sha256Hasher` + `constant_time_eq`, `Host`/`Origin` DNS-rebinding/CSRF rejection, `dispatch_jsonrpc_message` exposing 6 read-only tools: `list_clusters`, `list_resources`, `get_resource`, `get_pod_logs`, `run_sanitizer`, `get_topology`, unconditional `SafetyGuard` Secret redaction).
   - **Backend Handlers:** `crates/clustivo-core/src/real_ops.rs:2113-2145` (`handle_start_mcp_server`, `handle_stop_mcp_server`, `handle_mcp_server_status`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/settings.rs:1372-1425` (Start/Stop MCP toggle & status pill); `crates/clustivo-gui/src/host.rs:4673-4686`.
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2485, 4267, 4348, 4403`, `crates/clustivo-core/tests/concurrency_regressions.rs:1195, 1247`, `crates/clustivo-core/tests/real_backend_e2e.rs:799`.
3. **Correctness & Edge-Case Audit:**
   - **`BUG-15.3-1` (`crates/clustivo-core/src/mcp.rs:568-634`) — CRITICAL SECURITY BUG:** In `handle_connection`, `let is_http = buf.starts_with(b"POST ") || buf.starts_with(b"GET ");`. The `Host` check, `Origin` check, and **Bearer token authentication check** execute **ONLY** inside `if is_http { ... }`! The `else` branch (line `633`) reads raw TCP newline-delimited JSON-RPC directly into `dispatch_jsonrpc_message` with **ZERO authentication**! Any unauthenticated local process connecting over raw TCP to `127.0.0.1:<port>` completely bypasses the OS-CSPRNG Bearer token and invokes every MCP tool!
   - **`BUG-15.3-2` (`crates/clustivo-core/src/mcp.rs:1013-1018`):** Look at `namespace_opt_allowed`:
     `None => config.allowed_namespaces.is_empty() || config.allow_cluster_scoped`.
     Because `McpConfig::default()` has `allowed_namespaces = []` and `allow_cluster_scoped = false`, cluster-scoped resources (Nodes, ClusterRoles, PVs, ClusterRoleBindings) are **allowed by default** whenever `allowed_namespaces` is empty — directly violating `F-15.3` (*"excluding cluster-scoped resources by default"*). It should be `None => config.allow_cluster_scoped` unconditionally!
   - **`GAP-15.3-1` (`crates/clustivo-gui/src/views/settings.rs:1372-1425`):** When MCP is started from Settings:
     1. Status displays only `st.bind_address` (`"127.0.0.1"`), omitting `:{st.port}`!
     2. There is **no UI to view or copy the generated session Bearer token** (or a ready-to-paste Claude/Cursor MCP JSON snippet), nor inputs to configure `port`, `allowed_clusters`, `allowed_namespaces`, `allowed_kinds`, or `allow_cluster_scoped`.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Close Raw-TCP Auth Bypass + Fix `allow_cluster_scoped` Default + Copyable MCP Client Config in Settings** (`clustivo-core`, `clustivo-types`, `clustivo-gui`): Reject non-HTTP connections with `400 Bad Request` (or require explicit Bearer auth frame on raw sockets), change `namespace_opt_allowed(None, cfg)` to `cfg.allow_cluster_scoped`, expose `endpoint_url` (`http://127.0.0.1:{port}`) and a masked/copyable Bearer token + one-click *"Copy MCP JSON Config"* button in Settings.
   - **`[Medium - M]` Expand Read-Only MCP Toolset (`get_events`, `get_helm_releases`, `get_attack_paths`, `get_rightsizing`) & MCP Streamable HTTP Transport (`2025-03-26`)** (`clustivo-core`): Add Streamable HTTP SSE support and high-value read-only tools for external SRE/coding agents.

---

### `F-15.4` — Sandboxed WASM Extension API (Manifest & ABI v1 Loader)

1. **Status Verdict:** `PARTIAL / SCOPED` *(matches locked `v0.1.0` manifest + ABI v1 validator scope; full sandboxed runtime execution via `wasmtime` is explicitly deferred to `F-22.4` post-`v0.1.0`)*
2. **End-to-End Code Trace:**
   - **DTOs:** `crates/clustivo-types/src/ecosystem.rs` (`WasmExtensionSummary`).
   - **Validator & Loader:** `crates/clustivo-core/src/wasm_abi.rs:1-486` (`WasmCapability` strictly read-only, `parse_extension_manifest_toml`, `verify_wasm_binary_header` checking `\0asm` magic + version `1` + LEB128 u32 overflow + section bounds, `load_wasm_extension_dir` enforcing symlink refusal, canonical directory containment, and bounded 16 MiB read; `discover_wasm_extension_summaries`).
   - **Backend Handler:** `crates/clustivo-core/src/real_ops.rs:2149-2165` (`handle_list_wasm_extensions`).
   - **GUI View & Actions:** `crates/clustivo-gui/src/views/settings.rs:1427-1528` (WASM Extensions list showing name/version, `ABI v1`, capability pills, valid/invalid badge, and error messages); `crates/clustivo-gui/src/host.rs:4255, 4396`.
   - **Verified Tests:** `crates/clustivo-core/tests/safety_and_mock.rs:2714, 4552, 4628` (`layer2_wasm_abi_manifest_and_binary_validation`, symlink escape + Windows prefix + oversized file without OOM, overflowing 5-byte LEB128).
3. **Correctness & Edge-Case Audit:**
   - Path containment, symlink rejection, bounded 16 MiB streaming read, LEB128 5-byte overflow guard, and read-only capability allowlist are well-hardened.
   - **`BUG-15.4-1` (`crates/clustivo-core/src/wasm_abi.rs:97-157`):** `parse_extension_manifest_toml` uses a naive hand-rolled line parser instead of the `toml` crate already in the workspace:
     - Multi-line `capabilities = [\n  "read_resources",\n]` arrays (valid TOML!) silently drop all capabilities!
     - Inline comments (`abi_version = 1 # v1`) fail `val.parse::<u32>()`.
     - Ignored `[section]` headers allow `[metadata]\nname = "other"` to overwrite top-level `name` / `version`.
   - **`BUG-15.4-2` (`crates/clustivo-core/src/wasm_abi.rs:212-235`):** `verify_wasm_binary_header` accepts any sequence of section IDs `0..=12`, even out-of-order or duplicate non-custom sections (e.g., two Type sections `1, 1` or Code before Function `10, 3`), which are invalid per the WebAssembly binary specification.
4. **Upgrade Opportunities (Make It Best-in-Class):**
   - **`[Quick Win - S]` Replace Hand-Rolled TOML Parser with `toml::from_str` & Strict WASM Section-Order Check** (`clustivo-core`): Deserialize `clustivo-extension.toml` via `#[derive(Deserialize)]` (`deny_unknown_fields` or explicit schema) and enforce strictly ascending IDs for non-custom sections (`sec_id > 0`).
   - **`[Major - L]` Sandboxed Fuel-Limited WASM Runtime (`F-22.4` Roadmap)** (`clustivo-core`): Embed a fuel-metered, WASI-less sandboxed runtime exposing read-only host functions matching `WasmCapability` (`CustomColumn`, `SanitizerRule`, `CustomView`) with memory caps (`64 MiB`) and execution timeouts (`50 ms/call`).

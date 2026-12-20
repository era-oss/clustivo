# Clustivo × Lens 2026 (Lens Plus) UX & Feature Upgrade Specification

> **Status:** Architecture Research & Implementation Blueprint (Read-Only Deliverable)
> **Scope:** Global vs. Per-Cluster Navigation Separation, Lens-Style Cluster Overview (`ActiveView::Pulse`), Auto-Detected Conditional Ecosystem Modules (`Argo CD` + Rollouts, `Flux CD`, `External Secrets`), Free Local-First `Auto Scaling` Dashboard (KEDA + HPA + Karpenter + VPA + Pending Pods), and `Device Resources` (DRA + GPU) Dashboard.
> **Constraints:** Zero new external crates · 100% Local-First & Agentless (zero telemetry, zero mandatory login, zero in-cluster agents) · Strict `AGENTS.md` 9-crate acyclic DAG · Full `SafetyGuard` & Secret-Redaction enforcement · Narrow-pane (`960×620`) & EN/VI `clustivo-i18n` compliance.
> **Companion Audit:** [sidebar-ux-redesign.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/sidebar-ux-redesign.md)

---

## Executive Summary

Clustivo already possesses an unusually deep Kubernetes analysis and operations backend (`clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-core`), including Aggregated Discovery v2, CRD `additionalPrinterColumns`, RFC 7396 GitOps merge patching, Popeye sanitization, and 8 operator micro-views. However, comparing Clustivo's current desktop UX against **Lens 2026 (Lens Plus)** and direct user feedback exposes two structural UX mismatches and five high-value feature gaps:

1. **Scope Confusion (Global vs. Per-Cluster):** `Cluster Catalog`, `Fleet Overview`, `Local Clusters`, `Team Sync`, and `Settings` currently sit in the same flat navigation shell as per-cluster views (`Pods`, `Helm`, `Pulse`). Switching clusters in the Hotbar while viewing `Cluster Catalog` leaves the screen unchanged, creating immediate confusion over which views are cross-cluster vs. cluster-scoped.
2. **Missing Lens-Style Cluster Overview Landing Page:** Clicking a cluster in `Catalog` opens `Workloads` (`views/catalog.rs:342`), while clicking a Hotbar tile keeps whatever view was active (`host.rs:1047`). Meanwhile `ActiveView::Pulse` (`views/pulse.rs`) omits raw Node `Capacity` vs. `Allocatable` breakdowns, lacks a 5-metric (`Usage / Requests / Limits / Allocatable / Capacity`) CPU/Memory gauge, lacks a Pod-capacity gauge, degrades poorly when `metrics-server` is absent, and shows only 6 non-clickable `timeline_entries` instead of a full clickable Cluster Events feed.
3. **Buried Ecosystem Capabilities vs. Auto-Detected Conditional Modules:** Clustivo already parses Argo CD `Application`/`ApplicationSet`/`AppProject`, Flux `Kustomization`/`HelmRelease`/`GitRepository`, ESO `ExternalSecret`/`SecretStore`, KEDA, Karpenter, and DRA `ResourceSlice`/`ResourceClaim`, yet scatters them across `HelmSubTab::GitOps` (which hardcodes Flux `v1`/`v2` versions only!), a tiny 8-row `operators-microview-strip` inside `views/table.rs`, and raw CRD tables.

This specification defines a **complete, concrete, zero-new-crate upgrade** across **7 architecture areas** and a **3-Sprint Phased Roadmap** that matches and surpasses Lens 2026 / Lens Plus—delivering the **Auto Scaling Dashboard** completely free, native, and local-first.

---

## §1. Global (All-Clusters) vs. Per-Cluster Navigation Separation

### 1.1 Root Cause in Current Codebase (`file:line` Verified)

| Defect | Exact Source Location | Observed User Friction |
| :--- | :--- | :--- |
| Global views mixed into per-cluster sidebar | [shell.rs:1915-1947](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1915-L1947) | `Catalog`, `Fleet`, `Federation`, `LocalClusters`, `TeamSync`, `TemplatesPreview`, `AiPanel` render inside the same `OVERVIEW & INSIGHTS` list as `Pulse`, `Sanitizer`, and `Capacity`. |
| Hotbar `SelectCluster` ignores view scope | [host.rs:1047-1114](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L1047-L1114), [state.rs:4649-4669](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L4649-L4669) | Clicking a cluster tile while on `ActiveView::Catalog` switches `gui.active_cluster` in the background, but `gui.active_view` stays `ActiveView::Catalog`—making the click appear broken. |
| Catalog `"Open"` jumps to `Workloads` instead of `Overview` | [catalog.rs:340-344](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/catalog.rs#L340-L344) | Hardcodes `GuiAction::SetActiveView(ActiveView::Workloads)`, skipping the Cluster Overview landing page. |
| Toolbar displays cluster-only controls on Global views | [shell.rs:1750-1890](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1750-L1890) | Namespace picker, `+ YAML`, and Error Zoom remain visible even when viewing `Catalog`, `TeamSync`, or `Settings`. |

### 1.2 Exhaustive Scope Classification of All 31 Existing `ActiveView`s (+ 5 New Lens-2026 Views)

Introduce a compile-time `ViewScope` enum and `ActiveView::scope(self) -> ViewScope` method in `crates/clustivo-gui/src/state.rs`:

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViewScope {
    /// Cross-cluster or offline workspace view rendered under the Global Hub ("All Clusters").
    Global,
    /// Single-cluster (or merged multi-cluster table) view requiring an active cluster context.
    Cluster,
}
```

#### A. Global / Cross-Cluster Scope (`ViewScope::Global` — 9 of 31 Existing Views)

| # | `ActiveView` Variant | Display Name | Scope Rationale |
| :---: | :--- | :--- | :--- |
| 1 | `Catalog` | Cluster Catalog | Master inventory of all kubeconfig contexts, folders, badges, hotbar pins, and cross-cluster Application Projects. |
| 2 | `Fleet` | Fleet Overview | Cross-cluster health rollup, multi-cluster GitOps Fleet Matrix, and aggregated resource/incident status. |
| 3 | `Federation` | Multi-Cluster Federation | Multi-cluster workload distribution across Karmada, OCM, and Rancher Fleet (auto-aggregates hub clusters; can also deep-link from a hub cluster). |
| 4 | `LocalClusters` | Local Clusters & CAPI | Workstation lifecycle management for `k3d`, `kind`, `minikube`, `OrbStack`, `Colima`, `Docker Desktop`, `vCluster`, and CAPI inventory. |
| 5 | `TeamSync` | Encrypted Team Sync | Cross-cluster shared encrypted spaces, workspaces, and conflict resolution. |
| 6 | `TemplatesPreview` | Template Preview (Offline) | Offline Helm/Kustomize manifest rendering and static linting independent of any live cluster connection. |
| 7 | `AiPanel` | AI Agent | Cross-cluster AI troubleshooting workbench (reads active cluster context optionally when one is connected, without being trapped inside a single cluster). |
| 8 | `ErrorLogs` | Error Logs & Diagnostics | App-wide diagnostic ring buffer, crash breadcrumbs, and multi-cluster error history. |
| 9 | `Settings` | Settings | Global application preferences (theme, font scale, EN/VI language, kubeconfig paths, network profiles, keymaps, updater). |

#### B. Per-Cluster Scope (`ViewScope::Cluster` — 22 of 31 Existing Views + 5 New Dedicated Views)

| # | `ActiveView` Variant | Display Name | Sidebar Placement (Harmonized with `sidebar-ux-redesign.md`) |
| :---: | :--- | :--- | :--- |
| 10 | `Pulse` | **Cluster Overview** *(upgraded)* | **Pinned Slot #1 (Default Landing Page)** |
| 11 | `Workloads` | Kubernetes Resources (`Pods`, `Deployments`, `Services`, `Nodes`, `Config`, `Storage`, `RBAC`, `CRDs`) | Core K8s Accordion (above the fold at `960×620` & `1280×800`) |
| 12 | `Helm` | Helm Releases & Charts | Delivery & GitOps |
| 13 | `Topology` | Resource Topology Map | Observe & Maps |
| 14 | `NodeTopology` | Node Topology (`Region › Zone › Node`) | Observe & Maps |
| 15 | `Heatmap` | Pod & Node Heatmap | Observe & Maps |
| 16 | `XRay` | XRay Ownership Tree | Observe & Maps |
| 17 | `PromQl` | PromQL Explorer & Alerts | Observe & Maps |
| 18 | `Timeline` | Change Timeline | Observe & Maps |
| 19 | `Sanitizer` | Cluster Sanitizer (Popeye) | Security & Audit |
| 20 | `Security` | Security Center (Trivy, TLS, Cloud IAM) | Security & Audit |
| 21 | `PolicyReports` | Policy Reports (Kyverno / Trivy / OPA) | Security & Audit |
| 22 | `AttackPaths` | DevSec Attack Paths | Security & Audit |
| 23 | `RuntimeSecurity` | Runtime Security (Falco / Tetragon) | Security & Audit |
| 24 | `Upgrade` | Upgrade Readiness | Security & Audit |
| 25 | `Rbac` | RBAC Explorer (`who-can`) | Security & Audit |
| 26 | `Reachability` | NetworkPolicy Reachability Matrix | Security & Audit |
| 27 | `Capacity` | Capacity Matrix & Rightsizing | Capacity & FinOps |
| 28 | `PvcDisk` | Volume Usage (`df-pv`) | Capacity & FinOps |
| 29 | `Orphans` | Orphan Sweeper | Capacity & FinOps |
| 30 | `GitOpsPr` | GitOps PR Optimizer | Delivery & GitOps |
| 31 | `Pipelines` | CI/CD Pipelines (Tekton / Argo Workflows) | Delivery & GitOps *(conditional badge if absent)* |
| **32** | **`AutoScaling`** *(NEW)* | **Auto Scaling Dashboard** | **Top-level Per-Cluster Section (below Workloads; always available via HPA/Pending Pods, enriched by KEDA/Karpenter/VPA/CA)** |
| **33** | **`DeviceResources`** *(NEW)* | **Device Resources (DRA & GPUs)** | **Conditional Per-Cluster Section (shown only when `resource.k8s.io/*` or GPU nodes exist)** |
| **34** | **`ArgoCd`** *(NEW)* | **Argo CD (+ Rollouts)** | **Conditional Per-Cluster Section (shown only when `argoproj.io` GitOps/Rollouts CRDs exist)** |
| **35** | **`FluxCd`** *(NEW)* | **Flux CD** | **Conditional Per-Cluster Section (shown only when `*.toolkit.fluxcd.io` CRDs exist)** |
| **36** | **`ExternalSecrets`** *(NEW)* | **External Secrets** | **Conditional Per-Cluster Section (shown only when `external-secrets.io` CRDs exist)** |

> **Verification:** `9` Global + `22` existing Per-Cluster = **`31 / 31` existing `ActiveView` variants classified with zero ambiguity**, plus `5` new Per-Cluster views (`36` total post-upgrade).

### 1.3 Visual Mode Architecture: "All Clusters" Global Hub vs. "Cluster `<name>`" Mode

Introduce an explicit `WorkspaceMode` derived directly from `gui.active_view.scope()`:

```text
+------+----------------------------------+---------------------------------------------+
| 56px | 236px Sidebar                    | Main Content                                |
+------+----------------------------------+---------------------------------------------+
| [🌐] |  === GLOBAL HUB MODE ===         |  Toolbar: [All Clusters] [Global RO] [⌘K]   |
| ALL  |  ALL CLUSTERS                    |  (No Namespace picker, no +YAML, no ErrorZ) |
| ════ |  ▌[☰] Cluster Catalog       (5)  |                                             |
| [P1] |   [◈] Fleet Overview             |  Cluster Catalog cards:                     |
| ● P  |   [⬡] Multi-Cluster Federation   |   • prod-us-east   [Open Overview →]        |
|      |   [⚡] Local Clusters & CAPI     |   • staging-eu     [Open Overview →]        |
| [S1] |   [⇄] Encrypted Team Sync        |   • dev-local-k3d  [Open Overview →]        |
| ●    |  ── TOOLS & PREFERENCES ───────  |                                             |
|      |   [▤] Template Preview (Offline) |                                             |
| [D1] |   [✨] AI Agent                  |                                             |
| ● L  |   [⚠] Error Logs            [2]  |                                             |
| ---- |   [⚙] Settings                   |                                             |
| [?]  |                                  |                                             |
| [⚙]  |                                  |                                             |
+------+----------------------------------+---------------------------------------------+
         ↓ Click cluster tile [P1] in Hotbar (or "Open" in Catalog) ↓
+------+----------------------------------+---------------------------------------------+
| 56px | 236px Sidebar                    | Main Content                                |
+------+----------------------------------+---------------------------------------------+
| [🌐] |  ← All Clusters                  |  Toolbar: prod-us-east › Overview           |
|      |  [● prod-us-east] [v1.34] [PROD] |           [All NS ▾] [+YAML] [RO] [⌘K]      |
| ════ |  [ 🔍 Filter cluster nav... ⌘K ] |---------------------------------------------|
|▌[P1] |  ▌[♡] Cluster Overview      ●    |  Control Plane Strip: /livez /readyz v1.34  |
| ● P  |  ▾ WORKLOADS                24   |  [CPU Ring]   [Memory Ring]   [Pods Ring]   |
|      |    Pods                     18●  |  Embedded Cluster Events (Warnings & Errors)|
| [S1] |    Deployments               4   |  Degraded Workloads & Quick-Jump Triage     |
| ●    |  ▾ AUTO SCALING              ●   |                                             |
|      |  ▾ DEVICE RESOURCES          8   |  (Auto-detected sections ONLY appear when   |
| [D1] |  ▸ ARGO CD                  12   |   matching CRDs exist on prod-us-east!)     |
| ● L  |  ▸ FLUX CD                   9   |                                             |
| ---- |  ▸ EXTERNAL SECRETS         15   |                                             |
| [?]  |  ▸ NETWORKING / STORAGE / CONFIG |                                             |
| [⚙]  |  ▸ OBSERVE / SECURITY / CAPACITY |                                             |
+------+----------------------------------+---------------------------------------------+
```

**Visual Differentiation Rules:**
1. **Hotbar Zone Split (`render_hotbar`, [shell.rs:1006-1230](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1006-L1230)):**
   - **Top Global Hub Tile (`hotbar-global-hub`):** Replaces the ambiguous `CL` → `Fleet` button with a clear **All Clusters** hub button (`🌐` / `ALL`) displaying a left `3px` accent bar whenever `gui.active_view.scope() == ViewScope::Global`. Clicking it toggles to `gui.last_global_view` (default `ActiveView::Catalog`).
   - **Crisp Horizontal Divider (`2px`)** separating Global Hub from per-cluster tiles.
   - **Cluster Tiles (`hotbar-cluster-{id}`):** Active left accent bar & highlighted fill render **ONLY** when `gui.active_view.scope() == ViewScope::Cluster && gui.active_cluster == Some(cid)`. When in Global Mode, the previously focused cluster tile shows only a subtle muted ring (`accent_col.alpha(0.35)`), making it visually obvious that the user is NOT currently inside a cluster view!
   - **Bottom Global Utility Icons:** `Shortcuts (?)`, `ErrorLogs (⚠ + unread dot)`, `Settings (⚙)`. Remove duplicate `Catalog` from bottom of Hotbar once Global Hub is at the top (or make clicking Global Hub open `Catalog` by default).
2. **Sidebar Context Header:**
   - In **Global Mode**, Sidebar shows a compact `"ALL CLUSTERS"` header with connected/total cluster count pill (`3/5 connected`) and lists strictly the 9 `ViewScope::Global` views.
   - In **Cluster Mode**, Sidebar opens with a compact **Cluster Context Strip** (`← All Clusters` back link + active cluster accent dot + name + `PROD`/`RO` pill) followed by the Unified Quick Filter (per `sidebar-ux-redesign.md`), `Cluster Overview` (`ActiveView::Pulse`) pinned at Slot #1, Core K8s Resources, Auto-Detected Ecosystem Modules, and Collapsible Intelligence Domains.
3. **Toolbar Adaptation (`build_toolbar`, [shell.rs:1700-1895](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1700-L1895)):**
   - In **Global Mode**: Hide cluster-scoped `Namespace Picker`, `+ YAML`, `Error Zoom`, and per-cluster `RO` lock; display `"All Clusters › <View Name>"` breadcrumb, Global Read-Only toggle, `⌘K`, Theme, and Language controls.
   - In **Cluster Mode**: Display `<Cluster Name> › <View / Kind>` breadcrumb, Namespace Picker, `+ YAML`, Error Zoom, Read-Only / Break-Glass indicator, `⌘K`, Theme, and Language controls.

### 1.4 Exact State Machine for Hotbar Cluster Clicks & View Transitions

Add two small fields to `GuiState` (`crates/clustivo-gui/src/state.rs`):
- `pub last_global_view: ActiveView` (default: `ActiveView::Catalog`)
- `pub last_cluster_view: HashMap<ClusterId, ActiveView>` (default empty → resolves to **`ActiveView::Pulse`**!)

#### Transition Matrix (Deterministic & Zero-Surprise)

| Current State | User Action | Resulting `active_cluster` | Resulting `active_view` | Side Effects |
| :--- | :--- | :--- | :--- | :--- |
| **Global View** (e.g. `Catalog`, `Fleet`, `Settings`) | Click Cluster Tile `C` in Hotbar (or `Cmd/Ctrl+1..9`, or `"Open"` in Catalog) | `Some(C)` | `last_cluster_view.get(&C).copied().unwrap_or(ActiveView::Pulse)` **(defaults to Cluster Overview on first open!)** | Connects/hydrates `C`, watches `Nodes` + `Pods` + `Events`, runs `enqueue_view_refresh`, syncs active tab. |
| **Per-Cluster View** (e.g. `Workloads/Pods`, `Pulse`, `AutoScaling`, `Helm`) | Click *another* Cluster Tile `C2` in Hotbar | `Some(C2)` | **Preserves current `active_view`** (and `active_kind` on `Workloads`). *Exception:* if current view is a conditional CRD module (`ArgoCd`/`FluxCd`/`ExternalSecrets`/`DeviceResources`) and `C2` is already connected with 0 matching CRDs, shows clean `"Not installed on <C2>"` card with 1-click `"Open Cluster Overview"` button (never silently jumps away mid-comparison unless user clicks the button). | Records `last_cluster_view[C1] = current_view`; unwatches `C1`; clears stale transient selection/modals (`select_cluster_local`); hydrates `C2`; refreshes current view for `C2`. |
| **Per-Cluster View** | Click the *same* Cluster Tile `C` again | `Some(C)` | If not on `Pulse`, clicking active tile is a no-op (or double-click returns to `Pulse`); never triggers redundant reconnect. | None. |
| **Global View** | Click the *previously active* Cluster Tile `C` | `Some(C)` | Re-enters Cluster Mode at `last_cluster_view.get(&C).copied().unwrap_or(ActiveView::Pulse)`. | Immediately leaves `Catalog`/`Fleet`—**directly fixing the user's reported bug!** |
| **Per-Cluster View** | Click Hotbar **Global Hub (`ALL`)** or sidebar `"← All Clusters"` | Preserved in background (`Some(C)`) | `last_global_view` (default `ActiveView::Catalog`) | Saves `last_cluster_view[C] = prev_view`; enters Global Mode cleanly. |
| **Any View** | `Alt+Click` Cluster Tile `C2` | Multi-cluster `selected_clusters` toggled | If currently on a Global view, switches to `ActiveView::Workloads` (merged multi-cluster table); if already on `Workloads`/`Capacity`, stays in place. | Updates merged table watches. |
| **Any View** | `Shift+Click` Cluster Tile `C2` | Keeps primary cluster | Opens `C2` in Split Pane secondary view (defaulting secondary view to `ActiveView::Pulse`). | `OpenClusterInSplitPane(C2)`. |

**Catalog `"Open"` Button Fix (`crates/clustivo-gui/src/views/catalog.rs:340-344`):**
Replace the two-action dispatch (`SelectCluster` + hardcoded `SetActiveView(ActiveView::Workloads)`) with a single `GuiAction::SelectCluster(cid_open.clone())`—which automatically transitions from `Catalog` (Global) into Cluster Scope at `Cluster Overview` (`ActiveView::Pulse`, or the cluster's last per-cluster view).

---

## §2. Lens-Style Cluster Overview Landing Page (Upgrading `ActiveView::Pulse`)

### 2.1 Audit of Current `views/pulse.rs` vs. Lens Overview Expectations

Inspecting [pulse.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/pulse.rs#L1-L1360), [capacity.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-analysis/src/capacity.rs#L370-L470), [node_topology.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-analysis/src/node_topology.rs#L395-L440), and [projection.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L1185-L1242):

1. **Missing Raw Node `Capacity` (`status.capacity`):** `project_node` ([projection.rs:1224-1235](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L1224-L1235)) only stores `status.allocatable.cpu` in `cpu_limit_m` and `status.allocatable.memory` in `mem_limit_bytes`. `CapacityRow` ([metrics.rs:67-89](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-types/src/metrics.rs#L67-L89)) has `cpu_allocatable_m`, `mem_allocatable_bytes`, and `pod_capacity` (actually allocatable pods), **but does not store raw `cpu_capacity_m`, `mem_capacity_bytes`, or `pod_raw_capacity`**.
2. **Incomplete CPU/Memory Breakdown:** `pulse.rs:212-267` shows only a single percentage bar (`used / alloc`) and hides `Requests`, `Limits`, `Allocatable`, and `Capacity`—the exact 5 figures Lens users rely on to spot scheduling exhaustion vs. actual runtime pressure vs. overcommit ratio.
3. **Missing Pod Capacity Gauge:** `pulse.rs:285-296` displays `Healthy / Total` pods without comparing total scheduled pods (`Running` + `Pending` + `Failed`) against **Cluster Allocatable Pod Capacity** (`sum(node.status.allocatable.pods)`).
4. **Weak Fallback Without `metrics-server`:** When `cs.metrics` is empty, `pulse.rs:483-500` shows an empty placeholder box instead of smoothly rendering `Requests` & `Limits` against `Allocatable` & `Capacity`.
5. **Non-Clickable, Truncated Events Feed:** `pulse.rs:823-880` renders at most 6 rows from `cs.timeline_entries` (losing `Event` `Reason`, `Type`, `Count`, and `involvedObject`), and rows cannot be clicked to open the Inspector on the affected Pod/Node/Deployment.

### 2.2 Upgraded Cluster Overview Layout & Wireframe

```text
+---------------------------------------------------------------------------------------+
| Cluster Overview   prod-us-east • v1.34.2 • https://api.prod.internal    [Refresh]    |
+---------------------------------------------------------------------------------------+
| CONTROL PLANE & NODES  [● /livez OK] [● /readyz OK] [etcd: Healthy] [coredns: Healthy]|
|                        [Nodes: 6/6 Ready] [0 Unschedulable] [0 Pressure]  [Nodes →]   |
+---------------------------------------------------------------------------------------+
| +-------------------------+ +-------------------------+ +---------------------------+ |
| | CPU             [Live]  | | MEMORY          [Live]  | | PODS                      | |
| |   ╭───────╮  Usage 42%  | |   ╭───────╮  Usage 58%  | |   ╭───────╮  142 / 660    | |
| |   │  42%  │  Req   76%  | |   │  58%  │  Req   81%  | |   │  22%  │  alloc cap    | |
| |   ╰───────╯  Lim  134%⚠ | |   ╰───────╯  Lim  118%⚠ | |   ╰───────╯  (660 raw)    | |
| | Usage:       19.4 cores | | Usage:       108.2 GiB  | | ● Running:    136         | |
| | Requests:    35.0 cores | | Requests:    150.4 GiB  | | ● Pending:      4  [View] | |
| | Limits:      61.6 cores | | Limits:      220.0 GiB  | | ● Failed:       2  [View] | |
| | Allocatable: 46.0 cores | | Allocatable: 186.0 GiB  | | ○ Succeeded:   11         | |
| | Capacity:    48.0 cores | | Capacity:    192.0 GiB  | | [GPU: 4/8 · 2 DRA Slices] | |
| +-------------------------+ +-------------------------+ +---------------------------+ |
+---------------------------------------------------------------------------------------+
| CLUSTER EVENTS  [Warnings & Errors ● (14)] [All (89)]  [Filter events...]  [Burst ▁▃█]|
| [Correlated Incident: payments-api CrashLoop (2 alerts · 9 events)  Root: Pod/pay..→] |
| TYPE     REASON            INVOLVED OBJECT (clickable)  NS     MESSAGE          CNT T |
| ● Warn   FailedScheduling  Pod/ml-worker-7c9d ↗         ml     0/6 nodes: Ins.. ×12 2m|
| ● Warn   BackOff           Pod/payments-5d9c ↗          prod   Back-off resta.. ×9  3m|
| ● Warn   Unhealthy         Pod/api-gw-2b4a ↗            prod   Readiness prob.. ×4  6m|
| ● Warn   OOMKilling        Node/ip-10-0-4-12 ↗          —      Memory cgroup .. ×1  9m|
+---------------------------------------------------------------------------------------+
| DEGRADED WORKLOADS (3)                   | QUICK INSIGHTS & TREND                     |
| payments-5d9c     [CrashLoop] [Logs][Ins]| Sanitizer: 82/100 (B)  [Open Sanitizer →]  |
| ml-worker-7c9d    [Pending]   [Logs][Ins]| Auto Scaling: 1 At Limit [Open Scaling →]  |
| api-gw-2b4a       [NotReady]  [Logs][Ins]| CPU/Mem 30m Trend [▾ Expand Chart / Table] |
+---------------------------------------------------------------------------------------+
```

### 2.3 Detailed Component Specifications

1. **Multi-Ring / Layered Resource Gauges (CPU, Memory, Pods):**
   - Rendered using `rune::canvas_with` (zero new crates; extending `views::score_ring` into a concentric 2-arc or layered ring: outer track = `Allocatable`, secondary faint arc = `Requests / Allocatable`, primary vivid arc = `Usage / Allocatable` when live metrics exist, or `Requests / Allocatable` in fallback mode) paired with a crisp 5-row tabular-numeral (`ty_mono_num`) breakdown table:
     - **CPU:** `Usage`, `Requests (% of Allocatable)`, `Limits (% of Allocatable; amber ≥100%, red ≥200%)`, `Allocatable`, `Capacity` (plus tooltip showing System Reserved = `Capacity − Allocatable`).
     - **Memory:** `Usage`, `Requests (% of Allocatable)`, `Limits (% of Allocatable; amber ≥100%, red ≥150%)`, `Allocatable`, `Capacity`.
     - **Pods:** `Running`, `Pending`, `Failed`, `Succeeded`, `Allocatable Capacity`, `Raw Capacity`. Clicking `Pending` or `Failed` jumps directly to `ActiveView::Workloads` (`Pod`) with pre-applied filter `status = Pending` or Error Zoom!
   - **Graceful Fallback Without `metrics-server` / Prometheus:**
     - Detect `has_live_usage = summary.cpu_usage_m.is_some() || summary.mem_usage_bytes.is_some()`.
     - When `!has_live_usage`: badge switches from `[Live · metrics.k8s.io]` to `[Requests/Limits · metrics-server not detected]`, `Usage` row shows `— (no metrics-server)`, and the ring gauge plots **`Requests / Allocatable`** with a secondary hatch/outline for **`Limits / Allocatable`**. Zero blank error boxes.
   - **Calculation Invariant:** Exclude terminal Pods (`status.phase` in `Succeeded | Failed`) when summing active Pod `Requests`, `Limits`, and active slot usage against Node `Allocatable`, matching `kubectl describe node` and Lens behavior.
2. **Embedded Cluster Events Table (`pulse-events-table`):**
   - Backed by full `/v1/Event` (and `events.k8s.io/v1/Event`) records cached in `cs.resources_by_kind` (sorted newest-first by `lastTimestamp` / `eventTime` / `creationTimestamp`), falling back to `cs.timeline_entries` if `Event` RBAC is `403`.
   - **Default Filter:** `Warnings & Errors Only` (`pulse_events_warnings_only = true` by default!) with 1-click switch to `All`, inline search filter, and the existing 6-bucket Event Burst Histogram compacted to an inline sparkline pill.
   - **Clickable `Involved Object` Resolution:** `project_event` ([projection.rs:1671](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L1671)) extracts `involvedObject.{apiVersion,kind,namespace,name,uid}` (and `events.k8s.io/v1` `regarding.*`) plus `count` / `series.count` and `lastTimestamp` / `eventTime`. Clicking the object cell dispatches `GuiAction::OpenInspector { key, tab: InspectorTab::Overview }` (matching existing cached UID or synthesizing the `ObjectKey` so `FetchResourceFull` loads it on demand!).
   - **Correlated Incidents Rollup:** Collapsible banner directly above the Events table when `!cs.incidents.is_empty()` with 1-click `root_candidate` navigation.
3. **Hydration on Cluster Connect:**
   - Extend `enqueue_cluster_hydration_cmds` ([host.rs:947](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L947)) to start lightweight background watches for `/v1/Node`, `/v1/Pod`, and `/v1/Event` (bounded to recent events) and compute `ClusterOverviewSummary` via `clustivo-analysis::overview::compute_cluster_overview(&snapshot, now_ms)` so the Cluster Overview renders rich CPU/Memory/Pod/Event data within milliseconds of connecting.

### 2.4 Pure-Rust DTO & Analysis Contract

- **`crates/clustivo-types/src/metrics.rs`**:
  - Add `#[serde(default)] pub cpu_capacity_m: Option<u64>`, `#[serde(default)] pub mem_capacity_bytes: Option<u64>`, `#[serde(default)] pub pod_raw_capacity: Option<u32>` to `CapacityRow`.
  - Add `ClusterOverviewSummary` (CPU/Mem 5-field metrics + source kind, Pod phase breakdown + allocatable/raw pod capacity, Node readiness/pressure/unschedulable counts, GPU/DRA totals, sorted `ClusterOverviewEventRow` list with clickable `involved_object: Option<ObjectKey>`).
- **`crates/clustivo-analysis/src/overview.rs`** *(new pure in-memory module)*:
  - `pub fn compute_cluster_overview(snapshot: &ClusterSnapshot, ns_scope: &NamespaceScope, now_epoch_ms: i64) -> ClusterOverviewSummary`
  - Extracts Node `status.capacity` and `status.allocatable`, excludes `Succeeded`/`Failed` pods from active requests/limits, classifies Event severity (`Warning`/`Error`/`Normal`), parses `involvedObject` / `regarding`, and deduplicates event counts.

---

## §3. Auto-Detected Dedicated `Argo CD` Module (+ Argo Rollouts)

### 3.1 Conditional Activation Rule (Zero Bloat on Non-Argo Clusters)

The **`Argo CD`** sidebar section is **completely hidden** unless `ClusterRuntimeState::discovered_kinds` (or cached `resources_by_kind`) contains at least one Argo CD or Argo Rollouts CRD in group `argoproj.io`:

| Detection Group | Triggering Kinds | Must NOT Trigger On |
| :--- | :--- | :--- |
| **Argo CD Core** | `argoproj.io`: `Application`, `ApplicationSet`, `AppProject` | `argoproj.io`: `Workflow`, `CronWorkflow`, `WorkflowTemplate`, `ClusterWorkflowTemplate` (these belong exclusively to `ActiveView::Pipelines`!) |
| **Argo Rollouts** | `argoproj.io`: `Rollout`, `AnalysisTemplate`, `ClusterAnalysisTemplate`, `AnalysisRun`, `Experiment` | — |

Helper function in `clustivo-analysis/src/gitops_detect.rs` (or `operators.rs`):
- `detect_cluster_ecosystem_modules(snapshot: &ClusterSnapshot) -> DetectedEcosystemModules { argo_cd: bool, argo_rollouts: bool, flux_cd: bool, external_secrets: bool, dra_or_gpu: bool, keda: bool, karpenter: bool, vpa: bool }`

### 3.2 Audit of Existing Support vs. Gaps

| Capability | Current Status in Clustivo | Gap to Close |
| :--- | :--- | :--- |
| `Application` parser + Sync/Refresh/Terminate patches | **Exists** in [gitops.rs:73-163](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-helm/src/gitops.rs#L73-L163), [gitops.rs:648-717](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-helm/src/gitops.rs#L648-L717) | Add multi-source (`spec.sources[*]`) display, `spec.project` column, `status.history` revision list, and interactive managed-resource sync tree (`status.resources[*]`). |
| `ApplicationSet` & `AppProject` parsers | **Exists** in [gitops.rs:479-630](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-helm/src/gitops.rs#L479-L630) | Surface in dedicated `Application Sets` & `Projects` sub-tabs with generated-app counts (via `ownerReferences`) and generator badges; currently buried inside flat list in `views/helm.rs:290`. |
| `GitOpsSync` / `GitOpsReconcile` / `GitOpsSuspend` | **Exists** in [real_ops.rs:1200-1305](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-core/src/real_ops.rs#L1200-L1305), guarded by `SafetyGuard` (`MutationAction::GitOpsReconcile`) | Add Hard Refresh (`argocd_refresh_patch(true)`), Terminate Operation (`argocd_terminate_patch()`), and Partial Resource Sync UI (`ArgoSyncResourceTarget`). |
| **Argo Rollouts** (`Rollout`, `AnalysisTemplate`, `AnalysisRun`, `ClusterAnalysisTemplate`, `Experiment`) | **Missing (0% implemented)** | Add full pure-Rust parsers in `clustivo-helm/src/argo_rollouts.rs`, canary/blue-green step visualizer, and Promote/PromoteFull/Abort/Retry/Restart patch builders. |
| **Argo CD Settings** (Repositories, Clusters, Accounts, GPG Keys) | **Missing (0% implemented)** | Read standard K8s Secrets/ConfigMaps in Argo namespace (`argocd.argoproj.io/secret-type in (repository, repo-creds, cluster)`, `argocd-cm`, `argocd-rbac-cm`, `argocd-gpg-keys-cm`)—100% agentless, zero Argo API server login, strict Secret redaction! |
| **Argo CD Dashboard** | **Missing** | Dedicated KPI + Sync/Health matrix + Degraded/OutOfSync triage table. |

### 3.3 Dedicated `Argo CD` Sidebar Tree & Sub-Views (Matching Lens 2026)

```text
▾ ARGO CD                              14 ●   (hidden unless argoproj.io CD/Rollouts CRDs exist)
   [◔] Dashboard                              (Health & Sync KPIs, Degraded Apps, Active Rollouts)
   [▦] Applications                     10 ●  (argoproj.io/v1alpha1 Application)
   [◫] Application Sets                  2    (argoproj.io/v1alpha1 ApplicationSet)
   [▤] Projects                          2    (argoproj.io/v1alpha1 AppProject)
   [⇄] Rollouts                          4    (shown when Rollout CRDs exist: Rollouts | AnalysisTemplates | AnalysisRuns | Experiments)
   [⚙] Settings                               (Repositories | Clusters | Accounts & RBAC | GPG Keys — read-only from K8s Secrets/ConfigMaps)
```

1. **Dashboard Sub-View:**
   - **Sync Status KPI Bar:** `Synced` (green), `OutOfSync` (amber), `Unknown` (neutral).
   - **Health Status KPI Bar:** `Healthy`, `Progressing`, `Degraded` (red), `Suspended`, `Missing`.
   - **Rollouts Summary Strip** (when Argo Rollouts detected): `Healthy`, `Paused (awaiting promotion)`, `Progressing`, `Degraded / Aborted`, plus active `AnalysisRuns`.
   - **OutOfSync & Degraded Applications Table:** Prioritized list with 1-click `Sync` (opens existing Argo Sync Dialog with Prune / Dry-Run / Apply-Only / Force / Revision), `Refresh`, `Hard Refresh`, and `Inspect` (showing live managed-resource tree from `status.resources` where each managed K8s object is clickable to open in Clustivo Inspector!).
2. **Rollouts Sub-View & Canary / Blue-Green Step Visualization:**
   - **Canary Step Pipeline Strip:** Parses `spec.strategy.canary.steps[*]` alongside `status.currentStepIndex`, `status.currentStepHash`, `status.canary.weights`, `status.pauseConditions`, and `status.phase`:
     ```text
     Rollout: checkout-api  [Canary · Paused at step 3/5]  Stable: v2.4.1 (4)  Canary: v2.5.0 (2)
     [✓ setWeight 10%] ──▶ [✓ pause 5m] ──▶ [✓ analysis: pass] ──▶ [⏸ pause (manual)] ──▶ [○ setWeight 100%]
                                                                    [Promote Step] [Promote Full] [Abort] [Restart]
     ```
   - **Blue-Green Card:** Displays Active Service, Preview Service, `autoPromotionEnabled`, Active vs. Preview ReplicaSet/Image, and `Promote` / `Abort` buttons.
   - **AnalysisRuns / AnalysisTemplates / ClusterAnalysisTemplates / Experiments:** Dedicated sub-tabs showing per-metric provider (`prometheus`, `datadog`, `web`, `job`, `wavefront`), success/failure counts, and measurement values.
3. **Settings Sub-View (Pure K8s API — Zero Argo Server Token):**
   - Auto-discovers Argo CD install namespace from `Application` / `AppProject` namespaces (defaulting to `"argocd"`).
   - Lists Secrets by label `argocd.argoproj.io/secret-type=repository` / `repo-creds` (displaying **only non-sensitive fields**: `name`, `url`, `type`, `project`, `enableOCI`, `insecure`—never decoding `password`, `sshPrivateKey`, `tlsClientCertKey`, or `githubAppPrivateKey`!), `argocd.argoproj.io/secret-type=cluster` (displaying **only** `name`, `server`, `namespaces`—never decoding `config` tokens!), plus `ConfigMap/argocd-cm`, `ConfigMap/argocd-rbac-cm`, and `ConfigMap/argocd-gpg-keys-cm` (key fingerprints only).
4. **Argo Rollouts Patch Builders & `SafetyGuard` Matrix:**

| Action | Kubernetes Merge Patch (`RFC 7396`) | Subresource Handling | `SafetyGuard` Tier |
| :--- | :--- | :--- | :--- |
| `ArgoRolloutAction::PromoteStep` | `{"spec":{"paused":false},"status":{"pauseConditions":null}}` *(removes pause condition; clears `spec.paused`)* | Checks `DiscoveryCache` `capabilities.subresources.contains("status")`; patches `/status` + main if needed | `MutationAction::GitOpsReconcile` (`StandardMutation`; blocked by RO) |
| `ArgoRolloutAction::PromoteFull` | `{"spec":{"paused":false},"status":{"promoteFull":true,"pauseConditions":null}}` | Same as above | **`MutationAction::ArgoRolloutHighRisk`** (`HighRiskConfirmationRequired` on **Production** — requires typing Rollout name!) |
| `ArgoRolloutAction::Abort` | `{"status":{"abort":true}}` | Same as above | **`MutationAction::ArgoRolloutHighRisk`** (`HighRiskConfirmationRequired` on **Production**!) |
| `ArgoRolloutAction::Retry` | `{"status":{"abort":false}}` | Same as above | `MutationAction::GitOpsReconcile` (`StandardMutation`) |
| `ArgoRolloutAction::Restart` | `{"spec":{"restartAt":"<RFC3339>"}}` | Main resource merge-patch | `MutationAction::GitOpsReconcile` (`StandardMutation`) |
| `ArgoCdAction::HardRefresh` | `argocd_refresh_patch(true)` (`argocd.argoproj.io/refresh: "hard"`) | Main resource merge-patch | `MutationAction::GitOpsReconcile` (`StandardMutation`) |
| `ArgoCdAction::TerminateOperation` | `argocd_terminate_patch()` (`{"operation":null}`) | Main resource merge-patch | **`HighRiskConfirmationRequired` on Production** |

All mutations persist a diff + summary entry into SQLite audit history (`LocalStore`).

---

## §4. Auto-Detected Dedicated `Flux CD` Module

### 4.1 Conditional Activation Rule & Multi-Version Discovery Fix

- **Activation Trigger:** Shown in Per-Cluster Sidebar **ONLY** when `DiscoveryCache` contains any `*.toolkit.fluxcd.io` group (`source.toolkit.fluxcd.io`, `kustomize.toolkit.fluxcd.io`, `helm.toolkit.fluxcd.io`, `notification.toolkit.fluxcd.io`).
- **Critical Version Fix:** Replace the hardcoded `"kustomize.toolkit.fluxcd.io/v1/Kustomization"` and `"helm.toolkit.fluxcd.io/v2/HelmRelease"` map lookups in [views/helm.rs:300-305](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/views/helm.rs#L300-L305) with dynamic multi-version discovery & lookup across all served Flux API versions:

| Flux CRD Kind | API Group | Fallback Version Order (Preferred First) |
| :--- | :--- | :--- |
| `Kustomization` | `kustomize.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `HelmRelease` | `helm.toolkit.fluxcd.io` | `["v2", "v2beta2", "v2beta1"]` |
| `GitRepository` | `source.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `HelmRepository` | `source.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `HelmChart` | `source.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `OCIRepository` | `source.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `Bucket` | `source.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |
| `Alert` | `notification.toolkit.fluxcd.io` | `["v1beta3", "v1beta2"]` |
| `Provider` | `notification.toolkit.fluxcd.io` | `["v1beta3", "v1beta2"]` |
| `Receiver` | `notification.toolkit.fluxcd.io` | `["v1", "v1beta2"]` |

Use `DiscoveryCache::resolve_kind` to pick the cluster's exact served version, and `list_optional_resource_with_version_fallback` ([discovery.rs:582](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/discovery.rs#L582)) for on-demand hydration with graceful `403`/`404` tolerance.

### 4.2 Dedicated `Flux CD` Sidebar Tree & Sub-Views (Matching Lens 2026)

```text
▾ FLUX CD                              18 ●   (hidden unless *.toolkit.fluxcd.io CRDs exist)
   [◔] Dashboard                              (Health Cards, Source → Reconciler Lineage, Failures)
   [⚓] Helm Releases                    6 ●  (helm.toolkit.fluxcd.io HelmRelease)
   [◫] Kustomizations                    5    (kustomize.toolkit.fluxcd.io Kustomization)
   [🔔] Notifications                    3    (Sub-tabs: Alerts | Providers | Receivers)
   [⇄] Sources                           4    (Sub-tabs: GitRepos | HelmRepos | HelmCharts | OCIRepos | Buckets)
```

1. **Dashboard Sub-View:**
   - **4 Domain Health KPI Cards:** `Sources` (`Ready / Failed / Suspended`), `Kustomizations` (`Ready / Reconciling / Failed / Suspended`), `Helm Releases` (`Ready / Failed / Suspended`), `Notifications` (`Alerts / Providers / Receivers`).
   - **Source → Reconciler Lineage Card (Pure-Rust Graph in `clustivo-helm/src/flux.rs`):**
     - Correlates `spec.sourceRef` on `Kustomization`, `spec.chart.spec.sourceRef` / `spec.chartRef` on `HelmRelease`, and `spec.dependsOn` chains into an interactive horizontal flow tree:
       ```text
       GitRepository/flux-system (main@a1b2c3d) [Ready]
        ├──▶ Kustomization/infrastructure (./infra) [Ready · 18 objects]
        │     └──▶ Kustomization/apps (./apps) [Failed · dependency/apply error] [Reconcile] [Force-Sync]
        └──▶ HelmRepository/bitnami (https://charts.bitnami.com) [Ready]
              └──▶ HelmRelease/redis (v19.5.0) [Ready] ──▶ [Open Decoded Helm Release →]
       ```
     - Clicking any node opens its Inspector Drawer; clicking `HelmRelease`'s decoded link jumps straight to Clustivo's zero-CLI Helm v3 revision/values/diff viewer (`ActiveView::Helm`)!
   - **Failed & Stalled Reconcilers Table** + **Recent Flux Events** (`source-controller`, `kustomize-controller`, `helm-controller`, `notification-controller`).
2. **Reconcile / Suspend / Resume / Force-Sync Actions:**
   - **Reconcile:** `flux_reconcile_patch(&now_rfc3339)` (`metadata.annotations["reconcile.fluxcd.io/requestedAt"] = <RFC3339>`).
   - **Suspend / Resume:** `flux_suspend_patch(true | false)` (`spec.suspend`).
   - **Force-Sync (`Reconcile with Source`):** Resolves the reconciler's referenced `sourceRef` (same or cross-namespace `sourceRef.namespace`), patches `reconcile.fluxcd.io/requestedAt` on the Source first, then patches `reconcile.fluxcd.io/requestedAt` (plus `reconcile.fluxcd.io/forceAt` on `HelmRelease` v2 when forcing a chart re-run) on the `Kustomization`/`HelmRelease`.
   - **SafetyGuard:** Every action runs through `SafetyGuard` (`MutationAction::GitOpsReconcile`), respecting `global_read_only`, per-cluster `read_only`, and Break-Glass unlocks, with SQLite audit logging.

---

## §5. Auto-Detected Dedicated `External Secrets` Module

### 5.1 Conditional Activation Rule & Placement

- **Activation Trigger:** Shown in Per-Cluster Sidebar **ONLY** when `DiscoveryCache` detects any `external-secrets.io` or `generators.external-secrets.io` CRD (`ExternalSecret`, `SecretStore`, `ClusterSecretStore`, `ClusterExternalSecret`, `PushSecret`, or any generator kind).
- **Placement:** Top-level collapsible ecosystem group **`External Secrets`** positioned immediately below `Config & Secrets` (matching Lens 2026's clean dedicated module navigation while keeping it visually adjacent to `ConfigMaps` & `Secrets`).

### 5.2 Audit of Existing Support vs. Upgrade Scope

Clustivo already has `OperatorKind::ExternalSecrets` in [operators.rs:483-539](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-analysis/src/operators.rs#L483-L539) (basic status extraction for `ExternalSecret`, `SecretStore`, `ClusterSecretStore`) and `"force-sync"` in [host.rs:5770-5784](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L5770-L5784).

**Upgrades Required:**
1. **Multi-Version CRD Support:** Support `external-secrets.io/v1` (ESO v0.16+ / v1.0 GA) with fallback to `v1beta1` and `v1alpha1` (`PushSecret`, `generators.external-secrets.io/v1alpha1`).
2. **RFC 7396 Merge Patch for Force-Refresh:** Upgrade `force-sync` from SSA `ApplyYaml` ([host.rs:5771](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L5771)) to `pool.merge_patch_object` (`{"metadata":{"annotations":{"force-sync":"<unix_secs>"}}}`) so forcing a refresh never collides with Argo CD / Flux Server-Side Apply field managers!
3. **Full 6-Sub-View Module (Matching Lens 2026):**

```text
▾ EXTERNAL SECRETS                     21 ●   (hidden unless external-secrets.io CRDs exist)
   [◔] Dashboard                              (Sync Health, Failing Secrets/Stores, Provider Matrix)
   [🔑] External Secrets                 12 ●  (external-secrets.io v1/v1beta1 ExternalSecret)
   [▤] Secret Stores                      4    (SecretStore + ClusterSecretStore w/ connectivity badges)
   [⬡] Cluster External Secrets           2    (ClusterExternalSecret w/ provisioned/failed ns)
   [⬆] Push Secrets                       1    (external-secrets.io/v1alpha1 PushSecret)
   [⚡] Generators                        2    (generators.external-secrets.io/v1alpha1 *)
```

- **Dashboard:**
  - KPI Cards: `ExternalSecrets` (`Synced / SyncError / Pending`), `SecretStores` (`Valid / Invalid`), `ClusterExternalSecrets` (`Ready / Partial / Error`), `PushSecrets` (`Synced / Error`), `Generators` (count by kind).
  - **Sync Errors & Unhealthy Stores Table:** Shows `Condition.Reason` & `Condition.Message` (e.g., `SecretSyncedError: failed to get secret from AWS SecretsManager: AccessDenied`), store provider badge, last refresh time, and 1-click **Force Refresh** / **Inspect**.
- **Secret Stores (`SecretStore` + `ClusterSecretStore`):**
  - Unified table with `Scope` pill (`Cluster` vs. `Namespaced`), `Provider` badge (`aws.secretsmanager`, `aws.parameterstore`, `vault`, `gcpsm`, `azurekv`, `kubernetes`, `onepassword`, `doppler`, `webhook`, `fake`), `Connectivity` status pill (`Valid` green / `InvalidProviderConfig` red / `Unknown` neutral from `status.conditions[type=Ready]`), `Auth Method` summary, and `Consumers` count (live cross-reference of `ExternalSecret` + `ClusterExternalSecret` + `PushSecret` referencing the store).
- **Generators (`generators.external-secrets.io/v1alpha1`):**
  - Dynamically discovers **all** served kinds in `generators.external-secrets.io` (`Password`, `ECRAuthorizationToken`, `VaultDynamicSecret`, `Fake`, `GCRAccessToken`, `ACRAccessToken`, `STSSessionToken`, `UUID`, `Webhook`, `GithubAccessToken`, `Grafana`, `QuayAccessToken`, `CloudsmithAccessToken`), rendering kind filter pills and tailored config columns.

### 5.3 Secret-Redaction Safety Invariants (Non-Negotiable)

1. **Target K8s Secret Navigation Remains Redacted:** Clicking a target `Secret` link from an `ExternalSecret` row opens `InspectorTab::Secrets` with every value masked as `[REDACTED]`; plaintext reveal requires explicit user action (`CoreCommand::RevealSecret`) + verified RBAC `get secrets` + `Zeroize` on drawer close.
2. **Generator & Store Spec Sanitization in `projection.rs`:**
   - Extend `build_thin_summary_json` ([projection.rs:647](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L647)) so `generators.external-secrets.io/*/Fake` replaces all values under `spec.data` with `"[REDACTED]"`, and any `SecretStore` / `ClusterSecretStore` / `Webhook` generator headers containing `Authorization`, `Token`, `ApiKey`, or `Password` are redacted in cached `summary_json` and audit diffs (`SafetyGuard::redact_json`).
3. **Read-Only & Production Gates:** `ForceRefresh` (`force-sync` annotation) is gated by `SafetyGuard` (`MutationAction::ExternalSecretForceSync`, blocked when `global_read_only` or per-cluster `read_only` is active; audited in SQLite).

---

## §6. Dedicated `Auto Scaling` Dashboard (Clustivo FREE & Local-First)

Lens Plus gates its Auto Scaling Dashboard behind a paid cloud tier. Clustivo delivers a **100% free, native, zero-agent, pure-Rust Auto Scaling Dashboard** powered strictly by standard Kubernetes APIs and `clustivo-analysis::autoscaling`.

### 6.1 Visual Layout Blueprint (Matching Lens Plus Screenshot)

```text
+---------------------------------------------------------------------------------------------+
| Auto Scaling   [● Degraded]  [Namespace: All ▾]  [Refresh]                                  |
| Operators: [● KEDA running] [● Karpenter running] [● VPA running] [○ Cluster Autoscaler]    |
+---------------------------------------------------------------------------------------------+
| +----------------+ +-----------------+ +---------------+ +---------------+ +--------------+ |
| | SCALED OBJECTS | | HPAs            | | PENDING PODS  | | NODE POOLS    | | NODE CLAIMS  | |
| |    11 / 14     | |     8 / 10      | |       6       | |     2 / 3     | |   14 / 16    | |
| | 2 fail·1 pause | |   2 at max      | | 2 nominated   | |  1 at limit   | | 2 launching  | |
| +----------------+ +-----------------+ +---------------+ +---------------+ +--------------+ |
+---------------------------------------------------------------------------------------------+
| NODE POOLS (3)                                                                              |
| NODE POOL        STATUS      NODES  CPU USED / LIMIT   CPU REQ %       MESSAGE              |
| general-compute  [At limit]  14/14  224 / 224 cores   [█████████] 96%  Cannot grow: cpu at  |
|                                                                        its limit of 224 c   |
| gpu-inference    [Ready]      4/6    64 / 192 cores   [████░░░░░] 48%  2 not ready · 1 expi |
|                                                                        ring soon · 4 spot   |
| system-pool      [Ready]      3/3    12 / 48 cores    [███░░░░░░] 31%  Healthy · on-demand  |
+---------------------------------------------------------------------------------------------+
| NEEDS ATTENTION (5)                                         [All] [Errors] [At Limit] [Pod] |
| SEVERITY   KIND           OBJECT               NS      REASON / MESSAGE             ACTION  |
| ● Failing  ScaledObject   order-consumer       prod    Kafka trigger auth failed   [Pause][I]|
| ● At limit HPA            api-gateway-hpa      prod    10/10 replicas (CPU 94%/70%)[Inspect]|
| ● Pending  Pod            ml-batch-9f8a        ml      FailedScheduling: Insuffic..[Triage] |
| ● Drifted  NodeClaim      gpu-inference-k8s2q  —       AMI drift detected (42m)    [Inspect]|
+---------------------------------------------------------------------------------------------+
| RECENT SCALING ACTIVITY                                     [Warnings Only ●] [All] [Filter]|
| TIME  TYPE   KIND        OBJECT             MESSAGE                                    CNT  |
| 1m    ● Warn Pod         ml-batch-9f8a      0/21 nodes available: Insufficient cpu     ×14  |
| 3m    ● Warn HPA         api-gateway-hpa    ScalingLimited: desired 14 capped at max 10 ×6  |
| 5m    ● Norm NodeClaim   gpu-inf-9a1b       Launched EC2 instance (g5.2xlarge, spot)    ×1  |
| 8m    ● Warn ScaledObj   order-consumer     Error getting scale metric from kafka       ×9  |
+---------------------------------------------------------------------------------------------+
```

### 6.2 Exact Kubernetes API / CRD Data Sources (Zero In-Cluster Agents)

| Component | Exact API Group / Version / Kind | Fields Inspected | Graceful Fallback When Absent |
| :--- | :--- | :--- | :--- |
| **HPA** | `autoscaling/v2` `HorizontalPodAutoscaler` *(fallback `autoscaling/v1`)* | `spec.{minReplicas,maxReplicas,scaleTargetRef,metrics}`, `status.{currentReplicas,desiredReplicas,currentMetrics,conditions[AbleToScale,ScalingActive,ScalingLimited]}` | Always built-in on every K8s cluster! |
| **KEDA** | `keda.sh/v1alpha1` `ScaledObject`, `ScaledJob` | `metadata.annotations["autoscaling.keda.sh/paused", "autoscaling.keda.sh/paused-replicas"]`, `spec.{scaleTargetRef,minReplicaCount,maxReplicaCount,triggers}`, `status.conditions[Ready,Active,Fallback,Paused]` | KPI card shows `—` (`KEDA not installed`); operator pill dimmed. |
| **Karpenter** | `karpenter.sh/v1` *(fallback `v1beta1`)* `NodePool`, `NodeClaim`; `karpenter.k8s.aws/v1` `EC2NodeClass` | `NodePool`: `spec.{limits,disruption,template.spec.expireAfter}`, `status.{resources,conditions[Ready]}`<br>`NodeClaim`: `labels["karpenter.sh/nodepool","karpenter.sh/capacity-type"]`, `status.{nodeName,capacity,conditions[Launched,Registered,Initialized,Ready,Drifted,Disrupting]}` | **Fallback for non-Karpenter clusters:** Synthesizes virtual Node Pools from `Node` labels (`node_topology::detect_node_pool`: EKS Managed NodeGroups, GKE NodePools, AKS AgentPools) + optional `kube-system/cluster-autoscaler-status` ConfigMap! |
| **VPA** | `autoscaling.k8s.io/v1` `VerticalPodAutoscaler` | Reuses existing `clustivo-analysis::rightsizing::parse_vpa_recommendations` (`spec.updatePolicy.updateMode`, `status.recommendation.containerRecommendations`) | Operator pill dimmed; zero errors. |
| **Cluster Autoscaler** | `v1` `ConfigMap` (`kube-system/cluster-autoscaler-status`) + `v1` `Pod` (`app=cluster-autoscaler`) | Parses `Health: Healthy/Unhealthy`, node group min/max/current counts from YAML/text status blob if readable (`403`/`404` ignored). | Operator pill dimmed. |
| **Pending Pods** | `v1` `Pod` | `status.phase == "Pending"`, `status.conditions[type=PodScheduled]` (`status=="False"`, `reason=="Unschedulable"`, `message`), `status.nominatedNodeName` | Always built-in! |
| **Nodes** | `v1` `Node` | `status.{allocatable,conditions}`, `labels` (pool, spot/on-demand, zone, instance-type), joined with Pod CPU/Mem requests for accurate `CPU Requested %` per pool. | Always built-in! |
| **Scaling Events** | `v1` `Event` / `events.k8s.io/v1` `Event` | Filters to `involvedObject.kind` in `{ScaledObject, ScaledJob, HorizontalPodAutoscaler, VerticalPodAutoscaler, NodePool, NodeClaim}` OR `Pod`/`Node` events with scaling reasons (`FailedScheduling`, `TriggeredScaleUp`, `NotTriggerScaleUp`, `ScaleDown`, `SuccessfulRescale`, `FailedGetResourceMetric`, `Nominated`, `Disrupted`, `Evicted`). | Always built-in! |

### 6.3 Pure-Rust Analysis Engine (`crates/clustivo-analysis/src/autoscaling.rs`)

Zero I/O, deterministic unit-testable engine producing `AutoScalingReport` (defined in `crates/clustivo-types/src/autoscaling.rs`):

1. **Operator Running Detection (Zero Extra Network Calls):**
   - Checks `DiscoveryCache` CRDs + searches already-watched Pods (or controller Pods in `kube-system`/`keda`/`karpenter`/`autoscaling` namespaces) for running `keda-operator`, `karpenter`, `vpa-recommender`/`vpa-updater`, and `cluster-autoscaler` containers. Reports `Running` / `Degraded` / `CrdsOnly` / `NotInstalled`.
2. **Node Pool Diagnostic Synthesizer:**
   - Computes `cpu_used_cores` (from `NodePool.status.resources.cpu` or summed Node `allocatable.cpu`), `cpu_limit_cores` (from `NodePool.spec.limits.cpu`), and `cpu_requested_pct` (summed Pod `cpu_request_m` on pool nodes ÷ pool allocatable CPU).
   - Determines pool `NodePoolStatus`:
     - **`AtLimit`**: `spec.limits.cpu` present and `status.resources.cpu >= 98%` of limit (or memory limit reached) → synthesizes exact message `"Cannot grow: cpu at its limit of <N> cores"`.
     - **`Drifted`**: any `NodeClaim` in pool has `Drifted=True`.
     - **`Degraded`**: any `Node` or `NodeClaim` in pool is `NotReady`.
     - **`Ready`**: healthy.
   - Composes concise multi-signal summary (e.g., `"2 not ready · 1 expiring soon · 7 spot"`) by checking `NodeClaim` `Ready=False`, `expireAfter` within 20% remaining TTL, and `capacity-type=spot`.
3. **Prioritized `NeedsAttention` Queue:**
   - Emits typed `ScalingAttentionItem` entries with `severity`, `category` (`Failing`, `AtLimit`, `Pending`, `Drifted`, `Paused`), `key: ObjectKey`, `reason`, `message`, and `quick_actions`:
     - KEDA `ScaledObject`: **1-click Pause / Resume** (reusing `autoscaling.keda.sh/paused` merge-patch via `SafetyGuard`!) + **Inspect**.
     - `HPA` at max: **Inspect** / **YAML** (to adjust `maxReplicas`).
     - `Pending` `Pod`: **Triage** (`InspectorTab::Overview` with `PodTriageCard`) / **Events**.
     - `Drifted` / stalled `NodeClaim`: **Inspect** / **Node Topology**.
4. **Top-Level Overall Health Rollup:**
   - `Error` (`Blocked`) if any `NodePool` is `AtLimit` while `Pending` unschedulable pods exist, or any `ScaledObject` is `Failing`.
   - `Warning` (`Degraded`) if any `HPA` is `AtLimit`, any `Pod` is `Pending` > 2m, any `NodeClaim` is `Drifted`, or any `ScaledObject` is `Paused`.
   - `Healthy` otherwise.

---

## §7. Dedicated `Device Resources` (DRA & Accelerators) Section & Dashboard

### 7.1 Conditional Activation Rule

The **`Device Resources`** sidebar section is **auto-activated ONLY when** either:
1. `DiscoveryCache` contains `resource.k8s.io/*` (`v1`, `v1beta2`, `v1beta1`, `v1alpha3`) APIs (`ResourceClaim`, `ResourceClaimTemplate`, `DeviceClass`, `ResourceSlice`), **OR**
2. Any cluster `Node` reports extended accelerator capacity (`nvidia.com/gpu`, `amd.com/gpu`, `intel.com/gpu`, `habana.ai/gaudi`, `aws.amazon.com/neuron`, `google.com/tpu`, or `nvidia.com/mig-*`).

Also fixes the hardcoded English `"DRA & Accelerators"` string in [shell.rs:1985](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1985) by introducing localized `nav.device_resources` (`en`: `"Device Resources"`, `vi`: `"Tài nguyên Thiết bị (DRA)"`).

### 7.2 Dedicated Sidebar Tree & Sub-Views (Matching Lens 2026)

```text
▾ DEVICE RESOURCES                     12     (hidden unless resource.k8s.io or GPU nodes exist)
   [◔] Overview Dashboard                     (GPU/Accelerator Pool + DRA Allocation Matrix)
   [▦] Resource Claims                   5    (resource.k8s.io/* ResourceClaim)
   [▤] Resource Claim Templates          2    (resource.k8s.io/* ResourceClaimTemplate)
   [◈] Device Classes                    2    (resource.k8s.io/* DeviceClass)
   [⬡] Resource Slices                   3    (resource.k8s.io/* ResourceSlice)
```

### 7.3 Missing `projection.rs` Projections & Pure-Rust DRA Analyzer

1. **Extend `crates/clustivo-k8s/src/projection.rs`:**
   - `project_resource_slice` ([L1553](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L1553)) and `project_resource_claim` ([L1593](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-k8s/src/projection.rs#L1593)) already exist!
   - **Add `project_device_class` (`resource.k8s.io/*/DeviceClass`):** Extracts `Driver(s)` from `spec.selectors[*].cel.expression` (parsing `device.driver == "..."`), `Selectors` count, and sets `status_phase = "Active"`.
   - **Add `project_resource_claim_template` (`resource.k8s.io/*/ResourceClaimTemplate`):** Extracts `DeviceClasses` (`spec.spec.devices.requests[*].deviceClassName`), `Requests` count, `AllocationMode` (`ExactCount`/`All`), and sets `status_phase = "Active"`.
   - **Enhance `project_node`:** Extract multi-vendor extended accelerator allocatable & capacity (`nvidia.com/gpu`, `amd.com/gpu`, `intel.com/gpu`, `habana.ai/gaudi`, `aws.amazon.com/neuron`, `google.com/tpu`, `nvidia.com/mig-*`) into `extra_columns["Accelerators"]` (e.g., `"4× nvidia.com/gpu"`).
2. **Add `crates/clustivo-analysis/src/device_resources.rs` (Pure In-Memory):**
   - Cross-references `ResourceSlice.spec.devices[*]` (by `(driver, pool.name, device.name)`) against `ResourceClaim.status.allocation.devices.results[*]` (matching `(driver, pool, device)`) to compute exact **Allocated vs. Available DRA devices per Slice and per Node**!
   - Cross-references `ResourceClaim.status.reservedFor[*]` (`resource`, `name`, `uid`) against `Pod` records so users can click directly from a GPU/DRA device to the consuming Pod.
   - Aggregates traditional extended-resource GPUs (`nvidia.com/gpu`, `amd.com/gpu`, etc.) from `Node.status.allocatable` vs. non-terminal `Pod.spec.containers[*].resources.requests` into the same unified **Node Accelerator & DRA Matrix**—giving clusters migrating from device plugins to Kubernetes 1.32–1.34+ DRA a single pane of glass.
   - Surfaces **Pending Claims** (`status.allocation == null`) and **Orphaned Allocated Claims** (`status.allocation != null && reservedFor.is_empty()`) directly on the Overview Dashboard.

---

## §8. Concrete Phased Implementation Roadmap (Strict 9-Crate DAG)

Every sprint strictly respects `AGENTS.md`:
- **Zero new external crates** (100% existing `kube`, `serde_json`, `rune`, `rune-kit`, `clustivo-*` stack).
- **Acyclic Layering:** `clustivo-types` (L0) → `clustivo-k8s` / `clustivo-helm` / `clustivo-analysis` (L1, zero cross-L1 deps, `clustivo-analysis` 100% pure in-memory) → `clustivo-core` (L2) → `clustivo-i18n` (L2.5) → `clustivo-gui` (L3).
- **Narrow-Pane & Cross-OS Hygiene:** Every text widget uses `.wrap().w_full().min_w(0.0)` or `.truncate().shrink().min_w(0.0)`; every pill/chip bar uses `.flex_wrap().shrink().min_w(0.0)`.

### Sprint 1 — Global-vs-Cluster Navigation Separation + Lens-Style Cluster Overview (`[M]`, High Impact)

| Layer | Crate & Exact File Paths | Concrete Changes |
| :---: | :--- | :--- |
| **L0** | `crates/clustivo-types/src/metrics.rs`<br>`crates/clustivo-types/src/command.rs` | Add `cpu_capacity_m`, `mem_capacity_bytes`, `pod_raw_capacity` to `CapacityRow`; add `ClusterOverviewSummary`, `ClusterOverviewEventRow`, `ResourceCapacityBreakdown`; add `CoreCommand::ComputeClusterOverview` & `CoreEvent::ClusterOverviewReady`. |
| **L1** | `crates/clustivo-k8s/src/projection.rs` | Extend `project_node` to retain `status.capacity` (`cpu`, `memory`, `pods`); extend `project_event` to extract `involvedObject`/`regarding` (`apiVersion`, `kind`, `namespace`, `name`, `uid`), `count`/`series.count`, and `lastTimestamp`/`eventTime`. |
| **L1** | `crates/clustivo-analysis/src/overview.rs` *(new)*<br>`crates/clustivo-analysis/src/capacity.rs`<br>`crates/clustivo-analysis/src/lib.rs` | Pure `compute_cluster_overview(&ClusterSnapshot, &NamespaceScope, now_ms)` computing 5-field CPU/Memory (`Usage/Req/Lim/Alloc/Cap`), Pod phase breakdown vs. allocatable/raw capacity, Node readiness/pressure rollup, clickable Event rows, and `MetricsSourceKind::RequestsLimits` fallback. Update `capacity.rs` to populate raw capacity fields. |
| **L2** | `crates/clustivo-core/src/{real.rs,real_ops.rs,mock.rs,mock_seed.rs}` | Wire `ComputeClusterOverview` in `RealCoreBackend` & `MockCoreBackend`; enrich `mock_seed.rs` nodes with realistic `status.capacity` > `status.allocatable` and warning `Event`s with `involvedObject`. |
| **L2.5** | `crates/clustivo-i18n/src/{en.rs,vi.rs}` | Add `nav.all_clusters`, `nav.cluster_overview`, `nav.back_to_all_clusters`, `overview.usage`, `overview.requests`, `overview.limits`, `overview.allocatable`, `overview.capacity`, `overview.metrics_fallback`, `overview.events_warnings_only`, `overview.events_all` (100% EN/VI parity). |
| **L3** | `crates/clustivo-gui/src/{state.rs,host.rs,shell.rs,views/pulse.rs,views/catalog.rs}` | Implement `ViewScope` (`Global`/`Cluster`) on all 31 `ActiveView`s; add `last_global_view` & `last_cluster_view`; update `SelectCluster` state machine (Global → Cluster enters `Pulse` on first open; Cluster → Cluster preserves view); split Hotbar Global Hub vs. Cluster Tiles & Global vs. Cluster Sidebar; fix `catalog.rs` `"Open"` action; upgrade `views/pulse.rs` with 3 Lens-style gauges + clickable Cluster Events table; hydrate `Node`/`Pod`/`Event` watches on connect. |
| **Tests** | `crates/clustivo-analysis/src/overview.rs`<br>`crates/clustivo-gui/tests/` | Unit tests for `compute_cluster_overview` (with & without `metrics-server`, excluding terminal pods); state-machine tests for Global→Cluster & Cluster→Cluster hotbar switching; sharded headless `CpuPainter` layout tests at `1280×800` & `960×620` (`<30s` each). |

---

### Sprint 2 — Free Local-First `Auto Scaling` Dashboard + `Device Resources` (DRA) Dashboard (`[M]`)

| Layer | Crate & Exact File Paths | Concrete Changes |
| :---: | :--- | :--- |
| **L0** | `crates/clustivo-types/src/autoscaling.rs` *(new)*<br>`crates/clustivo-types/src/dra.rs` *(new)*<br>`crates/clustivo-types/src/{lib.rs,command.rs}` | Add `AutoScalingReport`, `AutoScalingOperatorStatus`, `NodePoolScalingRow`, `NodePoolStatus`, `ScalingAttentionItem`, `ScalingActivityEvent`; add `DeviceResourcesReport`, `NodeAcceleratorRow`, `DraSliceSummary`, `DraClaimSummary`, `DetectedEcosystemModules`; add `CoreCommand::{InspectAutoScaling, InspectDeviceResources}` & matching `CoreEvent`s. |
| **L1** | `crates/clustivo-k8s/src/{discovery.rs,projection.rs}` | Add `fetch_autoscaling_resources` (graceful multi-version probe for `autoscaling/v2` HPA, `keda.sh/v1alpha1` `ScaledObject`/`ScaledJob`, `karpenter.sh/v1`+`v1beta1` `NodePool`/`NodeClaim`, `autoscaling.k8s.io/v1` VPA, `kube-system/cluster-autoscaler-status` CM) and `fetch_dra_resources` (`resource.k8s.io/*` `v1`/`v1beta2`/`v1beta1`/`v1alpha3` 4 kinds); add `project_device_class`, `project_resource_claim_template`, and multi-vendor GPU extraction in `projection.rs`. |
| **L1** | `crates/clustivo-analysis/src/autoscaling.rs` *(new)*<br>`crates/clustivo-analysis/src/device_resources.rs` *(new)*<br>`crates/clustivo-analysis/src/operators.rs` | Implement pure `analyze_autoscaling(&ClusterSnapshot, &NamespaceScope, now_ms)` (5 KPIs, Node Pool `At limit` / `Drifted` / spot diagnostics, virtual Node Pool fallback when Karpenter absent, `NeedsAttention` queue, scaling Event timeline); implement pure `analyze_device_resources(&ClusterSnapshot, &NamespaceScope)` (DRA Slice↔Claim allocation join + multi-vendor GPU matrix); add `detect_cluster_ecosystem_modules`. |
| **L2** | `crates/clustivo-core/src/{real.rs,real_ops.rs,mock.rs,mock_seed.rs}` | Wire `InspectAutoScaling` and `InspectDeviceResources` in `RealCoreBackend` & `MockCoreBackend`; seed realistic KEDA/HPA/Karpenter/Pending-Pod and DRA/GPU fixtures in `mock_seed.rs` + `fakekube.rs`. |
| **L2.5** | `crates/clustivo-i18n/src/{en.rs,vi.rs}` | Add `nav.autoscaling`, `nav.device_resources` (fixing hardcoded `"DRA & Accelerators"`), plus Auto Scaling & DRA KPI/status keys (100% EN/VI parity). |
| **L3** | `crates/clustivo-gui/src/{state.rs,host.rs,shell.rs,views/mod.rs}`<br>`crates/clustivo-gui/src/views/autoscaling.rs` *(new)*<br>`crates/clustivo-gui/src/views/device_resources.rs` *(new)* | Add `ActiveView::AutoScaling` and `ActiveView::DeviceResources` (`ViewScope::Cluster`); add conditional `Device Resources` sidebar group (`dra_or_gpu`); render full Lens-Plus-style Auto Scaling Dashboard (operator status bar, 5 KPI cards, Node Pools table, Needs Attention with 1-click KEDA Pause/Resume, Recent Scaling Activity) and 5-sub-tab Device Resources view. |
| **Tests** | `clustivo-analysis`, `clustivo-k8s` (`fakekube`), `clustivo-gui` | Pure unit tests for Karpenter limit/drift messages, HPA `ScalingLimited`, virtual pool fallback, DRA slice-to-claim matching, conditional sidebar hiding when DRA/GPU absent, and `960×620` layout audit. |

---

### Sprint 3 — Auto-Detected Dedicated `Argo CD` (+ Rollouts), `Flux CD` & `External Secrets` Modules (`[L]`)

| Layer | Crate & Exact File Paths | Concrete Changes |
| :---: | :--- | :--- |
| **L0** | `crates/clustivo-types/src/helm.rs`<br>`crates/clustivo-types/src/eso.rs` *(new)*<br>`crates/clustivo-types/src/command.rs` | Add `ArgoCdDashboardReport`, `ArgoRolloutSummary`, `ArgoRolloutStep`, `ArgoRolloutAction`, `ArgoSettingsSnapshot`, `FluxDashboardReport`, `FluxSourceSummary`, `FluxNotificationSummary`, `FluxLineageEdge`, `EsoDashboardReport`, `EsoStoreSummary`, `EsoGeneratorSummary`; add `CoreCommand::{InspectArgoCd, ArgoRolloutMutate, InspectFluxCd, FluxForceSync, InspectExternalSecrets, ExternalSecretForceRefresh}` & corresponding `CoreEvent`s. |
| **L1** | `crates/clustivo-k8s/src/{discovery.rs,projection.rs}` | Add multi-version graceful probes `fetch_argocd_resources` (incl. Rollouts + redacted `argocd.argoproj.io/secret-type` metadata & `argocd-cm`), `fetch_flux_resources` (all 10 Flux kinds across `v1`/`v1beta2`/`v2`/`v2beta2`/`v1beta3`), and `fetch_eso_resources` (`v1`/`v1beta1`/`v1alpha1` + dynamic `generators.external-secrets.io/*`). Harden `projection.rs` Secret/Fake-generator redaction. |
| **L1** | `crates/clustivo-helm/src/argo_rollouts.rs` *(new)*<br>`crates/clustivo-helm/src/flux.rs` *(new)*<br>`crates/clustivo-helm/src/gitops.rs` | Add pure parsers for `Rollout`, `AnalysisTemplate`, `ClusterAnalysisTemplate`, `AnalysisRun`, `Experiment`, and Rollout Promote/PromoteFull/Abort/Retry/Restart patch builders; add Flux Source (`HelmRepository`/`HelmChart`/`OCIRepository`/`Bucket`) & Notification (`Alert`/`Provider`/`Receiver`) parsers + Source→Reconciler lineage builder. |
| **L1** | `crates/clustivo-analysis/src/eso.rs` *(new)*<br>`crates/clustivo-analysis/src/operators.rs` | Pure `analyze_external_secrets(&ClusterSnapshot, &NamespaceScope)` covering all 6 ESO resource families, store-to-consumer cross-references, and connectivity health rollups. |
| **L2** | `crates/clustivo-core/src/{safety.rs,real.rs,real_ops.rs,mock.rs,mock_seed.rs}` | Add `MutationAction::ArgoRolloutHighRisk` (typed Production confirmation for `PromoteFull`/`Abort`/`TerminateOperation`) and `MutationAction::ExternalSecretForceSync` (RFC 7396 `force-sync` merge-patch); wire all 3 module inspect & mutate commands in `RealCoreBackend` & `MockCoreBackend`; seed mock Argo Rollout, Flux v1/v2, and ESO fixtures. |
| **L2.5** | `crates/clustivo-i18n/src/{en.rs,vi.rs}` | Add `nav.argocd`, `nav.fluxcd`, `nav.external_secrets` and sub-view/action labels (100% EN/VI parity). |
| **L3** | `crates/clustivo-gui/src/{state.rs,host.rs,shell.rs,views/mod.rs,views/helm.rs}`<br>`crates/clustivo-gui/src/views/{argocd.rs,fluxcd.rs,external_secrets.rs}` *(new)* | Add `ActiveView::{ArgoCd, FluxCd, ExternalSecrets}` (`ViewScope::Cluster`) with strict conditional sidebar rendering based on `DetectedEcosystemModules`; implement all 3 Lens-2026-grade sub-tabbed views (Argo Rollout visual canary step bar, Flux Source→Reconciler lineage & multi-version support, ESO Force-Refresh & redacted target-Secret jump); keep `Helm` focused cleanly on Helm v3 Releases, Repo Browser, and Cross-Cluster GitOps Fleet Matrix link. |
| **Tests** | `clustivo-helm`, `clustivo-analysis`, `clustivo-core` (`safety`), `clustivo-gui` | Unit tests for Argo Rollout canary/blue-green patch builders, `SafetyGuard` Production gates on `PromoteFull`/`Abort` + Read-Only locks, Flux `v1beta2`/`v2beta2` multi-version discovery, ESO Secret/Fake-generator redaction invariants, conditional sidebar visibility tests (0 CRDs → hidden; CRDs present → visible), and sharded headless GUI layout tests. |

### Verification Gates (Mandatory Per Sprint, per `AGENTS.md`)

```bash
mise exec -- cargo fmt --all -- --check
mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
```

---

## Summary of Competitive Advantage Over Lens 2026 / Lens Plus

| Capability | Lens 2026 / Lens Plus | Upgraded Clustivo |
| :--- | :--- | :--- |
| **Architecture & Footprint** | Electron + Chromium (~400–900 MB RAM) | Native Rust + Rune GPU engine (~60–120 MB RAM) |
| **Login / Telemetry / Pricing** | Mandatory Lens ID + paid Plus tier for Auto Scaling & Pro features | **100% Free, Local-First, Zero Telemetry, Zero Login, Zero In-Cluster Agents** |
| **Global vs. Per-Cluster UX** | Hotbar + Catalog separation | Strict `ViewScope::Global` vs. `ViewScope::Cluster` shell separation + smart Hotbar context memory |
| **Cluster Overview** | CPU/Mem/Pod rings + Events | 5-field CPU/Mem (`Usage/Req/Lim/Alloc/Cap`) + graceful `metrics-server`-less fallback + clickable Events + Correlated Incidents |
| **Auto Scaling Dashboard** | Lens Plus paywalled feature | **Free built-in** KEDA + HPA + Karpenter + VPA + Cluster Autoscaler + Virtual Node Pool fallback + 1-click KEDA Pause/Resume |
| **Argo CD / Flux / ESO / DRA** | Auto-detected dedicated sections | Auto-detected dedicated sections + **Argo Rollouts step visualizer** + **Flux lineage** + **ESO redaction-safe jump** + **SafetyGuard Prod & Break-Glass protection** |

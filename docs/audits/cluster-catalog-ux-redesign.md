# Cluster Catalog UI/UX Redesign Blueprint

> **Scope:** Upgrade `ActiveView::Catalog` (`crates/clustivo-gui/src/views/catalog.rs`) into a fast, high-craft **Global Cluster Hub** synthesizing the best of **Lens 2026**, **Freelens**, **Aptakube**, **OrbStack**, and **Linear** — zero new external crates, strict narrow-pane (`960×620`) compliance, 100% EN/VI `clustivo-i18n` parity.

---

## 1. Diagnosis of Current `views/catalog.rs` (572 lines)

| Defect | Current Source | User Friction |
| :--- | :--- | :--- |
| Full-width bloated card stack | `cluster_cards = col().gap(10.0)` | Poor scan density for 8–30+ clusters; no **Grid ↔ Table** view switch, no sorting, no status filter pills. |
| Zero live telemetry | Only `connection_state` + `server_version` | Ignores cached `ClusterRuntimeState` (`Nodes`, `Pods`, `sanitizer_report`, `incidents`, `prometheus_alerts`, active port-forwards, Break-Glass countdown). |
| Weak identity & hidden click target | Text-only row + small `"Open"` button | No deterministic/custom **monogram avatar tile** matching the Hotbar; clicking card/name does not open the cluster. |
| Unstructured badge soup | Single wrapping `badges` row | Mixes connection state, folder emoji, env, RO, auth plugin, TLS warning, local dev, and K8s version with no visual hierarchy. |
| Flat folder bar w/o counts | Raw `"📁 {folder}"` pills | No `(connected/total)` counts, no folder grouping headers, no inline quick-edit (rename/folder/env/accent). |
| Projects bolted to bottom | Always-visible form below cards | Competes for vertical space instead of clean `SegmentedControl` sub-tabs (`Clusters \| Projects \| Workspaces`). |
| Missing top KPI & onboarding actions | Only `Fleet` & `Refresh` | No KPI summary strip (`Total / Connected / Attention / Production`) or quick `+ Add Kubeconfig` / `Local Clusters` / `Cloud Import` CTAs. |
| Hardcoded English strings | `"Default"`, `"Error"`, `"Remove"`, `"No Matching Clusters"` | Breaks VI localization parity. |

---

## 2. Target Layout & Information Architecture

```text
+---------------------------------------------------------------------------------------------+
| Cluster Catalog   All Clusters Hub        [+ Kubeconfig] [Local Clusters] [Fleet] [Refresh] |
+---------------------------------------------------------------------------------------------+
| [Total: 12]   [● Connected: 5]   [⚠ Attention: 2]   [🔒 Production / RO: 4]   [⚡ Local: 3] |
+---------------------------------------------------------------------------------------------+
| [ Clusters (12) | Projects (3) | Workspaces (2) ]                                           |
+---------------------------------------------------------------------------------------------+
| [🔍 Search name, context, URL, folder... ] [All][Connected][Attention][Prod][Local]  [⊞|☰] |
| Folders: [All (5/12)] [Production (2/4)] [Staging (1/3)] [Development (2/5)]                |
+---------------------------------------------------------------------------------------------+
| ▾ PRODUCTION (2/4 connected)                                             [Connect All]      |
| +-----------------------------------+  +-----------------------------------+                |
| | [PE] prod-us-east-eks  [●] [PROD] |  | [PE] prod-eu-west-eks  [!] [PROD] |                |
| |  eks-prod-us · api.prod…  v1.34   |  |  eks-prod-eu · Sign-in needed     |                |
| |  Nodes 12/12 · Pods 184  Grade B  |  |  Exec: aws · TLS OK  [Re-auth]    |                |
| |  [Open ▸] [Pods] [PF:2] [📌][🔒]  |  |  [Open ▸] [📌] [🔒] [⋯]           |                |
| +-----------------------------------+  +-----------------------------------+                |
+---------------------------------------------------------------------------------------------+
```

### Key UX Upgrades

1. **Top KPI Summary Strip (Clickable Quick Filters!):**
   - 5 compact tabular-numeral cards (`Total`, `Connected`, `Needs Attention` = `SignInNeeded | Error | Incidents`, `Production / Locked`, `Local Dev`) — clicking any KPI card toggles the matching quick filter pill!
   - Always wraps cleanly via `.flex_wrap().shrink().min_w(0.0)` at `960×620`.
2. **Segmented Sub-Tabs (`rune_kit::SegmentedControl`):**
   - **`Clusters`** *(default)* — live multi-cluster directory & health cards/table.
   - **`Projects`** — dedicated workspace for Application Projects (`F-01.13`, zero CRDs, local SQLite) with inline create form, cluster/namespace scope pills, and remove confirmation.
   - **`Workspaces`** — quick launcher for Saved Multi-Cluster Workspaces (`F-20.8`) + Local Dev Cluster discovery shortcuts (`k3d`/`kind`/`minikube`/`vCluster`).
3. **Dual View Mode (`Grid` ↔ `Table`) + Sort:**
   - **Grid Mode** *(responsive 2–3 columns using `flex_wrap` with `min_w(290.0)`, `grow(1.0)`)*: High-signal cluster card with **left `3px` accent/status rail** (`prod_lock` crimson for Prod, `running` green for Connected, `pending` amber for Connecting/SignIn, muted for Disconnected), **32×32 rounded monogram avatar tile** (same initials + deterministic/custom accent color as the Hotbar!), **clickable title** (`SelectCluster` → enters Cluster Overview!), version + distro-stripped badge, compact 1-line **live health strip** (`Nodes r/t`, `Pods n`, `Warnings`, `Sanitizer Grade`, `Active PFs`, active **Break-Glass MM:SS** pill if unlocked), and crisp action row (`Open`, quick-jump `Pods`/`Logs` when connected, `Connect`/`Disconnect`/`Re-auth`, `Pin`, `RO`, `⋯` quick-edit trigger for folder/env/display name!).
   - **Dense Table Mode** *(for 10–50+ clusters)*: Clean tabular rows: `Avatar + Name/Context | Env | State | Version | Nodes | Pods | Score/Alerts | Auth/Source | Actions`.
4. **Structured Filter & Sort Toolbar:**
   - Search box (`name`, `context_name`, `server_url`, `folder`, `auth_provider`).
   - Status filter pills: `All` · `Connected` · `Attention` · `Production` · `Local` · `Pinned`.
   - Sort selector: `Name` · `Environment` · `Status` · `Version` · `Recent`.
   - Folder chips with live **`(connected/total)`** counts (zero raw emoji clutter, crisp `sidebar_icons` glyphs).
   - **Collapsible Folder Group Headers** in Grid mode (sorted `Production` → `Staging` → `Development` → alphabetical custom folders).
5. **Quick Onboarding & Inline Cluster Metadata Edit:**
   - Header buttons: **`+ Kubeconfig`** (opens Settings → Kubeconfig section), **`Local Clusters`** (`ActiveView::LocalClusters`), **`Fleet`** (`ActiveView::Fleet`), **`Refresh`**.
   - Subtle inline quick-edit popover/row on a cluster card (click `⋯` / Edit): edit **Display Name**, **Folder**, **Environment** (`Dev`/`Staging`/`Prod`) without hunting through Settings! Persists immediately via `SaveConfig`.
6. **Clean Security Posture Signaling:**
   - Dedicated compact semantic row for **security/auth signals only**: `PROD` / `STAGING` / `DEV`, `RO` / `BG MM:SS`, `Exec: <bin>`, `TLS Skip` (warning highlight), `Local: k3d`, `v1.35`. Zero redundant `Default` clutter when ungrouped.
7. **Empty & Unconnected States:**
   - When `cluster_order` is empty: guided onboarding empty state with CTAs for **Add Kubeconfig**, **Cloud Import (EKS/AKS/GKE)**, and **Create Local k3d/kind Cluster**.
   - Connected vs. Disconnected visual weight: Disconnected clusters sit slightly quieter (neutral border, muted avatar) so live healthy/degraded clusters jump out immediately.

---

## 3. Minimal State & `GuiAction` Additions

- `CatalogSubTab`: `Clusters | Projects | Workspaces`
- `CatalogViewMode`: `Grid | Table`
- `CatalogStatusFilter`: `All | Connected | Attention | Production | Local | Pinned`
- `CatalogSortBy`: `Name | Environment | Status | Version`
- `GuiState` fields:
  - `pub catalog_sub_tab: CatalogSubTab` (default `Clusters`)
  - `pub catalog_view_mode: CatalogViewMode` (default `Grid`)
  - `pub catalog_status_filter: CatalogStatusFilter` (default `All`)
  - `pub catalog_sort_by: CatalogSortBy` (default `Name`)
  - `pub catalog_collapsed_folders: BTreeSet<String>`
  - `pub catalog_editing_cluster: Option<ClusterId>` (+ reuse/add 2 light `TextEdit`s for display name & folder)
- `GuiAction` variants:
  - `SetCatalogSubTab(CatalogSubTab)`
  - `SetCatalogViewMode(CatalogViewMode)`
  - `SetCatalogStatusFilter(CatalogStatusFilter)`
  - `SetCatalogSortBy(CatalogSortBy)`
  - `ToggleCatalogFolderCollapsed(String)`
  - `OpenCatalogQuickEdit(Option<ClusterId>)`
  - `SaveCatalogQuickEdit { cluster_id: ClusterId, display_name: Option<String>, folder: Option<String>, environment: ClusterEnvironment }`
  - `ConnectCatalogFolder(String)`
  - `OpenClusterView { cluster_id: ClusterId, view: ActiveView }` *(lets cards quick-jump straight to `Pods`/`Pulse`/`Workloads`)*
- **Zero backend/daemon/proto changes required** — uses 100% existing `ClusterRuntimeState`, `GuiAction`, and `CoreCommand::SaveConfig`!

---

## 4. Narrow-Pane (`960×620`) & EN/VI Verification Plan

- All KPI strips, filter bars, card actions, and badges use `.flex_wrap().shrink().min_w(0.0)`.
- Dynamic titles, URLs, and context names use `.truncate().w_full().min_w(0.0)`.
- 100% EN/VI keys added in `crates/clustivo-i18n/src/tables.rs` (zero hardcoded English labels).
- Sharded headless layout tests checking `Grid`, `Table`, `Projects`, `Workspaces`, and `QuickEdit` at `960×620` & `1280×800` at `ui_font_scale = 1.15` (EN + VI).

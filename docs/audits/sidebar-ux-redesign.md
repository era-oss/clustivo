# Clustivo Sidebar UI/UX Redesign Specification

> **Status:** Design Audit & Implementation Blueprint (Read-Only Research Deliverable)
> **Scope:** Navigation Architecture for all 144 Clustivo features (`31` `ActiveView` workspaces, `7` core Kubernetes `ResourceCategory` groups, dynamic CRDs, Developer vs. Operator personas, `56px` Cluster Hotbar, Collapsed Icon Rail, and `960×620` narrow-pane ergonomics)
> **Author:** `sidebar-ux-researcher`
> **Target Milestones:** Phase 1 Quick Win (`[S]`, `v0.1.1`) · Phase 2 Full Polish (`[M]`, `v0.2.0`)

---

## Executive Summary

Clustivo's current sidebar ([shell.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1811-L2263)) grew organically as the app expanded from M1 core resources to 144 features across `F-01`–`F-20` and `F-23`. Today, it renders **28 flat, non-collapsible `OVERVIEW & INSIGHTS` text buttons stacked directly above `WORKLOADS`**. At `1280×800`, `Pods` starts at **`Y ≈ 950px`** (~240px below the fold); at `960×620`, `Pods` is buried **~420px below the fold**.

Meanwhile, Clustivo already pins the exact same `rune` / `rune-kit` revision (`18266e2`) as Broomie—which ships native `Sidebar`, `SidebarSection`, `SidebarHeader`, `SidebarRow`, `SidebarPeek`, and `rune::Icon` SVG rendering—yet Clustivo hand-rolls plain text `row()` buttons without icons, hover feedback, left accent bars, keyboard focus groups, or section collapsing.

**Recommended Solution (Option B — Cluster-First Collapsible Domain Accordion):**
1. **Invert the hierarchy:** Anchor `Cluster Pulse` at top, immediately followed by **Kubernetes Resources** (`Workloads`, `Networking`, `Cluster & Nodes`, etc.) with smart primary-kind disclosure so **`Pods`, `Deployments`, `Services`, and `Nodes` are all visible ABOVE THE FOLD at both `1280×800` and `960×620` with zero scrolling.**
2. **Group all 28 intelligence/audit/ecosystem views into 5 collapsible domains** (`Observe & Maps`, `Delivery & GitOps`, `Security & Audit`, `Capacity & FinOps`, `Fleet & Platform`), collapsed by default with **live semantic roll-up dots** on collapsed headers so issues remain immediately visible.
3. **Unify navigation discovery:** Replace the buried bottom-only CRD filter with a **top-pinned Unified Quick Filter** (`Filter nav & CRDs…  ⌘K`) that filters views, core kinds, and CRDs simultaneously and auto-expands matching sections.
4. **Add Star-to-Pin Favorites** (Linear pattern: zero chrome until the user stars their first view/kind/CRD, persisted per workspace/config).
5. **Eliminate shell chrome redundancy:** Keep the `56px` Cluster Hotbar strictly for cluster switching, unify the split-brain `sidebar_collapsed` / `sidebar_icon_rail` flags, and upgrade the collapsed rail to a `52px` domain-grouped SVG Icon Rail with categorized flyouts and `SidebarPeek`.

---

## §1. Pain-Point Diagnosis of Current Sidebar (`file:line` Verified)

### 1.1 Vertical Scroll Crisis — Core Workloads Buried Below the Fold

In `render_sidebar` ([shell.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1811-L2263)), the default persona is `SidebarPersona::Operator` ([config.rs](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-types/src/config.rs#L580)). The sidebar renders every single view and every non-CRD resource category as an expanded flat list:

| Sidebar Segment | Source (`file:line`) | Item Count (Operator) | Approx. Height (Standard `py(6.0)`) | Cumulative `Y` |
| :--- | :--- | :---: | :---: | :---: |
| Top padding + `sidebar-persona-bar` | [shell.rs:1822-1886](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1822-L1886) | 1 bar (wraps to 2 rows at `176–210px` in VI) | `50px` (`80px` wrapped) | `50px` |
| `OVERVIEW & INSIGHTS` header + **28 flat buttons** | [shell.rs:1889-1971](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1889-L1971) | 28 non-collapsible rows (`~30px`/row) | `870px` | **`920px`** |
| `WORKLOADS` header + `Pods` first row | [shell.rs:1975-2032](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1975-L2032) | 9 kinds in `standard_kinds()` ([mock_seed.rs:295-359](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-core/src/mock_seed.rs#L295-L359)) | `300px` | `1,220px` |
| `CLUSTER & NODES`, `NETWORKING`, `STORAGE`, `CONFIG`, `RBAC`, `DRA` | [shell.rs:1987-2032](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1987-L2032) | 18–50+ kinds (all expanded, non-collapsible) | `650–1,400px` | `1,870–2,620px` |
| `CUSTOM RESOURCES (CRDs)` header + `sidebar-crd-search` | [shell.rs:2065-2135](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2065-L2135) | Collapsed by default, search box buried at bottom | `70px` | `1,940–2,690px` |
| Fixed `sidebar-error-logs-footer` | [shell.rs:2228-2246](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2228-L2246) | 1 pinned row | `46px` (fixed) | Always visible |

**Viewport Deficit:**
- Available scrollable sidebar height = Window Height − Toolbar (`~40px`) − Fixed Error Footer (`~46px`):
  - At **`1280×800`**: `~714px` available → `Pods` starts at `Y ≈ 950px` (**~236px below the fold**).
  - At **`960×620`**: `~534px` available → `Pods` starts at `Y ≈ 950px` (**~416px below the fold**).
- Even in **Developer** persona (`16` flat insight views, [shell.rs:1893-1913](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1893-L1913)), `Pods` starts at `Y ≈ 590px`—still **below the fold at `960×620`** and barely peeking at `1280×800`.

### 1.2 Visual Monotony & Unused `rune-kit` Native Primitives

1. **Zero Icons or Visual Anchors:** `sidebar_nav_item_with_danger` ([shell.rs:2306-2405](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2306-L2405)) renders bare text with no leading `16×16` SVG glyphs. Scanning 55+ monochrome text lines creates severe visual fatigue.
2. **Weak Active State & Missing Hover Feedback:** Active rows use a subtle `layer_02` background + `1px border_base` outline ([shell.rs:2338-2353](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2338-L2353)) with **no left accent bar** and **no hover state** (`k.interactive(...)` / `.hover_fill(...)` is never applied).
3. **No Native Source-List Keyboard Navigation:** Clustivo does not use `rune_kit::shell::{Sidebar, SidebarSection, SidebarHeader, SidebarRow, SidebarPeek}` despite pinning the exact `rune-kit` commit (`18266e2`) in [Cargo.toml:138](file:///home/oo00spy00oo/Work/Sources/clustivo/Cargo.toml#L138). As a result, the sidebar lacks `focus_group().focus_follows()`, Up/Down arrow navigation, Home/End, type-ahead jump, disclosure springs (`k.motion.disclosure`), and `scroll_edge_fade(16.0)`.
4. **Ambiguous Open-Tab Dot:** `has_open_tab` renders a `5px` `text_accent` dot at the left of the row ([shell.rs:2356-2363](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2356-L2363)), shifting text horizontally relative to non-tabbed siblings and visually mimicking an unread/status dot.

### 1.3 Flat Domain Mixing & Opt-In Tool Bloat

All 28 views under `OVERVIEW & INSIGHTS` ([shell.rs:1915-1947](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1915-L1947)) carry identical visual weight:
- Daily-driver essentials (`Pulse`, `Topology`, `Helm`) sit alongside opt-in `F-23` specialist tools (`Encrypted Team Sync`, `Multi-Cluster Federation`, `GitOps PR Optimizer`, `Template Preview`, `Local Clusters & CAPI`, `Runtime Security`).
- **Destructive Developer Persona Filtering:** Switching to `SidebarPersona::Developer` ([shell.rs:1893-1913](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1893-L1913)) **hard-deletes 12 views** (`Federation`, `NodeTopology`, `Heatmap`, `Sanitizer`, `PolicyReports`, `AttackPaths`, `RuntimeSecurity`, `Upgrade`, `Security`, `Capacity`, `Rbac`, `Reachability`), yet still leaves `TeamSync`, `Orphans`, `Catalog`, and `Fleet` pinned above `Workloads`. A developer troubleshooting a 403 (`Rbac`), OOM limit (`Capacity`), or container CVE (`Security`) cannot discover those views from the sidebar at all.

### 1.4 Buried CRD-Only Search & Missing Favorites

- `sidebar-crd-search` ([shell.rs:2094-2135](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2094-L2135)) sits at the **very bottom of the scrollable column** (`Y > 1,800px`) and only filters `ResourceCategory::Custom`. Users cannot filter views or core K8s resource kinds from the sidebar.
- There is **no Pinned / Favorites mechanism** for frequently inspected kinds, views, or CRDs (e.g., `cert-manager` `Certificate`, `argoproj.io` `Application`).

### 1.5 Split-Brain Collapse States & Hotbar / Icon Rail Redundancy

Inspecting [shell.rs:193-253](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L193-L253), [shell.rs:844-1215](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L844-L1215), and [host.rs:2565-2652](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/host.rs#L2565-L2652) reveals four structural defects:

1. **Dual Collapse State Machines:** `GuiState::sidebar_collapsed` ([state.rs:2097](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2097), toggled by `Cmd/Ctrl+B` via `widgets.sidebar_pane.toggle()`) and `GuiState::sidebar_icon_rail` ([state.rs:2186](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L2186), toggled by the `«` button in `sidebar-persona-bar`) operate independently. When `sidebar_icon_rail == true`, `SplitView` omits `.sidebar_toggle(...)` ([shell.rs:193-209](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L193-L209)), breaking the toolbar sidebar toggle button.
2. **Cryptic 3-Letter Icon Rail (`64px`):** `render_icon_rail` ([shell.rs:852-956](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L852-L956)) renders 10 opaque uppercase abbreviations (`CAT`, `FLT`, `PLS`, `RES`, `MAP`, `HLM`, `SAN`, `CAP`, `SEC`, `ERR`, plus `K8S`) with **no SVG icons**, **no `.help(...)` hover tooltips**, and **no access to 20 of 31 views**. Combined with the `56px` Hotbar, dual rails consume `120px` horizontally.
3. **Ungrouped Hardcoded Flyout:** Clicking `K8S` ([shell.rs:958-1001](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L958-L1001)) dumps every core kind and CRD into one flat, unsearchable `210px` list pinned at hardcoded coordinates `(126.0, 72.0)`.
4. **Triple/Double Duplication & Dead Code:**
   - `Catalog` and `Fleet` appear in the Hotbar ([shell.rs:1118-1166](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1118-L1166)), at slots #1–#2 of the Sidebar ([shell.rs:1917-1918](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1917-L1918)), and slots #1–#2 of the Icon Rail ([shell.rs:853-854](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L853-L854)).
   - `Settings` appears only on the Hotbar (`⚙`, [shell.rs:1192-1214](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1192-L1214)) and is absent from the Sidebar and Icon Rail.
   - `ErrorLogs` is duplicated across the Sidebar footer, Icon Rail, and Status Bar ([shell.rs:2820](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L2820)), and [shell.rs:1953](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1953) retains a dead `view == ActiveView::ErrorLogs` check inside the `insight_views` loop.

### 1.6 Unused Live Health Signals, Narrow-Pane & i18n Drift

- **Live Telemetry Unused in Navigation:** `ClusterRuntimeState` ([state.rs:980-1039](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L980-L1039)) already caches degraded pod/workload health, `prometheus_alerts`, `sanitizer_report`, `orphan_report`, `policy_reports`, `attack_paths`, `pvc_disk_usage`, `helm_releases`, `operator_summaries`, and `active_break_glass_states()`, yet **none** of the 28 insight views or K8s categories display health dots or alert counts in the sidebar.
- **Hardcoded Non-Localized Category:** `ResourceCategory::Dra` uses hardcoded English `"DRA & Accelerators"` ([shell.rs:1985](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1985), [shell.rs:1995](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1995)) instead of a `clustivo-i18n` key.
- **Duplicate i18n Keys:** `ActiveView::i18n_key()` ([state.rs:326-329](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L326-L329)) maps to `orphans.nav`, `policy_reports.nav`, `attack_paths.nav`, `dfpv.nav`, whereas `render_sidebar` ([shell.rs:1906-1938](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L1906-L1938)) maps to `nav.orphans`, `nav.policy_reports`, `nav.attack_paths`, `nav.volume_usage`.
- **Narrow-Pane Wrap:** At `960×620` with `220px` sidebar + `56px` hotbar (`28.8%` of viewport width), `sidebar-persona-bar` wraps Vietnamese button labels (`"Vận Hành"` / `"Nhà Phát Triển"`) onto 2 lines, consuming `~60px` before the first nav item.

---

## §2. Comparative Industry Benchmarks

| Product | Sidebar Architecture | Strengths to Adopt | Pitfalls to Avoid |
| :--- | :--- | :--- | :--- |
| **Freelens / Lens / OpenLens** | Left Hotbar (`56px`) + Cluster-scoped collapsible K8s accordion (`Cluster`, `Workloads`, `Network`, `Storage`, `Config`, `Helm`, `CRDs`). | Keeps `Nodes` and `Workloads` at the very top of the tree; clear separation between **Hotbar = cluster scope** and **Sidebar = in-cluster resources**; API-group CRD hierarchy. | Electron overhead; flat extension injection causes sidebar creep once >10 extensions are installed; no unified cross-section sidebar filter. |
| **Headlamp** | Minimalist K8s category tree + application-centric **Projects** + plugin-injected sidebar entries. | Clean visual hierarchy, low chrome noise, automatic CRD discovery without burying core workloads. | Minimal built-in intelligence/audit views means Headlamp never had to solve Clustivo's 28-insight-view scaling problem. |
| **Aptakube** | Context-tagged multi-cluster selector + concise resource tree + pervasive `Cmd+K` Command Palette. | Multi-cluster tagging & color-coded merged views eliminate context-switching; keyboard-first jumps keep the sidebar uncluttered. | Lacks deep single-cluster visual topology, security, and FinOps domains—requires grouping when scaling beyond pure resource tables. |
| **Skopos IDE** | Focused native-feel resource tree built around daily developer debugging (Workloads, Logs, Exec, YAML). | Fast time-to-Pods (0 scrolling on launch); distraction-free visual weight. | Narrower feature surface; does not organize enterprise audit/security/compliance suites. |
| **k9s** | Zero persistent sidebar; pure `:alias` command bar + instant `/` filter + hotkey muscle memory. | Instantaneous keyboard navigation (`:po`, `:dp`, `:ctx`, `:ns`); Clustivo already matches this via `:` and `Cmd+K`, so the GUI sidebar does **not** need to expose all 31 views expanded simultaneously. | Poor discoverability for non-memorized specialist tools (`Attack Paths`, `Policy Reports`, `df-pv`). |
| **Linear** | Workspace header → dynamic **Favorites** (materializes only after starring) → collapsible Team/View groups → fixed bottom utilities + `⌘K` bar. | Zero-bloat Favorites section; crisp `16px` monochrome icons; hairline dividers separating primary work from secondary tools; `⌘K` search affordance in sidebar header. | Single-domain issue hierarchy doesn't need live operational health dots on collapsed groups. |
| **VS Code / JetBrains** | Activity Bar (`48px`) switching independent sidebar views + inline filter boxes + tree badge counts. | Strong mode isolation and keyboard tree navigation. | Adding a `48px` Activity Bar beside Clustivo's `56px` Cluster Hotbar creates an ugly `104px` double-rail that suffocates `960×620` panes. |
| **OrbStack / Docker Desktop** | Native OS sidebar (`macOS` source list) with concise top-level resource categories (`Containers`, `Kubernetes`, `Volumes`, `Images`), live green/amber dots, and quiet visual polish. | Instant visual scannability via status dots; native vibrancy and compact `28px` row rhythm; zero clutter. | Only ~6 top-level categories; cannot stay flat at 31 views. |
| **Raycast** | Command-bar-first filtering with grouped sections, shortcut keycaps, and pinned favorites. | Unified filter box returning heterogeneous result categories (Views + Kinds + CRDs) in one keystroke. | Not a persistent spatial navigation tree. |
| **Broomie** ([sidebar.rs](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L1-L766)) | **Same `rune-kit` (`18266e2`) stack!** Top Brand + `SidebarRow` search/palette trigger (`⌘K`) → Overview anchor → 5 named groups → pinned footer (`Activity Logs` + compact segmented mode toggle + runtime pill). Uses `16×16` monochrome `rune::Icon`, `3px × 16px` `bg_accent` left active bar ([L241-L249](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L241-L249)), `k.interactive(r)` hover ([L236](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L236)), single-purpose semantic badges ([L104-L197](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L104-L197)), `SidebarPeek::new()` ([app/mod.rs:335](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/app/mod.rs#L335)), and opt-in `SystemMaterial::Sidebar` ([L704-L707](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L704-L707)). | **Direct gold-standard visual & technical blueprint** already proven on Clustivo's exact `rune-kit` engine, including WCAG AAA HighContrast border fallbacks and `0 Hz` idle status dots. | Broomie has only 15 sections (all always expanded); Clustivo needs collapsible `SidebarSection` accordions and unified filtering to scale cleanly across 31 views + 30–100+ K8s/CRD kinds. |

---

## §3. Proposed Information Architecture (IA)

### 3.1 Two Design Options Compared

#### Option A: Activity-Bar Mode-Switched Sidebar (VS Code / JetBrains Pattern)
- Adds a `44–48px` vertical Activity Bar between the `56px` Cluster Hotbar and the Sidebar with 5 mode icons: `Resources`, `Observe`, `Delivery`, `Security`, `Platform`. Clicking a mode replaces the entire sidebar body with that domain's list.
- **Pros:** Very short vertical list per mode (zero scrolling); clean mental separation of security/audit vs. live resources.
- **Cons:**
  - **Double-rail horizontal tax:** `56px` Cluster Hotbar + `48px` Activity Bar + `220px` Sidebar = **`324px`** (`33.8%` of a `960px` window!) before the table begins. Opening the `360px` Inspector leaves only `276px` for the table.
  - **Context-switch friction:** Jumping from `Pods` to `Resource Map` or `Helm Releases` requires 2 clicks across two separate columns instead of 1 click.
  - **Fragmented filtering:** Searching a view or CRD requires switching modes or leaving the sidebar for `Cmd+K`.

#### Option B (**RECOMMENDED**): Cluster-First Collapsible Domain Accordion ("Lens × Linear × Broomie" Hybrid)
- Preserves a **single `56px` Cluster Hotbar** (strictly Cluster Scope) + a **single `236px` resizable `rune_kit::Sidebar`** (`range(188.0, 320.0)`), collapsing cleanly into a **`52px` Domain Icon Rail** (or hidden with `SidebarPeek`).
- Places **Unified Quick Filter** at top, **Cluster Pulse** as the single top anchor, **Favorites/Pinned** (dynamic, zero height when empty), **Core K8s Resources** immediately above the fold, and **5 Collapsible Intelligence Domains** below a crisp hairline divider.
- **Why Option B Wins:**
  - Zero double-rail tax (`292px` total at `1280×800`; `244px` at `960×620` with `188px` compact sidebar, or `108px` in Icon Rail mode).
  - **`Pods`, `Deployments`, `Services`, and `Nodes` are ALL visible above the fold at BOTH `1280×800` and `960×620` with zero scrolling.**
  - Every single one of Clustivo's 31 views + 7 K8s categories + CRDs is reachable via **either** 1–2 clicks in the tree **or** instant keystrokes in the Unified Quick Filter.
  - Leverages `rune_kit::shell::{Sidebar, SidebarSection, SidebarHeader, SidebarRow, SidebarPeek}` natively.

| Evaluation Criterion | Option A (Activity Bar) | Option B (Recommended Accordion) |
| :--- | :---: | :---: |
| `Pods`/`Deployments`/`Services`/`Nodes` above fold at `960×620` | Yes (in Resources mode) | **Yes (always on launch)** |
| Horizontal chrome width at `960×620` | `324px` (cramped) | **`244px` (`188px` min) / `108px` rail** |
| Clicks from `Pods` → `Helm` or `Topology` | 2 clicks (switch mode + pick view) | **1–2 clicks (1 if pinned/expanded)** |
| Unified search across Views + Kinds + CRDs | Awkward across hidden modes | **Native single-list filter** |
| Collapsed health/alert visibility across all domains | Badge on Activity Bar icon | **Semantic roll-up dot on each domain header** |
| `rune-kit` native widget alignment | Custom mode-switcher needed | **100% native `Sidebar` + `SidebarSection`** |

---

### 3.2 Complete IA Mapping (All 31 Views + 7 K8s Categories + CRDs)

Every single `ActiveView` variant ([state.rs:235-268](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/state.rs#L235-L268)) and `ResourceCategory` ([identity.rs:80-90](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-types/src/identity.rs#L80-L90)) maps to an exact home with **zero omissions** and **zero clutter**:

#### Zone 0 — Fixed Sidebar Header (`66px` total, non-scrolling)
1. **Unified Quick Filter Bar (`28px`):** `[ 🔍 Filter nav & CRDs…   ⌘K ]`
   - Filters **Pinned items, all 31 Views, all 7 K8s Core Categories (including kind `short_names` like `po`, `deploy`, `svc`, `netpol`), AND all CRDs (`kind`, `plural`, `group`, `domain`, `short_names`)** in one box.
   - Typing any non-empty query automatically expands all matching sections (including normally collapsed domains and CRD domains), flattens `"More (N)"` sub-folds, and shows a match count pill + `×` clear button.
   - Clicking the trailing `⌘K` / `Ctrl+K` keycap opens the full Command Palette (`PaletteMode::CommandPalette`).
2. **Compact Persona & Collapse Strip (`26px`, single-line guaranteed):**
   - Segmented 2-pill switcher (`Operator` / `Developer`, shortening smoothly to `Ops` / `Dev` when sidebar width `< 212px` so EN and VI never wrap to 2 lines!) + trailing `«` icon button (`ToggleSidebarIconRail`, tooltip: `"Compact Icon Rail"`).

#### Zone 1 — Top Anchor & Dynamic Pinned Favorites (Inside Scroll Area)
- **Top Anchor Row (`26px`):** `Cluster Pulse` (`ActiveView::Pulse`, heartbeat icon, live red/amber health dot if control plane is degraded or correlated incidents/alerts are firing).
- **`▾ PINNED` (`SidebarSectionId::Pinned`)**:
  - **Dynamic zero-bloat rule (Linear pattern):** Hidden completely when `pinned_items.is_empty()` (`0px` height!).
  - Hovering any sidebar view, K8s kind, or CRD reveals a subtle trailing `☆` / `★` pin button (`glyphs::STAR` / `glyphs::STAR_FILLED`). Starring an item pins it immediately above `WORKLOADS` (max 12 items, persisted).

#### Zone 2 — Kubernetes Resources (`ActiveView::Workloads` + CRDs)

To guarantee `Pods`, `Deployments`, `Services`, and `Nodes` stay above the fold at `960×620`, large K8s categories use **Primary-Kind Disclosure**: high-frequency primary kinds render directly, while low-frequency secondary kinds (e.g., `ReplicaSets`, `HPA`, `PDB`, `Endpoints`, `EndpointSlices`, `IngressClass`, `Lease`) tuck behind a compact 1-click `More (N) ▸` inline row (and automatically expand whenever one of those kinds is active or matches the Quick Filter).

| Section (`SidebarSectionId`) | Primary Rows (Always Shown When Expanded) | Secondary Rows (`More (N) ▸` Fold) | Default: Operator | Default: Developer | Live Signals |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Workloads** (`K8sWorkloads`) | `Pods`, `Deployments`, `StatefulSets`, `DaemonSets` *(Dev: `Pods`, `Deployments`, `Jobs`)* | `ReplicaSets`, `Jobs`, `CronJobs`, `HPA`, `PDB`, `ReplicationControllers` *(Dev: `StatefulSets`, `DaemonSets`, `ReplicaSets`, `CronJobs`, `HPA`, `PDB`)* | **Expanded** | **Expanded** | Count pill + red/amber dot if any workload/pod is `Error`/`Warning` |
| **Networking** (`K8sNetworking`) | `Services`, `Ingresses` | `NetworkPolicies`, `Endpoints`, `EndpointSlices`, `GatewayClass`, `Gateway`, `HTTPRoute`, `ServiceCIDRs` | **Expanded** | **Expanded** | Count pill + amber dot on 0-endpoint Service warnings |
| **Cluster & Nodes** (`K8sCluster`) | `Nodes`, `Namespaces`, `Events` *(Dev: `Nodes` only + `More ▸`)* | `PriorityClasses`, `RuntimeClasses`, `Leases`, `Webhooks`, `ValidatingAdmissionPolicies`, `APIServices` | **Expanded** | **Expanded (Compact: `Nodes`)** | Count pill + red dot if any Node `NotReady` or warning Event spike |
| **Config & Secrets** (`K8sConfig`) | `ConfigMaps`, `Secrets` | `ResourceQuotas`, `LimitRanges` | Collapsed | **Expanded** | Count pill + amber dot if expiring TLS cert detected |
| **Storage** (`K8sStorage`) | `PersistentVolumeClaims`, `StorageClasses` | `PersistentVolumes`, `VolumeSnapshots`, `VolumeAttributesClasses` | Collapsed | Collapsed | Count pill + red dot if unbound PVC |
| **Access Control** (`K8sRbac`) | `ServiceAccounts`, `Roles`, `ClusterRoles` | `RoleBindings`, `ClusterRoleBindings`, `CertificateSigningRequests` | Collapsed | Collapsed | Count pill |
| **DRA & Accelerators** (`K8sDra`) | `ResourceClaims`, `DeviceClasses`, `ResourceSlices` | `ResourceClaimTemplates` | **Auto-hidden when 0 kinds**; else Collapsed | **Auto-hidden when 0 kinds**; else Collapsed | Count pill (localized via new `nav.dra` key) |
| **Custom Resources (CRDs)** (`K8sCrds`) | Collapsible `domain › api-group › Kind` tree (auto-expands on Unified Quick Filter match!) | N/A (grouped by domain) | Collapsed (badge: total CRDs) | Collapsed (badge: total CRDs) | Total CRD count pill (`matched/total` during filter) |

#### Zone 3 — Intelligence, Operations & Platform Domains (Separated by Subtle Hairline Divider + Overline `"WORKSPACE TOOLS"`)

| Domain (`SidebarSectionId`) | Contained `ActiveView`s (Exact Exhaustive List) | Default: Operator | Default: Developer | Collapsed Roll-Up Signal |
| :--- | :--- | :---: | :---: | :--- |
| **Observe & Maps** (`DomainObserve`) — *6 views* | 1. `Topology` (Resource Map)<br>2. `NodeTopology` (Node Topology) *(Ops)*<br>3. `Heatmap` (Pod Heatmap) *(Ops)*<br>4. `XRay` (XRay Tree)<br>5. `PromQl` (PromQL Explorer)<br>6. `Timeline` (Change Timeline) | Collapsed | Collapsed *(1-click expand; hides Ops-only `NodeTopology`/`Heatmap` unless filtered)* | Firing `prometheus_alerts` count (`amber/red` pill) or correlated incident dot |
| **Delivery & GitOps** (`DomainDelivery`) — *4 views* | 1. `Helm` (Helm & GitOps)<br>2. `Pipelines` (CI/CD Pipelines)<br>3. `TemplatesPreview` (Template Preview)<br>4. `GitOpsPr` (GitOps PR Optimizer) | Collapsed | **Expanded (Compact: `Helm` + `More ▸`)** | Failed/Pending Helm release dot; `Pipelines` dimmed badge `"No CRD"` if Tekton/Argo Workflows absent |
| **Security & Audit** (`DomainSecurity`) — *8 views* | 1. `Sanitizer` (Cluster Sanitizer)<br>2. `Security` (Security Center)<br>3. `PolicyReports` (Policy Reports)<br>4. `AttackPaths` (Attack Paths)<br>5. `RuntimeSecurity` (Runtime Security)<br>6. `Rbac` (RBAC Explorer)<br>7. `Reachability` (Reachability Matrix)<br>8. `Upgrade` (Upgrade Readiness) | Collapsed | Hidden in default tree *(preserving `round5_feature_coverage.rs` contract)*; **100% discoverable via Unified Quick Filter & `⌘K`** | Highest-priority alert badge: Critical Attack Paths / Failing Policies / Popeye grade (`A`–`F`) / Falco alerts |
| **Capacity & FinOps** (`DomainCapacity`) — *3 views* | 1. `Capacity` (Capacity Matrix) *(Ops)*<br>2. `Orphans` (Orphan Sweeper)<br>3. `PvcDisk` (Volume Usage `df-pv`) | Collapsed | Collapsed *(shows `Orphans` + `PvcDisk`; `Capacity` via filter)* | PVC `≥85%` red pill or reclaimable orphan count |
| **Fleet & Platform** (`DomainPlatform`) — *6 views* | 1. `Catalog` (Cluster Catalog)<br>2. `Fleet` (Fleet Overview)<br>3. `Federation` (Multi-Cluster Federation) *(Ops)*<br>4. `LocalClusters` (Local Clusters & CAPI)<br>5. `TeamSync` (Encrypted Team Sync)<br>6. `AiPanel` (AI Agent) | Collapsed | Collapsed *(hides `Federation` unless filtered)* | Active Break-Glass red dot / `SignInNeeded` cluster dot / pending AI proposals count |

#### Zone 4 — Fixed Compact Sidebar Footer (`40px` total, always visible in `1280×800` & `960×620`)
- Single compact horizontal strip below a `1px` `border_weak` divider (`sidebar-error-logs-footer`):
  - **Left (flex-grow):** `Error Logs` row (`nav-view-ErrorLogs`, warning icon, unread danger pill `sidebar-error-logs-unread-badge` when `unread_error_count > 0`).
  - **Right (2 compact `26×26` icon buttons with `.help(...)` tooltips):**
    - `Sparkle` (`ActiveView::AiPanel`, tooltip: `"AI Agent"`, accent dot when AI proposals are pending)
    - `Gear` (`ActiveView::Settings`, tooltip: `"Settings"`, info dot when `UpdateState::Available` or `StagedReady`)

**View Coverage Verification:** `1` (`Pulse`) + `1` (`Workloads` -> 7 K8s categories + CRDs) + `6` (`Observe`) + `4` (`Delivery`) + `8` (`Security`) + `3` (`Capacity`) + `6` (`Platform`) + `1` (`ErrorLogs`) + `1` (`Settings`) = **`31 / 31` `ActiveView` variants accounted for.**

---

### 3.3 Exact Above-the-Fold Pixel Budget Proof (`1280×800` and `960×620`)

Using `rune-kit` compact source-list rhythm (`row_height = 26px` standard / `22px` `K9sDense`, `section_header = 24px`, `row_gap = 1px`, `section_gap = 6px`):

- **Window Height minus Toolbar (`40px`), Fixed Sidebar Header (`66px`), Fixed Footer (`40px`):**
  - **`960×620` Scrollable Viewport Height = `474px`**
  - **`1280×800` Scrollable Viewport Height = `654px`**

| Element (Default **Operator** Persona) | Height | Cumulative `Y` | Visible at `960×620` (`≤474px`)? | Visible at `1280×800` (`≤654px`)? |
| :--- | :---: | :---: | :---: | :---: |
| `Cluster Pulse` (Top Anchor) | `26px` | `26px` | **YES** | **YES** |
| `▾ WORKLOADS` header | `30px` | `56px` | **YES** | **YES** |
| ↳ **`Pods`** | `27px` | `83px` | **YES** | **YES** |
| ↳ **`Deployments`** | `27px` | `110px` | **YES** | **YES** |
| ↳ `StatefulSets` | `27px` | `137px` | **YES** | **YES** |
| ↳ `DaemonSets` | `27px` | `164px` | **YES** | **YES** |
| ↳ `More workloads (5) ▸` | `23px` | `187px` | **YES** | **YES** |
| `▾ NETWORKING` header | `30px` | `217px` | **YES** | **YES** |
| ↳ **`Services`** | `27px` | `244px` | **YES** | **YES** |
| ↳ `Ingresses` | `27px` | `271px` | **YES** | **YES** |
| ↳ `More networking (4) ▸` | `23px` | `294px` | **YES** | **YES** |
| `▾ CLUSTER & NODES` header | `30px` | `324px` | **YES** | **YES** |
| ↳ **`Nodes`** | `27px` | `351px` | **YES (123px margin!)** | **YES** |
| ↳ `Namespaces` | `27px` | `378px` | **YES** | **YES** |
| ↳ `Events` | `27px` | `405px` | **YES** | **YES** |
| `▸ CONFIG & SECRETS (2)` (collapsed) | `28px` | `433px` | **YES** | **YES** |
| `▸ STORAGE (2)` (collapsed) | `28px` | `461px` | **YES** | **YES** |
| `▸ ACCESS CONTROL (5)` (collapsed) | `28px` | `489px` | Scroll (`+15px`) | **YES** |
| `▸ CUSTOM RESOURCES (CRDs)` (collapsed) | `28px` | `517px` | Scroll | **YES** |
| Hairline divider (`WORKSPACE TOOLS`) | `14px` | `531px` | Scroll | **YES** |
| `▸ OBSERVE & MAPS (6)` (collapsed) | `28px` | `559px` | Scroll | **YES** |
| `▸ DELIVERY & GITOPS (4)` (collapsed) | `28px` | `587px` | Scroll | **YES** |
| `▸ SECURITY & AUDIT (8)` (collapsed) | `28px` | `615px` | Scroll | **YES** |
| `▸ CAPACITY & FINOPS (3)` (collapsed) | `28px` | `643px` | Scroll | **YES** |
| `▸ FLEET & PLATFORM (6)` (collapsed) | `28px` | `671px` | Scroll | Scroll (`+17px`) |

**Developer Persona Check (`960×620`, `474px`):**
- `Cluster Pulse` (`26px`) + `Workloads` (`Pods`, `Deployments`, `Jobs`, `More ▸` = `134px`) + `Networking` (`Services`, `Ingresses`, `More ▸` = `107px`) + `Config & Secrets` (`ConfigMaps`, `Secrets` = `84px`) + `Cluster & Nodes` (`Nodes`, `More ▸` = `80px`) + `Delivery & GitOps` (`Helm & GitOps`, `More ▸` = `43px` header+row) = **`474px`**.
- **Result:** Even in Developer persona at `960×620`, **`Pulse`, `Pods`, `Deployments`, `Jobs`, `Services`, `Ingresses`, `ConfigMaps`, `Secrets`, `Nodes`, AND `Helm & GitOps`** all appear above the fold with zero scrolling!

---

### 3.4 Smart Progressive Disclosure & Live Contextual Signals

1. **Zero-Noise Badge Policy (Single-Purpose Badges, Broomie Pattern):**
   - Each sidebar row displays **at most ONE trailing badge** to prevent horizontal crowding at `188–236px` width:
     - **K8s Resource Kinds:** Right-aligned tabular-numeral (`ty_mono_num`) count pill when `count > 0` (`42`). If any object of that kind in the active cluster/namespace has `HealthLevel::Error`, tint the count pill with `theme.k8s.failed` (or place a `6px` semantic health dot immediately left of the count); if `HealthLevel::Warning`, use `theme.k8s.pending`.
     - **Insight Views:** Show badge **only when actionable** (e.g., `PromQl` → firing alerts count in `k8s.failed`; `Sanitizer` → Popeye grade/error count; `PolicyReports` → failing rules count; `AttackPaths` → high-risk path count; `Orphans` → reclaimable count in neutral pill; `PvcDisk` → count of PVCs `≥85%` in `k8s.pending`/`failed`; `ErrorLogs` → `unread_error_count` in `k8s.failed`). Idle views show **no badge**.
     - **Collapsed Section Roll-Up:** When a collapsed section contains any child with a `failed` or `pending` signal, render a single `6px` semantic status dot (`failed` > `pending` precedence) beside its item count on the `SidebarHeader`.
2. **Active Break-Glass Visibility:** When any Break-Glass production unlock is active (`!gui.active_break_glass_states().is_empty()`), render a compact crimson dot on the `Cluster Pulse` anchor (complementing the toolbar & status bar countdown pills) so elevated-privilege state is unmistakable across all shell surfaces.
3. **Contextual Operator / Feature Disclosure:**
   - `DRA & Accelerators`: Auto-hide section when the active cluster has zero discovered `ResourceCategory::Dra` kinds (`F-04.7`).
   - Uninstalled Ecosystem Tools (`Pipelines` without Tekton/Argo Workflows CRDs, `RuntimeSecurity` without Falco webhook/CRDs, `PolicyReports` without Kyverno/Trivy/OPA PolicyReport CRDs): Remain visible inside their collapsed domain (so users can still open them to see setup/onboarding guidance), tagged with a quiet `text_faint` style rather than visually shouting alongside active live views.
4. **Open-Tab Indicator Without Layout Shift:** Instead of prepending a `5px` dot before the label (which misaligns text vertically), render a subtle `2px` underline or trailing `•` (`text_accent`) only when a non-active view has an open tab in `workspace_tabs`.

---

### 3.5 Shell Chrome Harmony: Hotbar (`56px`) ↔ Icon Rail (`52px`) ↔ Full Sidebar (`236px`)

Establish a strict **single-responsibility contract** across all three left-side surfaces:

| Surface | Width | Sole Responsibility | Collapse / Transition Behavior |
| :--- | :---: | :--- | :--- |
| **Cluster Hotbar** (`clustivo-hotbar`) | `56px` (fixed) | **Multi-Cluster Scope ONLY:** Brand (`CL` → Fleet), pinned/connected cluster tiles (initials + connection dot + `P`/`RO`/`L` badge, Shift-click split, Alt-click merge, right-click menu), bottom `Catalog` (`☰`), `Shortcuts` (`?`), `Settings` (`⚙`). | Always visible (except future fullscreen focus mode). Never duplicates in-cluster resource nav. |
| **Full Sidebar** (`clustivo-sidebar`) | `236px` default (`range(188.0, 320.0)`) | **In-Cluster Navigation & Tools:** Unified Filter, Persona toggle, Pulse, Pinned, K8s Resources, CRDs, 5 Intelligence Domains, Fixed Footer (`Error Logs` + `AI` + `Settings`). | `Cmd/Ctrl+B` toggles `Expanded ↔ Collapsed` (attaches `SidebarPeek::new()` so hovering the left edge temporarily peeks the sidebar!). `«` button or `Cmd/Ctrl+Shift+B` switches `Expanded ↔ Icon Rail`. |
| **Compact Icon Rail** (`clustivo-icon-rail`) | `52px` (fixed) | **Space-Saving Domain Launcher (Ideal for `960×620`):** `»` expand button + **7 crisp `16×16` SVG domain buttons** (`Pulse`, `Resources/CRDs`, `Observe`, `Delivery`, `Security`, `Capacity`, `Platform`) + bottom pinned `Error Logs` icon with unread badge. | Every icon has `.help(...)` tooltip and opens an **anchored, searchable categorized flyout** positioned cleanly at `x = 114.0` (`56 + 1 + 52 + 5`) and `y = clamped_slot_y`. Clicking `Cmd/Ctrl+B` from Icon Rail cleanly exits Icon Rail and expands Full Sidebar (eliminating the current split-brain bug!). |

---

## §4. Visual & Rune-Kit Implementation Blueprint

### 4.1 Exact ASCII Wireframe Mockups

#### A. Expanded Sidebar (`236px` at `1280×800`, Operator Persona Default)

```text
+------+----------------------------------+---------------------------------------------+
| 56px | 236px Sidebar (bg_deep)          | Main Workspace (Toolbar + Tabs + Table)     |
+------+----------------------------------+---------------------------------------------+
| [CL] | [ 🔍 Filter nav & CRDs...   ⌘K ] | prod-us-east › pods  [v1.34] [PROD] [All ▾] |
| ---- | [  Operator  |  Developer  ] [«] |---------------------------------------------|
| [P1] | -------------------------------- | [● Pods] [Topology] [+]        [◫ Split]    |
| ● P  |  ♡  Cluster Pulse             ●  |---------------------------------------------|
|      |                                  |  / Filter: status = Running restarts > 0    |
| [S1] | ▾ WORKLOADS                   24 |---------------------------------------------|
| ●    | ▌[▦] Pods                   [18]●|  NAME              NS       STATUS    AGE   |
|      |  [◫] Deployments             [4] |  api-gateway-7f8   prod     Running   4h    |
| [D1] |  [▤] StatefulSets            [1] |  payments-5d9c     prod     CrashLoop 12m   |
| ● L  |  [◈] DaemonSets              [1] |  worker-8a1b       prod     Running   2d    |
|      |      More workloads (5) ▸        |                                             |
|      |                                  |                                             |
|      | ▾ NETWORKING                  11 |                                             |
|      |  [⇄] Services                [7] |                                             |
|      |  [⇶] Ingresses               [2] |                                             |
|      |      More networking (4) ▸       |                                             |
|      |                                  |                                             |
|      | ▾ CLUSTER & NODES             46 |                                             |
|      |  [▣] Nodes                   [6] |                                             |
|      |  [⬡] Namespaces              [8] |                                             |
|      |  [⚡] Events                 [32] |                                             |
|      |                                  |                                             |
|      | ▸ CONFIG & SECRETS            14 |                                             |
|      | ▸ STORAGE                      5 |                                             |
|      | ▸ ACCESS CONTROL (RBAC)       19 |                                             |
|      | ▸ CUSTOM RESOURCES (CRDs)     28 |                                             |
|      | ── WORKSPACE TOOLS ───────────── |                                             |
|      | ▸ OBSERVE & MAPS             6 ● |                                             |
|      | ▸ DELIVERY & GITOPS            4 |                                             |
|      | ▸ SECURITY & AUDIT           8 ● |                                             |
| ---- | ▸ CAPACITY & FINOPS            3 |                                             |
| [☰]  | ▸ FLEET & PLATFORM             6 |                                             |
| [?]  | -------------------------------- |---------------------------------------------|
| [⚙]  |  ⚠  Error Logs          [3] ✨ ⚙ | LIVE | Daemon PID 412 | Ready | PF (2) | ▴  |
+------+----------------------------------+---------------------------------------------+
  Legend: ▌ = 3px×16px bg_accent active pill  ● = 6px semantic health/alert roll-up dot
```

#### B. Compact Narrow-Pane (`960×620`, `196px` Sidebar — Proving Above-the-Fold K8s Core)

```text
+----+----------------------------+----------------------------------------------------+
|56px| 196px Sidebar (Compact)    | 708px Main Workspace (960×620 Viewport)            |
+----+----------------------------+----------------------------------------------------+
|[CL]| [ 🔍 Filter nav...    ⌘K ] | prod-us › pods [v1.34] [PROD] [All ▾] [RO] [⌘K]    |
|----| [  Ops   |   Dev   ]   [«] |----------------------------------------------------|
|[P1]| -------------------------- | [● Pods] [+]                            [◫ Split]  |
|● P |  ♡ Cluster Pulse        ●  |----------------------------------------------------|
|[S1]| ▾ WORKLOADS             24 |  NAME              STATUS       READY   AGE        |
|●   | ▌[▦] Pods             [18]●|  api-gateway-7f8   Running      1/1     4h         |
|    |  [◫] Deployments       [4] |  payments-5d9c     CrashLoop    0/1     12m        |
|    |  [▤] StatefulSets      [1] |  worker-8a1b       Running      1/1     2d         |
|    |  [◈] DaemonSets        [1] |                                                    |
|    |      More (5) ▸            |  (Note: Pods, Deployments, Services, AND Nodes     |
|    | ▾ NETWORKING            11 |   are ALL visible at Y ≤ 351px inside the 474px    |
|    |  [⇄] Services          [7] |   scrollable body—with 123px vertical margin       |
|    |  [⇶] Ingresses         [2] |   still left for Namespaces, Events, Config &      |
|    |      More (4) ▸            |   Storage headers!)                                |
|    | ▾ CLUSTER & NODES       46 |                                                    |
|    |  [▣] Nodes             [6] |                                                    |
|    |  [⬡] Namespaces        [8] |                                                    |
|    |  [⚡] Events           [32] |                                                    |
|    | ▸ CONFIG & SECRETS       2 |                                                    |
|    | ▸ STORAGE                2 |                                                    |
|----| -------------------------- |----------------------------------------------------|
|[☰] |  ⚠ Error Logs      [3] ✨ ⚙| LIVE | Standalone | Ready          | PF (1) | ▴    |
+----+----------------------------+----------------------------------------------------+
```

#### C. Active Unified Quick Filter (`query = "cert"`)

```text
+----------------------------------+
| [ 🔍 cert             [4] [×]  ] |
| [  Operator  |  Developer  ] [«] |
| -------------------------------- |
| ▾ SECURITY & AUDIT             1 |  <-- Auto-expanded on match!
|  [🛡] Security Center            |      (matched TLS/cert keyword)
| ▾ ACCESS CONTROL (RBAC)        1 |  <-- Auto-expanded on match!
|  [🔑] CertificateSigningReqs [0] |
| ▾ CUSTOM RESOURCES (CRDs)    2/28|  <-- Auto-expanded domain tree!
|  ▾ cert-manager.io             2 |
|    cert-manager.io/v1            |
|    [◇] Certificate         [6] ☆ |  <-- Hover ☆ pins to Favorites!
|    [◇] ClusterIssuer       [2]   |
| -------------------------------- |
|  ⚠  Error Logs          [3] ✨ ⚙ |
+----------------------------------+
```

#### D. Collapsed Icon Rail (`52px`) + Anchored Domain Flyout

```text
+------+-----+--------------------------+----------------------------------+
| 56px |52px | Anchored Flyout (232px)  | Main Workspace                   |
+------+-----+ (x=114, y=clamped_slot)  +----------------------------------+
| [CL] | [»] | +----------------------+ |                                  |
| ---- | --- | | SECURITY & AUDIT   × | |                                  |
| [P1] | [♡] | | [🔍 Filter...]       | |                                  |
| ● P  | [▦] | | -------------------- | |                                  |
| [S1] | [◎] | | [✓] Cluster Sanitizer| |                                  |
| ●    | [⚓] | | [🛡] Security Center | |                                  |
|      |▌[🛡]●|--▶[📋] Policy Reports 4| |                                  |
|      | [◔] | | [⚡] Attack Paths   2| |                                  |
|      | [✦] | | [◉] Runtime Security | |                                  |
|      |     | | [🔑] RBAC Explorer   | |                                  |
|      |     | | [⇄] Reachability     | |                                  |
|      |     | | [⬆] Upgrade Ready    | |                                  |
| ---- | --- | +----------------------+ |                                  |
| [☰]  | [⚠]●|                          |                                  |
| [?]  |  3  |                          |                                  |
| [⚙]  |     |                          |                                  |
+------+-----+--------------------------+----------------------------------+
```

---

### 4.2 Exact Rust State, Persistence, Action & Widget Contracts

All proposed changes strictly preserve the **9-Crate Acyclic DAG** in `AGENTS.md`:
- Pure persisted enum/DTOs live in `clustivo-types` (Layer 0) or `clustivo-gui::state_models` (Layer 3).
- Localization strings live in `clustivo-i18n` (Layer 2.5, zero UI deps, 100% EN/VI parity).
- Rendering and Rune widgets live strictly in `clustivo-gui` (Layer 3).

#### 1. New Types (`crates/clustivo-gui/src/state_models.rs`)

```rust
/// Collapsible sidebar section identifiers (persisted per workspace / persona).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarSectionId {
    Pinned,
    K8sWorkloads,
    K8sNetworking,
    K8sCluster,
    K8sConfig,
    K8sStorage,
    K8sRbac,
    K8sDra,
    K8sCrds,
    DomainObserve,
    DomainDelivery,
    DomainSecurity,
    DomainCapacity,
    DomainPlatform,
}

impl SidebarSectionId {
    /// Returns the default expanded state for a given [`SidebarPersona`].
    #[must_use]
    pub const fn default_expanded(self, persona: SidebarPersona) -> bool {
        match (self, persona) {
            (Self::Pinned | Self::K8sWorkloads | Self::K8sNetworking | Self::K8sCluster, _) => true,
            (Self::K8sConfig | Self::DomainDelivery, SidebarPersona::Developer) => true,
            _ => false,
        }
    }

    /// Stable Rune element key for deterministic tests & accessibility.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Pinned => "sidebar-section-pinned",
            Self::K8sWorkloads => "sidebar-section-workloads",
            Self::K8sNetworking => "sidebar-section-networking",
            Self::K8sCluster => "sidebar-section-cluster",
            Self::K8sConfig => "sidebar-section-config",
            Self::K8sStorage => "sidebar-section-storage",
            Self::K8sRbac => "sidebar-section-rbac",
            Self::K8sDra => "sidebar-section-dra",
            Self::K8sCrds => "sidebar-crds-header", // Preserves f20_f23_views_audit.rs:839
            Self::DomainObserve => "sidebar-section-observe",
            Self::DomainDelivery => "sidebar-section-delivery",
            Self::DomainSecurity => "sidebar-section-security",
            Self::DomainCapacity => "sidebar-section-capacity",
            Self::DomainPlatform => "sidebar-section-platform",
        }
    }
}

/// User-pinned sidebar shortcut (view or concrete K8s/CRD resource kind).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SidebarPinnedItem {
    View { slug: String },
    ResourceKind { canonical_key: String, label: String },
}
```

#### 2. `GuiState` Additions (`crates/clustivo-gui/src/state.rs`)

```rust
// Inside `pub struct GuiState` (alongside existing lines 2186-2193):
/// Unified sidebar filter query (filters Pinned, Views, Core Kinds, and CRDs simultaneously).
/// Replaces standalone bottom `crd_search_query` (kept aliased or synced during transition).
pub sidebar_filter_query: String,
/// Explicit per-section collapse overrides (`Some(true)` = expanded, `Some(false)` = collapsed).
/// Absent entries fall back to `SidebarSectionId::default_expanded(self.config.persona)`.
pub sidebar_section_overrides: BTreeMap<SidebarSectionId, bool>,
/// Categories whose inline `More (N)` secondary-kind sub-fold is currently expanded.
pub sidebar_more_kinds_expanded: BTreeSet<ResourceCategory>,
/// User-pinned sidebar shortcuts (max 12; empty by default so Pinned section takes 0px).
pub sidebar_pinned_items: Vec<SidebarPinnedItem>,
/// Opt-in native OS sidebar vibrancy (macOS/supported platforms, disabled in HighContrast).
pub sidebar_vibrancy: bool,
```

#### 3. `GuiWidgets` Additions (`crates/clustivo-gui/src/widgets.rs`)

```rust
// Adjust default sidebar width from 220.0 -> 236.0 (range 188.0..=320.0), matching Broomie's rhythm:
sidebar_pane: PaneState::new(236.0).range(188.0, 320.0),
// Add top unified sidebar filter TextEdit:
pub sidebar_filter_edit: TextEdit,
```

#### 4. `PersistedUiWorkspaceState` Additions (`crates/clustivo-gui/src/state_models.rs:2841-2890`)

Bump `schema_version` cleanly from `2` → `3` (backward-compatible default deserialization for v2 rows):
```rust
#[serde(default)]
pub sidebar_section_overrides: BTreeMap<SidebarSectionId, bool>,
#[serde(default)]
pub sidebar_more_kinds_expanded: Vec<ResourceCategory>,
#[serde(default)]
pub sidebar_pinned_items: Vec<SidebarPinnedItem>,
#[serde(default)]
pub sidebar_icon_rail: bool,
```

#### 5. `GuiAction` Additions (`crates/clustivo-gui/src/state.rs:1618-1625`)

```rust
SetSidebarFilterQuery(String),
ClearSidebarFilter,
ToggleSidebarSection(SidebarSectionId),
ToggleSidebarMoreKinds(ResourceCategory),
TogglePinSidebarItem(SidebarPinnedItem),
ResetSidebarSectionsToPersonaDefaults,
```
And **fix split-brain collapse** in `host.rs:2565-2652`:
- `GuiAction::ToggleSidebar`: if `gui.sidebar_icon_rail` is `true`, set `gui.sidebar_icon_rail = false` and ensure `sidebar_pane` is open; otherwise toggle `sidebar_pane` + `sidebar_collapsed` in lockstep.
- `GuiAction::SetSidebarPersona(persona)`: clear `sidebar_section_overrides` (or reset non-pinned defaults) so switching Operator ↔ Developer immediately reflects the new persona's curated expanded defaults.

#### 6. `clustivo-i18n` EN + VI Keys (`crates/clustivo-i18n/src/tables.rs`)

Every new label ships with 100% EN/VI parity (plus fixing the existing hardcoded `"DRA & Accelerators"` string):

| Enum Variant | Key | English (`en`) | Vietnamese (`vi`) |
| :--- | :--- | :--- | :--- |
| `NavDra` | `nav.dra` | `DRA & Accelerators` | `DRA & Bộ Tăng Tốc` |
| `SidebarFilterPlaceholder` | `sidebar.filter_placeholder` | `Filter nav & CRDs…` | `Lọc mục & CRD…` |
| `SidebarPinned` | `sidebar.pinned` | `Pinned` | `Đã Ghim` |
| `SidebarPinAction` | `sidebar.pin` | `Pin to sidebar` | `Ghim lên thanh bên` |
| `SidebarUnpinAction` | `sidebar.unpin` | `Unpin from sidebar` | `Bỏ ghim khỏi thanh bên` |
| `SidebarWorkspaceTools` | `sidebar.workspace_tools` | `Workspace Tools` | `Công Cụ Phân Tích` |
| `SidebarGroupObserve` | `sidebar.group.observe` | `Observe & Maps` | `Quan Sát & Bản Đồ` |
| `SidebarGroupDelivery` | `sidebar.group.delivery` | `Delivery & GitOps` | `Triển Khai & GitOps` |
| `SidebarGroupSecurity` | `sidebar.group.security` | `Security & Audit` | `Bảo Mật & Kiểm Toán` |
| `SidebarGroupCapacity` | `sidebar.group.capacity` | `Capacity & FinOps` | `Tài Nguyên & FinOps` |
| `SidebarGroupPlatform` | `sidebar.group.platform` | `Fleet & Platform` | `Đội Cụm & Nền Tảng` |
| `SidebarMoreKinds` | `sidebar.more_kinds` | `More ({count})` | `Thêm ({count})` |
| `SidebarLessKinds` | `sidebar.less_kinds` | `Show less` | `Thu gọn` |
| `SidebarNoMatches` | `sidebar.no_matches` | `No matching navigation items` | `Không có mục điều hướng phù hợp` |
| `SidebarPersonaOpsShort` | `sidebar.persona.ops_short` | `Ops` | `Vận Hành` |
| `SidebarPersonaDevShort` | `sidebar.persona.dev_short` | `Dev` | `Dev` |

*(Also unify `ActiveView::i18n_key()` in `state.rs:326-329` to use `nav.orphans`, `nav.policy_reports`, `nav.attack_paths`, `nav.volume_usage` so sidebar and toolbar breadcrumbs read from one canonical key set.)*

---

### 4.3 `rune-kit` Primitives, Icon Pipeline & Narrow-Pane Compliance

#### 1. Native `rune_kit::shell::Sidebar` Assembly
Adopt the exact `rune-kit` (`18266e2`) primitives proven in Broomie ([broomie-gui/src/components/sidebar.rs](file:///home/oo00spy00oo/Work/Sources/broomie/crates/broomie-gui/src/components/sidebar.rs#L200-L715)):

- **Container:** `rune_kit::shell::Sidebar::new().label(tr(lang, "app.name")).inset(6.0).header_gap(6.0).header_padding(8.0, 6.0).row_gap(1.0)`
  - Provides built-in `.scroll_edge_fade(16.0)`, `.focus_group().focus_follows()`, Up/Down/Home/End keyboard navigation, and type-ahead jump.
- **Collapsible Groups:** `SidebarSection::new(title).key(id.key()).collapsed(!expanded).count(count).on_toggle(...)`
  - Uses built-in `k.motion.disclosure` spring (respecting `reduced_motion`) and `k.glyph.triangle_right` / `k.glyph.triangle_down`.
- **Hover Peek When Collapsed:** Attach `.sidebar_peek(SidebarPeek::new())` on `SplitView` in [shell.rs:210-235](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/shell.rs#L210-L235).
- **Row Styling (Broomie-grade Craft + `AGENTS.md` Narrow-Pane Rules):**
  - Height: `if theme.dense { 22.0 } else { 26.0 }` scaled via `k.text_size(...)`.
  - Active row: `3.0 × 16.0` `radius(1.5)` left pill filled with `k.c.bg_accent` + `k.c.pressed` row fill + `1.5px border_strong` in `ThemeKind::HighContrast` (maintaining WCAG AAA ≥7:1 contrast tested in [theme.rs:581-678](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/src/theme.rs#L581-L678)).
  - Hover state: `k.interactive(r).hover_group().hover_motion(Anim::INSTANT, Anim::INSTANT)`.
  - **Strict `AGENTS.md` truncation invariants on EVERY sidebar text node and pill container:**
    - Every row label: `.truncate().grow(1.0).shrink().min_w(0.0)`.
    - Every section header title: `.truncate().shrink().min_w(0.0)`.
    - Every horizontal control bar (`sidebar-persona-bar`, filter row, footer row): `.w_full().min_w(0.0)` with `.shrink()` and non-shrinking count pills (`.shrink_by(0.0)`).
    - Zero clipping or horizontal overflow across `188px`–`320px` sidebar widths and `0.9`–`1.3` `font_scale` on both macOS SF Pro and Windows Segoe UI metrics.

#### 2. Crisp `16×16` Monochrome SVG Icon Set (`crates/clustivo-gui/src/sidebar_icons.rs`)
Define ~18 clean-room `16×16` `stroke-width="1.25"` `rune::Icon` statics (rasterized natively via Rune's `resvg` pipeline at device DPI; reuse `rune_kit::glyphs::{SEARCH, STAR, STAR_FILLED, LOCK, WARNING, SPARKLE, CLOCK, CHEVRON_RIGHT, CHEVRONS_LEFT, CHEVRONS_RIGHT}` where available):
- `ICON_PULSE` (heartbeat waveform), `ICON_POD` (cube), `ICON_DEPLOY` (stacked layers), `ICON_STATEFUL` (cylinder-box), `ICON_DAEMON` (grid nodes), `ICON_JOB` (play-clock), `ICON_SERVICE` (split arrows), `ICON_INGRESS` (gateway arch), `ICON_NODE` (server rack), `ICON_NAMESPACE` (hexagon), `ICON_CONFIG` (sliders/doc), `ICON_STORAGE` (database cylinder), `ICON_RBAC` (shield-key), `ICON_CRD` (puzzle/diamond), `ICON_TOPOLOGY` (connected nodes), `ICON_HELM` (helm wheel), `ICON_SECURITY` (shield-check), `ICON_CAPACITY` (gauge), `ICON_FLEET` (globe-grid).
- Color rule: `icon_color = if selected { if high_contrast { k.c.text_base } else { k.c.bg_accent } } else { k.c.icon_muted }`.

---

### 4.4 Existing Integration Test Impact Matrix

Before implementing, note these verified test assertions in `crates/clustivo-gui/tests/`:

| Test File (`file:line`) | Current Assertion | Redesign Compatibility Strategy |
| :--- | :--- | :--- |
| [error_logs_view_audit.rs:272-281](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/error_logs_view_audit.rs#L272-L281) | `nav-view-ErrorLogs` visible inside both `1280×800` and `960×620` viewports | **100% Preserved** — stays in fixed `sidebar-error-logs-footer`. |
| [shell_audit.rs:176](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/shell_audit.rs#L176) | `clustivo-icon-rail` present when Icon Rail enabled | **100% Preserved** — keeps exact `clustivo-icon-rail` key. |
| [shell_audit.rs:344-350](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/shell_audit.rs#L344-L350) | `nav-kind--pods` / `nav-kind-apps-deployments` unique key format (`GUI-17`) | **100% Preserved** — `Pods` and `Deployments` are always expanded primary rows. |
| [visual_layout_audit.rs:670](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/visual_layout_audit.rs#L670) | `icon-rail-flyout-card` present when flyout open | **100% Preserved** — domain flyout keeps `icon-rail-flyout-card` key. |
| [f20_f23_views_audit.rs:839](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/f20_f23_views_audit.rs#L839) | `sidebar-crds-header` exists | **100% Preserved** — `SidebarSectionId::K8sCrds.key()` returns `"sidebar-crds-header"`. |
| [round5_feature_coverage.rs:765-808](file:///home/oo00spy00oo/Work/Sources/clustivo/crates/clustivo-gui/tests/round5_feature_coverage.rs#L765-L808) | Developer hides `nav-view-Rbac` & `nav-view-Sanitizer`; Operator renders them | **Requires 2-line test update in Phase 1:** In Operator mode, dispatch `ToggleSidebarSection(DomainSecurity)` before asserting `nav-view-Rbac`/`nav-view-Sanitizer` (or assert `sidebar-section-security` is present in Operator and absent in Developer default tree). |

---

### 4.5 Phased Rollout Plan

#### Phase 1 — High-Impact Quick Win (`[S]`, ~1–2 days, Safe for `v0.1.1`)
Zero schema-breaking changes; immediately solves the #1 user pain point (buried Workloads):
1. **Invert Sidebar Hierarchy in `shell.rs`:** Render `Cluster Pulse` → **Kubernetes Resources** (with collapsible headers & `More (N) ▸` secondary-kind fold) → hairline divider → **5 Collapsible Intelligence Domains** (default collapsed).
2. **Add Top Unified Sidebar Filter (`sidebar_filter_edit`):** Filter Views + Core Kinds + CRDs in one input at the top of the sidebar (auto-expanding matched sections & CRD domains); remove the buried bottom `sidebar-crd-search` input.
3. **Compact Single-Line Persona Bar:** Shorten narrow-pane persona labels (`Ops` / `Dev` when `<212px`) so EN & VI never wrap to 2 lines; unify `ToggleSidebar` and `ToggleSidebarIconRail` state transitions in `host.rs`.
4. **Fix i18n & Dead Code:** Add `nav.dra` EN/VI key, unify `ActiveView::i18n_key()` duplicates, delete dead `view == ActiveView::ErrorLogs` check at `shell.rs:1953`.
5. **Add Focused Layout Audit Test:** Verify `nav-kind--pods`, `nav-kind-apps-deployments`, `nav-kind--services`, and `nav-kind--nodes` are all within viewport `Y` bounds at both `1280×800` and `960×620` without scrolling (zero clipping/overlap across EN & VI, all 4 themes).

#### Phase 2 — Full Native Polish (`[M]`, ~3–4 days, Target `v0.2.0`)
Elevates Clustivo's sidebar to Broomie / Linear / OrbStack visual craft:
1. **Migrate to `rune_kit::shell::{Sidebar, SidebarSection, SidebarHeader, SidebarRow, SidebarPeek}`:** Gain native focus-group arrow navigation, type-ahead jump, disclosure springs, `scroll_edge_fade(16.0)`, and hover-peek when collapsed.
2. **16×16 Monochrome SVG Icon Set + `3px` Active Accent Pill:** Add `crates/clustivo-gui/src/sidebar_icons.rs`, `k.interactive(r)` hover feedback, and HighContrast `1.5px` active borders.
3. **Star-to-Pin Favorites (`SidebarPinnedItem`) & SQLite v3 Persistence:** Hover `☆`/`★` pin toggle on views, kinds, and CRDs; persist `sidebar_section_overrides`, `sidebar_more_kinds_expanded`, `sidebar_pinned_items`, and `sidebar_icon_rail` in `PersistedUiWorkspaceState`.
4. **Live Health Dots & Collapsed Domain Roll-Up Signals:** Surface degraded Pod/Node dots, firing Prometheus alerts, Popeye grades, critical Attack Paths, failing Policy Reports, high-usage PVCs (`≥85%`), and active Break-Glass indicators.
5. **Redesigned `52px` SVG Domain Icon Rail:** Replace the 10 3-letter ASCII boxes with 7 SVG domain triggers + `Error Logs`, `.help(...)` hover tooltips, and dynamically anchored searchable flyouts (`x = 114.0`, clamped `y`).
6. **Optional Native Sidebar Vibrancy:** Opt-in `SystemMaterial::Sidebar` toggle in Settings (matching Broomie, disabled automatically in `HighContrast` and when `reduced_motion` / non-glass themes are active).

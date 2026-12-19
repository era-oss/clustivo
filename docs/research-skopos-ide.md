# SkoposIDE (`tinyorbitvn/skopos-ide`) — Feature, UX & Architecture Analysis

> **Legal / Clean-Room Notice:** SkoposIDE is **source-available** under the **PolyForm Shield License 1.0.0** — it is **NOT open source** and explicitly prohibits using its source code to build a competing product. This report is strictly **clean-room research** based on public documentation, release notes (`CHANGELOG.md`), roadmap, and feature metadata to identify high-level *concepts, workflows, and UX patterns*. **Clustivo engineers must NEVER copy code, assets, icons, wording, or implementation details from SkoposIDE.**

---

## 1. Project Snapshot & Relevance to Clustivo

| Attribute | SkoposIDE | Clustivo (Target) |
| :--- | :--- | :--- |
| **Repo** | `github.com/tinyorbitvn/skopos-ide` | Local repo (`clustivo`) |
| **License** | PolyForm Shield 1.0.0 (source-available, non-compete) | Open / Clustivo's chosen license |
| **Current Version** | `v0.21.0` (launched Nov 2026; rapid daily/weekly iteration) | Planning / scaffold |
| **Tech Stack** | **Rust core** (`kube`, `k8s-openapi`, `rmcp`, `agent-client-protocol`, `axum`) + **Tauri 2 + React** UI | **Pure Native Rust + Rune** (no WebView / no JS runtime) |
| **Deployment** | Local-first desktop (Linux AppImage/deb/rpm, macOS notarized, Windows Store/installer) + planned Enterprise web server | Local-first native desktop (Linux, macOS, Windows) |
| **Account / Telemetry** | Zero account, zero telemetry | Zero account, zero telemetry |

**Why this matters for Clustivo:** SkoposIDE is essentially a direct peer exploring the *modern Rust-backed desktop Kubernetes IDE* space—shipping an extraordinarily thoughtful set of features in just 6 weeks across `v0.2.0` → `v0.21.0`. Because Clustivo uses **pure native Rust + Rune** instead of Tauri + WebKitGTK/WebView2 + React, Clustivo avoids WebView memory bloat, RHEL/Linux WebKitGTK dependency headaches, DOM redraw bottlenecks on 1,500+ node maps, and browser-IPC serialization overhead—while adopting the best *product and UX ideas* highlighted below.

---

## 2. Comprehensive Feature Breakdown

### 2.1 Catalog, Multi-Cluster & Cloud Account Onboarding
- **Unified Kubeconfig Catalog with Nested Folders:** Watches local kubeconfig files continuously and syncs every context into one catalog sortable into nested folders. Displays explicit security/auth badges directly on catalog cards and settings:
  - **`Exec plugin`** label naming the binary (`aws`, `kubelogin`, `gke-gcloud-auth-plugin`, etc.)
  - **`TLS not verified`** warning label when `insecure-skip-tls-verify: true`
- **Fault-Isolated Multi-Cluster Connections:** Multiple clusters connect simultaneously; one unreachable or expired cluster never blocks or stalls others.
- **Guided Cloud Account Import Wizards (AWS, Azure, GCP):**
  - **AWS EKS:** Configures IAM Identity Center profile, runs `aws` SSO sign-in, lists EKS clusters across selected regions, imports into catalog.
  - **Azure AKS:** Signs in via Azure CLI, lists AKS clusters across selected subscriptions; handles both Entra ID (`kubelogin`) and local-account certificate clusters.
  - **Google Cloud GKE:** Signs in a `gcloud` configuration, lists GKE clusters across selected projects, configures `gke-gcloud-auth-plugin` bound to that exact account (`--force <account>` on re-auth so the wrong account is rejected), and offers 1-click `gcloud components install` if the plugin is missing.
- **First-Class Exec-Plugin Sign-In & Re-Auth UX:**
  - Parses device-code / browser-login prompts printed by credential plugins (even without `interactiveMode: Never`), shows an **"Open sign-in page"** button + copyable code right inside the connecting panel, and allows up to 15 minutes for user completion.
  - Stops hammering expired plugins on every API request: flips cluster state to **`Sign-in needed`** (or **`Waiting for sign-in`** in header) quoting the plugin's stderr, with a 1-click **Sign in again** button that re-runs auth and reconnects.
  - Suppresses flashing Windows console windows when spawning exec credential plugins; runs the plugin **once per connect** instead of redundantly across clients.

### 2.2 Tunnels & Network Transports (Huge Differentiator!)
- **Named Proxy Tunnels:** Preferences manages reusable named **HTTP, HTTPS, and SOCKS5** tunnels (with optional username + OS-keychain password). Any cluster picks a tunnel under *Settings › Network*.
- **Full Subsystem Routing:** Tables, logs, shells, port-forwards, `helm`, cluster terminals, AI agent kubeconfigs, and remote HTTPS metrics URLs all route consistently through the cluster's selected tunnel.
- **`NO_PROXY` Respect:** Honors `NO_PROXY` so local/intranet clusters bypass ambient environment proxies.
- **SSH Bastion / Jump Host / Coder Workspace Tunnels:**
  - Connects through SSH bastions, jump hosts, VS Code Remote-SSH hosts, or **Coder workspaces** via system OpenSSH (8.5+) and `~/.ssh/config`.
  - **`Choose a host` picker** automatically populates hosts from `~/.ssh/config` **and** SSH hosts / Coder workspaces previously opened in VS Code—zero typing required.
  - Interactive prompts for passphrases, passwords, MFA codes, and new host keys; optional keychain storage; auto-reconnect on drop; clear failure badge + quick link to tunnel settings.

### 2.3 Workspace Shell, Navigation & Keyboard-First UX
- **Multi-Window, Tabbed, Split-Pane Workspace:**
  - Every screen opens in a tab; tabs can be pinned, split up to **3 side-by-side panes**, or dragged into separate OS windows—all persisted across restarts.
  - Drag-and-drop drop zones with red pointer feedback over invalid targets; splitter accent indicator while dragging.
  - Sidebar stays synchronized with the focused tab and marks kinds open in other tabs with a small dot indicator.
- **Collapsible Glass Sidebar → 64 px Icon Rail (`Ctrl/Cmd+B`):**
  - Resizable 200–360 px sidebar with tree lines for nested sections; double-click resets width; persisted per window.
  - Collapses to a 64 px icon rail where multi-item sections open keyboard-navigable flyouts (`Up/Down/Home/End`, `Esc`).
  - Domain-grouped Custom Resources: `domain › api-group › Kind` (e.g., `k8s.io › gateway.networking › Gateways`), collapsible with item count badges; Gateway API promoted directly under **Network**.
  - Cluster switcher displays status dot, clean distribution + version (stripping noisy build metadata like `+rke2r1`).
- **Hotbar Productivity:** Pin clusters with Shift-click to open in a new split pane, and right-click context menu for *Settings*, *Agent settings*, *Connect/Disconnect*, *Unpin*.
- **Polished Details Drawer Mechanics:**
  - Floats over lists; clicking **anywhere outside** (sidebar, tab, header, dock, toolbar, empty space) closes it—except clicking another row (switches content), menus/dialogs, or when a ConfigMap/Secret has unsaved edits.
  - **Minimize Drawer into Dock Tab:** Moves the live object inspector into a bottom dock tab so the full resource table stays unobstructed, with **Open as drawer** to restore.
  - **Collapsible Section Cards** (remembered per resource kind), **internal link navigation with Back button** (Owner, Node, Namespace, SA, PriorityClass, mounted ConfigMaps/Secrets/PVCs), full text selectability, and **hover-to-copy button on every single field, chip, and summary row**.
- **Command Palette & Consistent Action Icons:** Global keyboard palette with per-kind icons, cluster states, and shortcuts; identical flat action icon mapped to each verb across every toolbar, menu, and drawer.
- **Dock Workspace:** Resizable bottom dock hosting multiple named local terminals (`Terminal`, `Terminal 2`, ... restored on restart), Pod shells/attach, Node shells, Logs, YAML edit/create tabs, and a **`+` searchable launcher** (blank YAML, Draft with AI, Terminal, and 36 templates by group).

### 2.4 Tables, Property Filter DSL & Live Status Intelligence
- **Powerful Column-Aware Property Filter DSL:**
  - Searches **every column including hidden ones** (`status = Running`, `node : worker-1`, `ip !: 10.244`).
  - Numeric & duration comparisons (`restarts > 0`, `age < 1h`).
  - Tokenized `AND`/`OR` filter chips with auto-suggestions drawn live from table values.
  - **Smart Name-Cell Chip Layout:** Matching hidden columns/labels appear as chips next to the resource name, **never truncating the name** (collapsing excess chips to `+N` as column narrows).
- **Order-Stable Live Tables & Sub-Minute Age:** Replaced/recreated Pods slot back into their sorted namespace/name position instead of jumping to the bottom; Age ticks every second during the first minute.
- **Persistent Drag & Keyboard Column Resizing:** Double-click (or `Enter`) on a column border **fits column to visible content width**.
- **Derived Workload Health from Worst Pod:** Deployments, StatefulSets, ReplicaSets, DaemonSets, Jobs, and CronJobs display the *most severe* child Pod state (e.g., `CrashLoopBackOff (2) +1`) with a **hover breakdown card** listing Pods by state, restart counts, and eviction/failure reasons.
- **Rich Node Status & Usage Bars:**
  - Shows `Ready`/`NotReady`/`Unknown` + active conditions (memory/disk pressure) + `SchedulingDisabled`, with hover condition card.
  - CPU & Memory bars against **allocatable** (orange ≥80%, red ≥95%), plus **root-filesystem Disk usage** polled from kubelet via `nodes/proxy` (gracefully noting missing permission).
  - Node drawer's Pods table shows per-Pod CPU, Memory, ephemeral Disk, and **GPU usage** (from `dcgm-exporter` in Prometheus, or falling back to allocated GPU count).
- **Safe PVC Resize Dialog:** Displays current capacity, requested size, and whether the `StorageClass` allows volume expansion; explicitly explains why expansion is disabled if unbound or unsupported.
- **DRA (Dynamic Resource Allocation) Section:** First-class sidebar views for `ResourceClaims`, `ResourceClaimTemplates`, `DeviceClasses`, and `ResourceSlices` (driver, node, pool, device attributes/capacity).

### 2.5 Resource Map, Node Topology & Network Reachability
- **4 Distinct Cluster & Object Map Layouts:**
  1. **`Architecture` (Default):** Cluster services row on top → one card per application namespace containing Entry / Workloads / Config & Storage → platform namespaces row at bottom. Hover highlights full connected path.
  2. **`Lanes`:** Horizontal swimlanes (`Entry`, `Workloads`, `Config & Storage`) across columns per application namespace, platform namespaces in the rightmost column.
  3. **`Grouped`:** Dashed namespace frames with owner boxes and Pod rows per ReplicaSet/Job; **Argo CD Applications rendered as outermost boxes** wrapping managed resources (including nested `ApplicationSet → Application → App`!). Supports dragging frames/boxes directly.
  4. **`Force`:** Force-directed graph with incremental warm-start positions; **auto-falls back to `Architecture` above 400 resources** with an explanatory banner.
- **Smart Map Semantics:**
  - **Auto-Detected Platform Namespaces:** Built-in list (`kube-system`, `argocd`, `monitoring`, etc.) *plus* any namespace running an Ingress/GatewayClass controller.
  - **Kind Bridging:** Hiding intermediate kinds (e.g., ReplicaSets) automatically bridges edges so Deployments still visually link to Pods.
  - **Comprehensive Edge Coverage:** Owner refs, selectors, Ingress/Gateway routes, Service→Pod, ConfigMap/Secret/PVC mounts & env refs, ServiceAccount → RoleBinding/ClusterRoleBinding → Role/ClusterRole (with rules in details!), `NetworkPolicy` / `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy`, `StorageClass` / `PV`, `HPA` targets, `IngressClass` + TLS Secret + controller Service.
  - **Object Map (1 or 2 Hops) + Drawer Map Tab:** Focused ego-graph around any resource; selecting a node on the drawer map reveals its **full action toolbar** (Edit YAML, kind actions, Delete, More, Open in new tab) right in the card!
  - **Selection Halo & Navigation:** Double-click (or `Enter`) opens the node in a new tab; animated accent halo (respecting reduced motion) marks selection.
  - **Scale Safeguards:** Queries per-namespace resource counts *before* loading the full map. Over **1,500 resources**, opens scoped to one namespace with a notice—or shows a "Too many resources to draw" card listing the heaviest namespaces with 1-click **Hide** buttons and **Hide Pods & ReplicaSets** toggle.
  - **Map Export:** Export **Whole Map** (100% bounds, honoring active filters) or **Current View** as **PNG or PDF**.
- **Node Topology View (`Nodes › Topology`):** Architecture grid of `Cluster → dashed Region → dashed Zone → Node cards`, each showing health, roles, conditions, taints, **CPU & Memory donuts vs. allocatable** (Metrics Server or Pod requests fallback), and **Pod status micro-squares**.
- **Network › Reachability Matrix:** Analyzes Kubernetes `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` to display which workloads in a namespace are permitted to talk to which—including **port and HTTP rules**! *(Zero agents, pure static policy evaluation!)*

### 2.6 Cluster Overview & Control Plane Health
- **Control Plane Health Strip:** Starts the Overview with API server version/address and `/livez` + `/readyz` checks (naming every failing check), plus **etcd, scheduler, controller manager, DNS, and kube-proxy**—each marked `healthy`, `degraded`, `unhealthy`, or **`not visible`** (when managed by cloud provider or forbidden by RBAC, never falsely marked failing!).
- **Graceful Partial-RBAC Tiles:** Every card on Overview and Workloads Overview degrades independently—if a user cannot list one resource kind, only that card displays the reason.
- **Problems-First Layout:** Capacity donuts (CPU/Mem/Pods vs. allocatable), Health donut + per-kind breakdown, *Workloads with problems* (failing first, then pending, capped at 50), and newest Events—each row clickable into the drawer.

### 2.7 Metrics (Multi-Tenant Prometheus, Mimir & Fallbacks)
- **Auto-Detection + Per-Cluster Override:** Prometheus, Metrics Server, or Disabled.
- **First-Class Multi-Tenant Prometheus / Mimir Support:**
  - In-cluster service proxy config: Scheme (http/https), Path prefix (e.g., `/prometheus`), **Tenant (`X-Scope-OrgID`)**, and **Cluster label filter** (`name=value` injected into every query).
  - External **Prometheus-compatible URL** (Grafana Mimir, Grafana Cloud, Thanos, VictoriaMetrics): None / Basic / Bearer / mTLS client cert + custom CA; credentials stored strictly in OS keychain.
- **Diagnostic Clarity:** Explicitly distinguishes **query failure/timeout** (with Retry button) from **empty samples** (pointing to tenant/label settings); exposes the active metrics source line on charts.
- **Accessible Table View Behind Every Chart:** Toggle any time-series chart to a tabular view for precision inspection or screen readers.

### 2.8 Helm, Argo CD, RBAC & Per-Cluster Tooling
- **Helm:** Repositories, chart search (README rendered safely as markdown, never raw HTML), releases with values/manifest/history, install/upgrade **preview**, rollback, uninstall (keeping history option). Watches Helm `sh.helm.release.v1.*` secrets directly for instant updates instead of polling every 15s (falls back to 60s poll if RBAC forbids watching Secrets).
- **Argo CD:** Auto-shown when CRDs exist. Lists `Applications`, `ApplicationSets`, `AppProjects`. Detailed drawers for sources, last operation, resources, history, generators, sync windows. **Sync dialog** with Prune, Dry-run, Apply-only, Force, revision selector (confirms extra when sync windows exist), Refresh, Hard Refresh, Terminate, Rollback, cascade/non-cascade delete.
- **Fast RBAC Access Review Optimization:**
  - Runs **1 `SelfSubjectAccessReview`** for cluster-admins instead of N×verbs.
  - For non-admins, runs **1 `SelfSubjectRulesReview` per namespace**, falling back to targeted SSARs only for rules SSAR/SSRR cannot resolve—dramatically accelerating connect time on large clusters.
- **ServiceAccount Kubeconfig Export:** 1-click export of a ready-to-use kubeconfig containing a minted SA token.
- **Per-Cluster `kubectl`/`helm` Versions + Terminal Env Vars:** Pin specific managed `kubectl`/`helm` versions per cluster (warning when incompatible with cluster K8s version) and define per-cluster terminal env vars—values marked *secret* stay in OS keychain and **never** leak to AI agents.
- **Object Micro-Actions:** Force delete, **force finalize** (strip stuck finalizers!), Job suspend/resume, set default `IngressClass`.

### 2.9 YAML Editor, OpenAPI Field Docs & In-Place Secret Editing
- **36 Built-In YAML Templates (6 Groups):** Deployment with probes & requests/limits, NodePort/LoadBalancer/headless Services, default-deny NetworkPolicy, TLS & registry Secrets, RBAC, quota, storage—**dimming kinds the connected cluster doesn't serve**.
- **Cluster-Served API Docs Beside YAML Editor:** Live `/openapi/v3` field tree + search + type/default/description; **inline hover hints & context-aware autocomplete** for keys, enum values, and served kinds/versions.
- **In-Place Secret Editing:** Click eye icon to reveal → edit directly as **raw text OR base64** (supports binary values seamlessly); per-key **trash icon with instant undo icon** before saving.

### 2.10 AI Agents via ACP ("Ask First" Local-First Workflow)
One of SkoposIDE's most innovative architectural ideas:
- **Reuses Installed Agent CLIs via ACP (`agent-client-protocol`):** Supports Claude Code, Codex, OpenCode, Gemini CLI, Kiro CLI, or any custom ACP command—zero extra API billing or vendor lock-in. Auto-discovers binaries in common user folders (`~/.local/bin`, `~/.opencode/bin`, `~/.bun/bin`, nvm/fnm, Homebrew, etc.) and clearly flags if a CLI exists without its ACP adapter.
- **Strict Cluster Scoping:** Every chat receives a synthetic kubeconfig containing **only the cluster(s) attached to that chat**.
- **Approval-First Safety Controls:**
  - Read calls render as clean collapsible tool cards.
  - Mutating calls display a **proposed diff** requiring **`Approve`**, **`Approve for this chat`**, or **`Deny`**, then automatically watch/report the resulting rollout.
  - Per-cluster policy: **Ask every time**, **Read only**, or **Don't ask**; namespace allowlist; toggle to **hide Secret values** from agents; optional **Agent terminal tab** inside the dock.
- **Contextual Entry Points:**
  - **"Ask the agent about this `<Kind>`"** from any drawer or command palette (pre-attaches object context).
  - **"Ask AI" inside YAML Create/Edit tabs:** Proposes edits shown as an **accept/reject diff** directly inside the editor (with Secret redaction respected).
- **Per-Agent Model Picker & Auth Renewal:** Remembers last chosen model per agent; surfaces actionable CLI sign-in steps when auth expires; supports reading OS keychain tokens smoothly without exposing the keychain itself to the agent subprocess.

### 2.11 Large-Cluster Performance & Engineering Hardening Lessons
Worth adopting straight into Clustivo's design checklist:
1. **Delta-only reconnects:** Send only changed rows after a watch reconnect or `410 Gone` resourceVersion expiry.
2. **Pre-count map size** per namespace before loading objects into the resource graph.
3. **Thin list projections:** Strip unused heavy fields on Nodes, ConfigMaps, ReplicaSets, CRDs, Events, and Argo Applications lists; fetch full object only when drawer/edit opens.
4. **Shared watches:** Table + Map viewing the same kind share one informer watch.
5. **Single-object watches** for open drawers, Logs, and Shells instead of watching the entire namespace list.
6. **Concurrency caps:** Max **16** concurrent namespace-scoped listings when cluster-wide list is forbidden; max **20** concurrent container log streams per workload (showing `X of Y`).
7. **Chunked initial load:** Deliver large lists in chunks (e.g., 2,000 rows) so UI stays responsive.
8. **Stop background work when hidden:** Pause kubelet disk polling & log/map drawing for minimized windows or hidden tabs.
9. **LRU chart history cache:** Keep metrics history only for active charts + small LRU (16 recently closed objects) to prevent unbounded RAM growth.
10. **Debounce large YAML validation:** For manifests >50,000 chars, validate on pause rather than every keystroke.
11. **Non-blocking keychain I/O & quit watchdog:** Never block UI focus/events on a locked OS keyring; log shutdown steps with a safety exit timeout (e.g., 20s).
12. **Windows terminal fix:** Buffer early ConPTY output until the terminal emulator can answer the initial cursor-position query (prevents blank Windows terminals!).
13. **Zero-console exec plugins on Windows:** Spawn credential plugins with `CREATE_NO_WINDOW`.
14. **Dedicated fake servers for CI:** Build `fakekube`, `fakesshd`, and `fakeoidc` crates for fast, deterministic offline integration & UI tests.
15. **Supply-chain transparency:** Auto-generate a CycloneDX SBOM (`*.cdx.json`) alongside every release.

### 2.12 SkoposIDE Roadmap (Signals of Where the Market Is Going)
- Image vulnerability scanning of running workloads (Trivy-style)
- OpenCost-backed cost allocation views
- Public sandboxed extension API + extension preference pages
- Optional in-cluster Enterprise Web Edition (Helm chart + OIDC/Keycloak + group-scoped RBAC)

---

## 3. Top 15 Ideas to Adopt into Clustivo (Prioritized)

| # | Idea | Priority | Why It Shines in Native Rust + Rune |
| :-: | :--- | :---: | :--- |
| 1 | **Named Proxy & SSH Bastion/Coder Tunnels** (reading `~/.ssh/config` + VS Code hosts) | **P0** | Essential real-world dev workflow; zero extra binaries needed beyond `ssh`, keychain-backed passwords, consistent routing across every subsystem. |
| 2 | **Cloud Import Wizards + Exec-Plugin Device-Code Prompt & "Sign in again"** | **P0** | Eliminates the #1 friction point of desktop K8s tools (expired AWS/Azure/GCP SSO tokens & flickering Windows consoles). |
| 3 | **Column-Aware Property Filter DSL** (`col:val`, `restarts > 0`, `age < 1h`, hidden-col chips) | **P0** | Super-fast pure-Rust filtering; keeps Name column readable with smart chip overflow. |
| 4 | **Derived Worst-Pod Workload Status + Hover Breakdown Card** | **P0** | Immediately spots `CrashLoopBackOff` / `OOMKilled` inside Deployments without drilling into Pods. |
| 5 | **Multi-Layout Resource Map** (`Architecture`, `Lanes`, `Grouped` w/ Argo CD boxes, `Force`) + **Kind Bridging** + **1/2-hop Ego Map** | **P1** | Rune GPU rendering will crush 1,500+ node maps at 60 fps where Electron/React/SVG chokes! |
| 6 | **Node Topology View** (`Region → Zone → Node cards` + CPU/Mem donuts + Pod status squares) | **P1** | Instantly visualizes AZ balance, scheduling skew, taints, and failing pods across cloud regions. |
| 7 | **Network › Reachability Matrix** (static `NetworkPolicy` + Cilium L3/L4/L7 evaluation) | **P1** | Zero-agent security super-power—no cluster daemon needed! |
| 8 | **Control Plane Health Strip** (`/livez`, `/readyz`, etcd, scheduler, DNS, kube-proxy w/ `not visible` state) | **P0** | Honest, unambiguous health signal on both self-hosted and managed EKS/GKE/AKS clusters. |
| 9 | **Fast RBAC Discovery** (1-SSAR admin shortcut + per-ns `SelfSubjectRulesReview`) | **P0** | Cuts large-cluster connect time dramatically. |
| 10 | **Side-by-Side Live OpenAPI v3 Field Docs + Hover Hints + 36 Dimmed YAML Templates** | **P1** | Huge authoring quality-of-life jump over bare YAML editors. |
| 11 | **In-Place Secret Editing** (raw/base64 toggle + per-key trash/undo) + **Force Finalize** | **P0** | Eliminates tedious modal round-trips and unsticks terminating resources safely. |
| 12 | **Multi-Tenant Prometheus/Mimir Support** (`X-Scope-OrgID`, path prefix, cluster label, external URL + table view) | **P1** | Works seamlessly with modern Grafana Mimir / Thanos / Grafana Cloud setups. |
| 13 | **Minimize Drawer → Dock Tab** + **Multi-Pane Splits / Multi-Window Persistence** + **64 px Collapsible Rail** | **P1** | Best-in-class desktop IDE ergonomics for power users on ultrawide or laptop screens. |
| 14 | **ACP "Ask First" AI Agent Panel + Inline YAML "Ask AI" Diff** (scoped kubeconfig, Secret redaction) | **P2** | Reuses user's existing Claude/Codex/Gemini/OpenCode/Kiro CLIs with zero lock-in and safe diff approval gates. |
| 15 | **Fake-Server CI Test Suite** (`fakekube`, `fakesshd`, `fakeoidc`) + **CycloneDX SBOM** | **P1** | Enables deterministic offline testing of edge cases (RBAC denials, expired auth, 2,000+ pod lists, tunnels) on every PR. |

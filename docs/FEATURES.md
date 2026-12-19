# Clustivo — Master Feature Specification & Roadmap

> **Product:** Clustivo — Cross-Platform Native Kubernetes Desktop IDE (Linux, macOS, Windows)
> **Tech Stack:** Pure Native Rust (Edition 2024 / `rustc 1.100.1`) + **Rune** GPU UI (`rune` / `rune-kit`) — zero Electron, zero WebView, zero Node.js
> **Architecture Posture:** Local-first, agentless, offline-ready by default, strictly layered crate DAG mirroring Broomie's engineering rigor.
> **Clean-Room Notice:** Every feature specification, UX workflow, data contract, and design pattern in this document is original to Clustivo, synthesized at the conceptual level from public OSS, commercial, and industry ecosystems. Clustivo engineers must **never** copy source code, icons, copywriting, or proprietary assets from any non-permissive or source-available project.

---

## Table of Contents

1. [Product Vision & Core Design Pillars](#1-product-vision--core-design-pillars)
2. [Explicit Anti-Patterns & Hard Non-Goals](#2-explicit-anti-patterns--hard-non-goals)
3. [Deduplicated Master Feature Catalog](#3-deduplicated-master-feature-catalog)
   - [3.1 Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles](#31-cluster-catalog-multi-cluster-cloud-wizards--network-profiles)
   - [3.2 Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette](#32-dual-navigation-shell-gui--k9s-command--hotkeys--command-palette)
   - [3.3 Virtualized 100k+ Row Tables & Property Filter DSL](#33-virtualized-100k-row-tables--property-filter-dsl)
   - [3.4 Workloads, Derived Worst-Pod Health & Node Intelligence (Allocatable / GPU / DRA)](#34-workloads-derived-worst-pod-health--node-intelligence-allocatable--gpu--dra)
   - [3.5 Core, Networking, Storage, Config/Secrets, RBAC & Dynamic CRDs](#35-core-networking-storage-configsecrets-rbac--dynamic-crds)
   - [3.6 Inspector Drawer, Minimize-to-Dock, Live YAML/Diff, SSA, OpenAPI v3 Docs & Templates](#36-inspector-drawer-minimize-to-dock-live-yamldiff-ssa-openapi-v3-docs--templates)
   - [3.7 Multi-Pod Stern-Style Streaming Logs](#37-multi-pod-stern-style-streaming-logs)
   - [3.8 Embedded Terminal, Pod Exec & Node Debug Shell](#38-embedded-terminal-pod-exec--node-debug-shell)
   - [3.9 Resilient Port-Forward Manager](#39-resilient-port-forward-manager)
   - [3.10 Control Plane Health Strip, Cluster Pulse, Metrics (Prometheus/Mimir) & Capacity Matrix](#310-control-plane-health-strip-cluster-pulse-metrics-prometheusmimir--capacity-matrix)
   - [3.11 4-Layout Resource Map, Node Topology, Pod Heatmap, Reachability Matrix & Change Timeline](#311-4-layout-resource-map-node-topology-pod-heatmap-reachability-matrix--change-timeline)
   - [3.12 Native Helm v3 Inspection, Helm CLI & GitOps (Argo CD / Flux)](#312-native-helm-v3-inspection-helm-cli--gitops-argo-cd--flux)
   - [3.13 Agentless Cluster Sanitizer (Popeye), Pod Triage, Security/Trivy, Upgrade Pre-Checks & RBAC Explorer](#313-agentless-cluster-sanitizer-popeye-pod-triage-securitytrivy-upgrade-pre-checks--rbac-explorer)
   - [3.14 Local-First FinOps & Rightsizing Estimator](#314-local-first-finops--rightsizing-estimator)
   - [3.15 Extensibility, Declarative Plugins, "Ask First" AI Agent Panel & Read-Only MCP](#315-extensibility-declarative-plugins-ask-first-ai-agent-panel--read-only-mcp)
   - [3.16 Accessibility, Themes, i18n, Export & Supply-Chain](#316-accessibility-themes-i18n-export--supply-chain)
   - [3.17 Cross-Platform Fail-Closed Auto-Updater](#317-cross-platform-fail-closed-auto-updater)
4. [Milestone Roadmap (M1 / M2 / M3)](#4-milestone-roadmap-m1--m2--m3)
   - [4.1 Milestone 1 (M1) — Foundation & Live Multi-Cluster Daily Driver](#41-milestone-1-m1--foundation--live-multi-cluster-daily-driver)
   - [4.2 Milestone 2 (M2) — Full Operational Mutations, Tunnels, Metrics & GitOps](#42-milestone-2-m2--full-operational-mutations-tunnels-metrics--gitops)
   - [4.3 Milestone 3 (M3) — Cloud Wizards, Schema Docs, Security, FinOps, AI/MCP & Packaging](#43-milestone-3-m3--cloud-wizards-schema-docs-security-finops-aimcp--packaging)

---

## 1. Product Vision & Core Design Pillars

Clustivo unifies the **visual depth and workspace ergonomics of desktop Kubernetes IDEs** (Freelens, Lens, Headlamp, K8Studio) with the **instant keyboard velocity of terminal power tools** (k9s, Stern, Popeye, `kube-capacity`, `kubectl-tree`), running as a **single native Rust + Rune binary** with hardware-accelerated rendering and minimal memory footprint.

1. **Native Speed Without Compromise:** Sub-second startup, <120 MB idle RAM, 60 fps virtualized 100k+ row tables, and GPU-accelerated topology canvases capable of rendering 1,500+ cluster objects smoothly without DOM/WebView overhead.
2. **Dual-Mode Ergonomics ("k9s inside a Desktop IDE"):** Mouse users navigate via Hotbar, collapsible sidebar/icon rail, tabs, split panes, and contextual drawers; keyboard power users press `:`, `Cmd/Ctrl+K`, `/`, `Ctrl+z`, and single-key mnemonics without touching a mouse.
3. **Agentless & Local-First Intelligence:** Deliver 85%+ of enterprise SaaS operational value (cluster sanitization, topology blast radius, NetworkPolicy reachability, change timelines, capacity bin-packing, Helm v3 decoding, RBAC graphs, API deprecation checks) purely from standard read-only Kubernetes API calls.
4. **Simultaneous Multi-Cluster By Design:** Treat multi-cluster connections as first-class fault-isolated sessions—supporting both dedicated cluster tabs and Aptakube-style merged live tables across clusters and namespaces.
5. **Safe-by-Default Operations:** Read-only `kubeconfig` ingestion, per-cluster Production Read-Only locks, diff-on-save + `--dry-run=All` Server-Side Apply, OS keychain credential hygiene, and mandatory human approval for every mutation.

---

## 2. Explicit Anti-Patterns & Hard Non-Goals

These constraints are enforced at architecture review and CI levels across every milestone:

| Anti-Pattern | Clustivo Guarantee |
| :--- | :--- |
| **Mandatory Login / Cloud Accounts / License Servers** | **Forbidden.** Air-gapped offline execution is the baseline default—zero accounts, zero activation calls, zero node-count caps. |
| **Telemetry / Analytics / Phone-Home** | **Forbidden.** Clustivo makes zero outbound network calls except to user-configured Kubernetes APIs, user-configured proxies/tunnels, and explicitly triggered user actions (e.g., optional Helm repo fetch or user-invoked BYOK AI). |
| **Required In-Cluster Agents or Proprietary CRDs** | **Forbidden.** Core features must work against any stock CNCF-conformant cluster using standard K8s RBAC. Optional read-only views activate automatically only when *existing* cluster components (Prometheus, Metrics Server, OpenCost, Argo CD, Flux, Trivy Operator, OLM, KubeVirt) are detected. |
| **Blind or Autonomous Mutations** | **Forbidden.** Never silently overwrite live resources or auto-apply AI/rightsizing suggestions. Every write presents either a confirmation modal (typing resource name in Production-tagged clusters), a diff preview (`--dry-run=All`), or an explicit `Approve` / `Deny` gate. |
| **Mutating User `kubeconfig` Files** | **Forbidden.** `~/.kube/config` and `$KUBECONFIG` files are watched read-only. Custom aliases, folder organization, color tags, Read-Only locks, and proxy/SSH profiles live exclusively in Clustivo's local SQLite/TOML store. |
| **Plaintext Secrets on Disk or in Logs** | **Forbidden.** Passwords, proxy/SSH secrets, external Prometheus tokens, and BYOK AI keys live strictly in the OS Keychain (`KeychainBackend`) and are wrapped in `secrecy::SecretString` / `zeroize` in memory. |
| **Electron / WebView / Heavy Runtime Bloat** | **Forbidden.** Pure native Rust + Rune (`wgpu` / native Metal / D3D12 / Vulkan) with zero embedded Chromium, WebKitGTK, or Node.js runtime. |
| **Full Code Editor or Infra Provisioning Scope Creep** | **Out of Scope.** Clustivo focuses on cluster inspection, live debugging, safe manifest authoring/diffing, and day-2 ops. Full Git repo editing delegates to the user's editor ("Open in Editor"); cluster lifecycle provisioning stays with Terraform/Cluster API/cloud CLIs. |

---

## 3. Deduplicated Master Feature Catalog

**Legend:**
- **Milestone:** `M1` (Core Daily Driver) · `M2` (Full Ops, Tunnels, Metrics & GitOps) · `M3` (Cloud Wizards, Schema Docs, Security, FinOps, AI/MCP & Packaging)
- **Priority:** `P0` (Essential) · `P1` (High-Value Differentiator) · `P2` (Power / Advanced)

### 3.1 Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-01.1` | **Multi-File Kubeconfig Discovery & Live Watch** | M1 | P0 | Discover `~/.kube/config` and `$KUBECONFIG` (OS-aware `:` Unix / `;` Windows splitting) plus user-added kubeconfig folders. Live watch via `notify` without restart; never mutates source files. |
| `F-01.2` | **Catalog Folders, Tags & Auth Security Badges** | M1 | P0 | Organize contexts into nested folders with custom display names, colors, icons, and environment badges (`Dev`, `Staging`, `Prod`). Display explicit badges for **`Exec plugin: <binary>`**, **`TLS not verified`** (`insecure-skip-tls-verify`), and **`Read-Only`**. |
| `F-01.3` | **Fault-Isolated Simultaneous Multi-Cluster Pool** | M1 | P0 | Connect multiple clusters concurrently via independent async sessions. An unreachable, throttled, or auth-expired cluster never stalls or blocks other connected clusters. |
| `F-01.4` | **Simultaneous Multi-Cluster & Multi-Namespace Merged Tables** | M1 | P0 | Check multiple connected clusters and/or namespaces to merge Pods, Deployments, Services, or Events into one live, sortable, virtualized table with color-coded Cluster and Namespace chips. |
| `F-01.5` | **Cluster Hotbar (Pinned Rail)** | M1 | P0 | Left-edge pinned rail for 1-click switching between favorite clusters/namespaces/views; Shift-click opens in a split pane; right-click menu exposes Connect/Disconnect, Read-Only toggle, Settings, and Unpin. |
| `F-01.6` | **Instant Context/Namespace Switcher + Previous Toggle (`-`)** | M1 | P0 | Fuzzy context & namespace switcher (`:ctx`, `:ns`, toolbar combobox) plus 1-key toggle back to previous context or namespace (`kubectx -` / `kubens -` muscle memory). |
| `F-01.7` | **Per-Cluster Read-Only Mode & Prod Confirmation Guardrails** | M1 | P0 | Global `--readonly` flag and per-cluster Read-Only lock stripping all mutating actions. Production-tagged clusters show an unmistakable top accent bar and require typing the target resource name for destructive deletes/drains. |
| `F-01.8` | **Exec-Plugin Auth, Cert Resilience & SSO Re-Auth Flow** | M1/M2 | P0 | Supports `client.authentication.k8s.io/v1` + `v1beta1` exec plugins (EKS, GKE, AKS, OIDC, Teleport), client certs (PKCS#1, PKCS#8, SEC1 ECDSA, CRLF PEMs, clear prompt on encrypted keys), and corporate MITM CAs (`SSL_CERT_FILE`/`SSL_CERT_DIR`, per-cluster CA override, `rustls-platform-verifier` for external HTTPS). On 401/exec failure, stops retry-hammering, transitions cluster to **`Sign-in needed`** quoting stderr, and offers 1-click **Sign in again** (M1). Parses interactive device-code / browser SSO prompts with copyable code + "Open sign-in page" button and 15-minute wait window (M2). Spawns Windows exec plugins with `CREATE_NO_WINDOW`. |
| `F-01.9` | **Reusable Proxy & SSH Bastion / Coder Network Profiles** | M2 | P0 | Manage named **HTTP, HTTPS, SOCKS5** proxies (optional username + keychain password) and **SSH Bastion / Jump Host / Coder Workspace** tunnels via OpenSSH (`>= 8.5`). Auto-populate a `Choose a host` picker from `~/.ssh/config` and VS Code Remote-SSH / Coder history. Honor `NO_PROXY`. Route API, logs, exec, port-forwards, Helm, terminals, and metrics consistently through the cluster's assigned profile, with interactive passphrase/MFA/host-key prompts and auto-reconnect. |
| `F-01.10` | **Guided Cloud Import Wizards (AWS EKS, Azure AKS, GCP GKE)** | M3 | P1 | Step-by-step discovery & import using local CLIs (`aws` IAM Identity Center SSO across regions, `az` subscriptions + `kubelogin`/local cert AKS, `gcloud` configurations + `gke-gcloud-auth-plugin` account-pinned `--force <account>` with 1-click plugin install prompt). Zero cloud credentials stored inside Clustivo. |
| `F-01.11` | **Multi-Cluster Fleet Overview Dashboard** | M2 | P1 | Grid of health summary cards across all cataloged/connected clusters showing K8s version, node/pod readiness, control plane status, Popeye score, and active warnings. |
| `F-01.12` | **Client-Side API Rate-Limit (QPS/Burst), Idle Pause & Concurrency Caps** | M1 | P1 | Configurable per-cluster QPS/burst limits, max **16** concurrent namespace-scoped listings (when cluster-wide list is forbidden), automatic pause of background polling/drawing on minimized windows or hidden tabs, and graceful quit watchdog timeout. |
| `F-01.13` | **Application Projects (Cross-Namespace / Multi-Cluster Grouping)** | M2 | P1 | Logical grouping of native Kubernetes resources across namespaces and clusters into application-centric Projects (Headlamp / KubeSphere Workspace pattern) without requiring proprietary CRDs. |
| `F-01.14` | **Local Dev Cluster Detection Badges** | M2 | P2 | Automatically recognize and badge local development clusters (`k3d`, `kind`, `minikube`, `OrbStack`, `Colima`, `Docker Desktop`, `vCluster`) in Catalog and Hotbar views. |

---

### 3.2 Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-02.1` | **Unified 3-Pane IDE Shell + 64 px Collapsible Icon Rail** | M1 | P0 | `SplitView` shell with Hotbar rail, resizable Sidebar (`200–360 px`, double-click reset, collapses to `64 px` icon rail via `Cmd/Ctrl+B` with keyboard-navigable flyouts, open-tab dot indicators on active kinds, clean distro-stripped cluster version badge with full version on hover), single unified `Toolbar`, Tabbed/Split workspace (up to 3 side-by-side panes persisted via `DockLayout`), resizable Bottom Dock, and contextual Right Inspector Drawer. |
| `F-02.2` | **k9s-Style Command Mode (`:`) & Custom Aliases** | M1 | P0 | Pressing `:` opens an instant resource/view jumper accepting standard short names (`:po`, `:dp`, `:sts`, `:ds`, `:svc`, `:ing`, `:gw`, `:cm`, `:sec`, `:no`, `:ns`, `:ctx`, `:ev`, `:helm`, `:xray`, `:topo`, `:pulse`, `:popeye`, `:cap`, `:pf`, `:rbac`, `:reach`, `:timeline`, `:all`) plus user-defined global/per-cluster shortcuts in `aliases.toml`. |
| `F-02.3` | **Global Fuzzy Command Palette (`Cmd/Ctrl+K`)** | M1 | P0 | `nucleo-matcher`-powered floating palette searching clusters, namespaces, resource kinds, open tabs, live resources in cache, and executable actions, displaying per-kind icons, cluster status dots, and keycaps. |
| `F-02.4` | **Vim/k9s Hotkeys, Custom Keymaps & Live Cheat Sheet (`?`)** | M1 | P0 | Single-key mnemonics (`j`/`k` navigate, `Enter`/`d` inspect, `y` YAML, `e` edit, `l` logs, `p` previous logs, `s` shell, `x` decode secret, `f` port-forward, `Ctrl+d` delete, `Ctrl+k` force delete, `Ctrl+z` Error Zoom, `/` filter, `?` cheat sheet). Strictly suppressed when `tx.text_focused()` is true. User-remappable via `keymaps.toml` and `ShortcutRecorder`. |
| `F-02.5` | **Developer & Operator Persona Presets** | M2 | P1 | Quick sidebar preset toggle (*Developer*: Overview, Topology, Workloads, Routes/Services, Logs, Port-Forwards, Helm, GitOps vs. *Operator*: Overview, Nodes, Storage, Networking, RBAC, Security, Sanitizer, CRDs, Upgrade Readiness) without hiding any view from command mode. |
| `F-02.6` | **Independent Per-Cluster Workspace State & Multi-Window** | M1/M2 | P1 | Persist active namespace, filters, open tabs, split layout, and drawer state per cluster (M1); drag tabs out into secondary OS windows (M2). |
| `F-02.7` | **System Tray Quick-Switcher Overlay (`OverlayHandle`) & macOS Dock Reopen** | M2 | P1 | Optional minimize-to-tray with a pre-warmed `OverlayHandle` quick-switcher displaying cluster health and active port-forwards, plus macOS Dock reopen (`App::on_reopen`) and graceful async quit cleanup. |

---

### 3.3 Virtualized 100k+ Row Tables & Property Filter DSL

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-03.1` | **High-Throughput Virtualized Informer Tables** | M1 | P0 | `rune_kit::Table` backed by live `DynamicObject` informer snapshots supporting 100k+ rows at 60 fps. Chunked initial load (2,000-row batches), delta-only reconnect updates, thin list projections (full spec fetched on inspect), order-stable row updates on Pod replacement, and ticking sub-minute `Age` (`12s`, `45s`). |
| `F-03.2` | **Column-Aware Property Filter DSL** | M1 | P0 | Unified filter bar (`/`) parsing tokenized `AND` / `OR` expressions across **all columns including hidden ones**: exact (`status = Running`), contains (`node : worker-1`), negated (`ip !: 10.244`, `!/health`), regex (`/err\|warn/`), numeric (`restarts > 0`), duration (`age < 1h`), and server-side label selectors (`-l app=api`). Auto-suggests column names and live distinct column values. |
| `F-03.3` | **Smart Name-Cell Hidden-Match Chips** | M1 | P1 | When a filter matches a hidden column or label, display compact match chips beside the resource Name **without truncating the Name**, collapsing excess chips into `+N` with a hover tooltip as column width shrinks. |
| `F-03.4` | **Error Zoom Toggle (`Ctrl+z`)** | M1 | P0 | Single hotkey / toolbar pill filtering any resource table down to non-Ready, Pending, Degraded, Warning, Failed, or high-restart items. |
| `F-03.5` | **Column Resize, Auto-Fit, Sorting & Custom Label Columns** | M1/M2 | P1 | Persistent drag & keyboard column widths, double-click/Enter border to auto-fit visible content, multi-column sorting (M1). Promote arbitrary labels/annotations (e.g., `team`, `app.kubernetes.io/version`) into sortable columns persisted per GVK (M2). |
| `F-03.6` | **Exhaustive "All Resources" Sweep (`:all` / `ketall`)** | M1 | P1 | Dynamically list every discovered API resource (core + CRDs) across namespaces with type-exclusion chips, label selectors, and a time-window filter ("created/updated in last 15m / 1h / 24h"). |
| `F-03.7` | **Ad-Hoc RFC 9535 JSONPath Query & Export Bar** | M3 | P2 | Evaluate RFC 9535 JSONPath expressions (`jsonpath-rust`) live across cached `DynamicObject` tables, preview extracted values as columns, and export matching rows as JSON/CSV. |

---

### 3.4 Workloads, Derived Worst-Pod Health & Node Intelligence (Allocatable / GPU / DRA)

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-04.1` | **Full Core Workload Coverage** | M1 | P0 | Nodes, Namespaces, Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, ReplicationControllers, HorizontalPodAutoscalers, PodDisruptionBudgets, PriorityClasses, LimitRanges, ResourceQuotas. |
| `F-04.2` | **Derived Worst-Pod Workload Status + Hover Breakdown Card** | M1 | P0 | Parent workloads (Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs) compute and display their **most severe child Pod state** (e.g., `CrashLoopBackOff (2) +1`, `OOMKilled (1)`, `ImagePullBackOff (3)`). Hovering opens a `HoverCard` listing child pod states, restart totals, and last termination/eviction reasons. |
| `F-04.3` | **1-Click Workload & Pod Lifecycle Actions** | M1/M2 | P0 | **M1:** Scale replicas, Rollout Restart, Delete (with confirm), Force Delete (`gracePeriodSeconds=0`), **Force Finalize** (strip stuck `metadata.finalizers`), Logs, Previous Logs, Exec Shell, Attach, Port-Forward. **M2:** Rollout Pause/Resume, Rollout Rollback (with revision diff), Trigger CronJob Now, CronJob/Job Suspend & Resume, Pod Evict (PDB-respecting). |
| `F-04.4` | **Node Allocatable Bars, Conditions, Disk & GPU Metrics** | M1/M2 | P0 | Node status displays `Ready`/`NotReady`/`Unknown` + active conditions (`MemoryPressure`, `DiskPressure`, `PIDPressure`) + `SchedulingDisabled` with hover condition card. CPU & Memory bars render against **allocatable** (amber ≥80%, red ≥95%) (M1). Root-filesystem Disk usage polled via kubelet `nodes/proxy/stats/summary` (gracefully noting missing RBAC) and per-Pod GPU utilization (`dcgm-exporter` in Prometheus with allocated-GPU fallback) (M2). |
| `F-04.5` | **Virtual Node Pool Grouping** | M1 | P1 | Automatically group Nodes by cloud/autoscaler labels (`eks.amazonaws.com/nodegroup`, `karpenter.sh/nodepool`, `cloud.google.com/gke-nodepool`, `agentpool`, capacity type spot/on-demand, arch, zone) with aggregated CPU/Mem/Pod utilization and kubelet version skew badges. |
| `F-04.6` | **Node Operations (Cordon, Uncordon, Drain, Taints/Labels)** | M2 | P0 | Safe Drain dialog with configurable grace period, `--ignore-daemonsets`, `--delete-emptydir-data`, PDB check preview, and live eviction progress; inline taint/label editor. |
| `F-04.7` | **Dynamic Resource Allocation (DRA) & Accelerators** | M1/M2 | P1 | First-class sidebar section for Kubernetes DRA (`ResourceClaims`, `ResourceClaimTemplates`, `DeviceClasses`, `ResourceSlices` showing driver, node, pool, attributes/capacity) and GPU/TPU inventory (`nvidia.com/gpu`, `amd.com/gpu`, `google.com/tpu`). |

---

### 3.5 Core, Networking, Storage, Config/Secrets, RBAC & Dynamic CRDs

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-05.1` | **Core Networking & Gateway API First-Class Views** | M1 | P0 | Services (highlighting **0 ready endpoints** or unmatched selectors), Endpoints, EndpointSlices, Ingresses, IngressClasses (with "Set Default" action in M2), NetworkPolicies, plus **Gateway API** (`GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TCPRoute`, `TLSRoute`, `ReferenceGrant`) promoted directly under Networking when present. |
| `F-05.2` | **Storage & Safe PVC Resize** | M1/M2 | P0 | PersistentVolumes, PersistentVolumeClaims (bound status, reclaim policy, access modes, mounted-by Pods), StorageClasses, VolumeSnapshots (M1). **Safe PVC Resize Dialog** displaying current capacity, requested size, `StorageClass.allowVolumeExpansion` check, and explicit explanation if expansion is unsupported or PVC is unbound (M2). |
| `F-05.3` | **In-Place Secret Decode, Reveal & Edit** | M1/M2 | P0 | Masked by default with `x` shortcut / per-key eye reveal, copy with auto-clear clipboard timer (M1). **In-place Secret Editor** toggling seamlessly between UTF-8 raw text and Base64 (binary-safe), plus per-key trash icon with instant undo before save and diff preview (M2). |
| `F-05.4` | **TLS Certificate Expiry Inspector & "Used By" Reverse Refs** | M1/M2 | P1 | Reverse "Used By" list on ConfigMaps, Secrets, PVCs, and ServiceAccounts with orphan badges (M1). X.509 PEM parsing inside `kubernetes.io/tls` Secrets and `cert-manager` CRDs flagging expired or expiring-soon (<30d) certs (M2). |
| `F-05.5` | **Aggregated Dynamic CRD Browser (`domain › api-group › Kind`)** | M1 | P0 | Uses K8s Aggregated Discovery (`Discovery::run_aggregated`, legacy fallback) to organize all CRDs hierarchically with live item count badges, rendering CRD-defined `additionalPrinterColumns` natively in tables. |
| `F-05.6` | **Ecosystem Operator Micro-Views (Auto-Activated)** | M3 | P2 | Automatically activate tailored status columns & quick actions when CRDs exist for **cert-manager**, **KEDA**, **Karpenter**, **CloudNativePG (CNPG)**, **External Secrets Operator (ESO)**, **KubeVirt** (VM start/stop/restart), **OLM (`ClusterServiceVersion`)**, and **Prometheus Operator**. |
| `F-05.7` | **Opt-In Container & Mounted PVC File Browser** | M3 | P2 | Browse directory trees and download files from running containers or mounted PersistentVolumeClaims via `exec` (`ls`/`tar`) when RBAC permits. |
| `F-05.8` | **Admission Webhooks & ValidatingAdmissionPolicy Inspector** | M2 | P1 | Dedicated inspector for `MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`, and `ValidatingAdmissionPolicy`, flagging `failurePolicy: Fail` webhooks backed by missing or 0-ready-endpoint Services that risk bricking cluster-wide API writes. |

---

### 3.6 Inspector Drawer, Minimize-to-Dock, Live YAML/Diff, SSA, OpenAPI v3 Docs & Templates

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-06.1` | **Contextual Slide-Out Inspector Drawer** | M1 | P0 | Opens over resource tables without losing scroll/filter context. Click-outside closes cleanly (switching rows updates content; guarded when unsaved edits exist). Features collapsible section cards (remembered per GVK), internal clickable links (Owner, Node, Namespace, SA, ConfigMap/Secret/PVC, Service) with **Back navigation**, full text selection, and **hover-to-copy on every field, chip, and summary row**. |
| `F-06.2` | **Minimize Drawer → Bottom Dock Tab** | M1 | P1 | 1-click button moves the active live Inspector Drawer into a bottom dock tab so the resource table stays completely unobstructed, with an **Open as drawer** button to restore. |
| `F-06.3` | **Live YAML Viewer & Editor + `managedFields` Strip** | M1 | P0 | `rune_kit::CodeEditor` with YAML syntax highlighting (`rune-kit/syntax`), line numbers, search/replace, fold/format, toggle to strip noisy `metadata.managedFields` / `status` / `last-applied-configuration`, debounced validation (>50k chars), and clickable cross-resource jump links. |
| `F-06.4` | **Diff-on-Save, 3-Way Conflict Merge, Dry-Run & Server-Side Apply** | M1 | P0 | Every edit shows a `rune_kit::diff::DiffView` (unified & split modes) comparing base vs. edited YAML, validates via **`PatchParams::apply("clustivo").dry_run()` (`dryRun=All`)**, and applies via **Server-Side Apply** (`force` only on explicit user conflict resolution). On concurrent `resourceVersion` conflict, opens a 3-way merge diff. |
| `F-06.5` | **Cross-Cluster / Cross-Namespace Resource Drift Diff** | M1 | P1 | Pick any two live resources (e.g., `staging/api` vs `prod/api`) to launch a semantic YAML `DiffView` with volatile metadata (`uid`, `resourceVersion`, `managedFields`, `creationTimestamp`) stripped by default. |
| `F-06.6` | **Local SQLite Write-Audit Trail** | M2 | P1 | Persists every mutating action executed by Clustivo (Apply, Delete, Scale, Restart, Cordon, Drain, Force Finalize, Helm Upgrade/Rollback) with timestamp, cluster, target GVK/name, and **before/after YAML diff** for personal accountability and quick revert. |
| `F-06.7` | **Live `/openapi/v3` Side-by-Side Field Docs & Autocomplete** | M3 | P1 | Fetches and caches cluster-served `/openapi/v3` (with `/openapi/v2` fallback) per cluster version + CRD revision. Powers searchable side-by-side field docs beside the YAML editor, inline hover descriptions, enum/key autocomplete, and deprecated-field warnings. |
| `F-06.8` | **36 Built-In YAML Templates (Cluster-Aware Dimming)** | M3 | P1 | Dock `+` launcher offering blank YAML and 36 production-ready templates across 6 groups (Workloads, Networking, Config/Secrets, Storage, RBAC, Policies/Quotas), automatically dimming templates whose GVK is not served by the connected cluster. |
| `F-06.9` | **Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff** | M3 | P2 | Guided structured forms synchronized with YAML for common workloads/services/ingresses, plus opening a local YAML, Kustomize overlay, or Helm chart (`helm template` + custom `values.yaml`) folder to preview rendered manifests and diff against live clusters. |
| `F-06.10` | **Multi-Document Dependency-Ordered Apply & Clean GitOps `Neat` YAML Save (`Ctrl+s`)** | M2 | P1 | Sort multi-document `---` YAML manifests into dependency tiers (Namespaces/CRDs → ConfigMaps/Secrets/RBAC → Workloads/Services) before SSA dry-run/apply, plus `Ctrl+s` sanitized GitOps-ready `Neat` YAML export (stripping `status`, `uid`, `resourceVersion`, `generation`, `creationTimestamp`, `managedFields`, and ephemeral `clusterIP`) via native file dialog. |

---

### 3.7 Multi-Pod Stern-Style Streaming Logs

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-07.1` | **Multi-Pod / Multi-Container Aggregated Streaming** | M1 | P0 | Stream logs from a single container, all containers in a Pod, init containers, or dynamically across a Deployment/StatefulSet/DaemonSet/Job/label selector/multi-namespace/multi-cluster scope (capped at **20 concurrent container streams** showing `X of Y`). Auto-attaches newly spawned Pods during rollouts and marks deleted Pods as dimmed `[terminated]`. |
| `F-07.2` | **Deterministic Color Coding, ANSI SGR & JSON Log Inspection** | M1 | P0 | Distinct deterministic badge colors per Pod/Container, full ANSI SGR color rendering (`anstyle-parse`), automatic JSON log detection with `ERROR`/`WARN`/`INFO` severity pills and click-to-inspect pretty-printed JSON drawer. |
| `F-07.3` | **High-Speed Search, Include/Exclude Regex & Power Controls** | M1 | P0 | Bounded ring buffer (up to 100k lines / 64 MiB per tab) with 60 ms UI batching, `FindBar` SIMD literal/regex/fuzzy search, **Include & Exclude regex filters** (e.g., exclude `/healthz`), Previous terminated container (`p`), relative `since` (`5m`, `1h`, `24h`), tail count, timestamps toggle, wrap toggle, autoscroll lock (`stick_bottom: true`), **Copy Raw Log Lines Only** (strips pod/timestamp prefixes), graceful inline banners on partial RBAC/stream errors, and Save/Export to file. |
| `F-07.4` | **External Tracing & Log Platform Deep Links** | M3 | P2 | Configurable URL templates linking any Pod/Workload/Namespace and active time range directly into Jaeger, Grafana/Loki, Kibana/Elasticsearch, or Datadog. |

---

### 3.8 Embedded Terminal, Pod Exec & Node Debug Shell

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-08.1` | **Unified Native VT100/xterm Grid (`alacritty_terminal` in Rune)** | M1 | P0 | GPU-rendered monospace terminal grid supporting 256-color/truecolor, alternate screen (`vim`, `less`, `htop`), selection/copy/bracketed paste, scrollback, URL click, and damage-tracked redraws inside bottom dock or full tabs. |
| `F-08.2` | **Interactive Pod Shell (`exec`) & `attach`** | M1 | P0 | Direct `kube` WebSocket `exec`/`attach` bridged into the terminal grid (zero local `kubectl` binary required). Auto-detects container shell (`bash` → `sh` → `ash`), container switcher, live TTY resize. |
| `F-08.3` | **Context-Scoped Local Shell (`portable-pty`)** | M1 | P0 | Named persistent local shell tabs (`Terminal`, `Terminal 2`, …) spawning user's OS shell with an **isolated temporary kubeconfig** locked to the active cluster/namespace (never mutating `~/.kube/config`), hydrated macOS login `PATH`, Windows ConPTY early-output buffering & clean child-exit handling, and per-cluster custom env vars (secret vars keychain-backed, never leaked to AI). |
| `F-08.4` | **1-Click Ephemeral Node Shell & Distroless Debug Container** | M1/M2 | P1 | Spawn a configurable privileged Node debug pod (`hostPID`, `hostNetwork`, host rootfs mount, labeled `app.kubernetes.io/managed-by=clustivo`) with automatic cleanup on tab close (M1); attach `ephemeralContainers` (`kubectl debug` equivalent) to distroless pods (M2). |
| `F-08.5` | **Per-Cluster Managed `kubectl` / `helm` Version Compatibility** | M2 | P2 | Detect version skew between local `kubectl`/`helm` and cluster API version, with optional per-cluster binary path override (never auto-downloading binaries silently in air-gapped environments). |

---

### 3.9 Resilient Port-Forward Manager

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-09.1` | **Unified Port-Forward Manager (`:pf`)** | M1 | P0 | Dedicated view & bottom status chip tracking all active forwards across clusters/namespaces. Create forwards from any Pod or Service row/drawer with chosen or ephemeral local port (`127.0.0.1` / `[::1]`), 1-click **Open in Browser**, Copy URL, Stop/Restart, and live connection counter. |
| `F-09.2` | **Service Resolution & Auto-Reconnecting Forwards** | M1 | P0 | Forwarding a Service resolves `EndpointSlice` → ready Pod targetPort automatically; when a backing Pod restarts or rolls, Clustivo transparently re-resolves and rebinds without dropping the user's local port or friendly alias (`http://<name>.localhost:<port>`). |
| `F-09.3` | **Built-In HTTP Latency/RPS Burst Benchmark (`Ctrl+b`)** | M3 | P2 | Lightweight pure-Rust `hey`-style burst test against any active port-forward displaying RPS, status distribution, and p50/p95/p99 latency histograms. |

---

### 3.10 Control Plane Health Strip, Cluster Pulse, Metrics (Prometheus/Mimir) & Capacity Matrix

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-10.1` | **Control Plane Health Strip** | M1 | P0 | Pinned strip at the top of Cluster Overview displaying API server version/endpoint, `/livez` + `/readyz` (naming every failing probe), plus **etcd, scheduler, controller manager, DNS, and kube-proxy**—explicitly distinguishing `healthy`, `degraded`, `unhealthy`, and **`not visible`** (managed cloud control planes or RBAC-restricted clusters are never falsely marked red). |
| `F-10.2` | **Triage-First Cluster Pulse (`:pulse`) & Partial-RBAC Tiles** | M1 | P0 | Overview dashboard built for incident triage: capacity donuts (CPU/Mem/Pods vs allocatable), health ratios, *Workloads with Problems* jump-list (failing first, then pending), recent Warning events, and active counts (`NotReady Nodes`, `CrashLoop`, `OOMKilled`, `Pending PVCs`). Every tile degrades independently on RBAC denial. |
| `F-10.3` | **Unified Resource Capacity Matrix (`:cap` / `kube-capacity`)** | M1 | P0 | Single expandable tree-table (`Cluster → Node Pools → Nodes → Pods → Containers`) showing CPU & Memory **Requests, Limits, Actual Usage, % of Allocatable, and Available Headroom**, paired with stacked **Node Bin-Packing Bars** and CSV/JSON export. |
| `F-10.4` | **Graceful Metrics Fallback Chain & Multi-Tenant Prometheus/Mimir** | M1/M2 | P0 | **M1:** Live `metrics.k8s.io/v1beta1` (`PodMetrics`/`NodeMetrics`) polling + inline sparklines + Requests/Limits fallback. **M2:** Auto-discovered in-cluster Prometheus via **K8s API Service Proxy** (`kube::Client`, zero extra auth/port-forward), plus configurable scheme, path prefix, **Multi-Tenant `X-Scope-OrgID`**, **Cluster label filter**, and external URL (Grafana Mimir, Thanos, VictoriaMetrics) with keychain Basic/Bearer/mTLS auth. |
| `F-10.5` | **Golden Signals Diagnostics, PSI Contention & Accessible Chart Tables** | M2 | P1 | Interactive `LineChart`/`BarChart` with crosshair readouts, LRU 16-object history cache, **Accessible Table View toggle** behind every chart, distinct **query-error vs. empty-samples** diagnostics, **CPU CFS Throttling %**, **Pressure Stall Information (PSI CPU/Mem/IO)**, **OOMKill Memory Wall correlation**, kubelet **PVC byte/inode usage**, and active Prometheus/Alertmanager firing alerts view. |
| `F-10.6` | **Live Events Viewer (`:ev`) & Event Burst Histogram** | M2 | P0 | Dedicated filterable cluster/namespace Events viewer with Warnings-only toggle, event burst histogram, and inline object Events feed inside every Inspector Drawer. |
| `F-10.7` | **Interactive PromQL Metrics Explorer & Saved Snippets (`promql.toml`)** | M2 | P1 | Ad-hoc instant and range PromQL query workbench routed over K8s API Service Proxy or external Prometheus/Mimir, paired with user-editable saved query snippets in `promql.toml`. |
| `F-10.8` | **Synchronized Time-Cursor Correlation** | M3 | P1 | Scrubbing or hovering a timestamp synchronizes the cursor across Metrics Charts, Change/Event Timeline, and Logs panes for instant incident correlation. |

---

### 3.11 4-Layout Resource Map, Node Topology, Pod Heatmap, Reachability Matrix & Change Timeline

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-11.1` | **GPU-Accelerated 4-Layout Resource Map (`:topo`)** | M1 | P1 | Interactive `rune_kit::zoom_pan::Canvas` + `rune::canvas_with` map supporting 4 layouts: (1) **`Architecture`** (default: Cluster services top → per-namespace cards w/ Entry/Workloads/Config&Storage → platform namespaces bottom), (2) **`Lanes`** (horizontal swimlanes across namespace columns), (3) **`Grouped`** (namespace frames, `app.kubernetes.io/part-of` / Helm release / owner boxes with circular pod-readiness rings and quick scale stepper, Pod rows, and **outermost Argo CD `Application`/`ApplicationSet` boxes**), (4) **`Force`** (warm-started force layout auto-falling back to `Architecture` >400 nodes). |
| `F-11.2` | **Smart Topology Semantics, Blast Radius & Scale Safeguards** | M1 | P1 | Auto-detects platform namespaces (including Ingress/GatewayClass controller namespaces); **Kind Bridging** links through hidden intermediate kinds (e.g., hiding ReplicaSets bridges Deployment → Pod); full edges (ownerRefs, selectors, Ingress/Gateway, Service→Pod, ConfigMap/Secret/PVC, SA→RBAC, NetworkPolicy/Cilium, HPA, StorageClass); **Blast Radius Highlighting** dims unrelated nodes; selection halo (reduced-motion aware) + double-click/`Enter` opens node in new tab; pre-counts namespaces before loading (>1,500 resources prompts namespace scoping or "Hide Pods & ReplicaSets"). |
| `F-11.3` | **1/2-Hop Object Ego Map & Interactive XRay Tree (`:xray`)** | M1 | P0 | Embedded **1-hop / 2-hop Object Map tab** inside every Inspector Drawer with inline node selection action bar; plus fast expandable **`ownerReferences` + refs XRay Tree** (`Tree` / nested `Table`) with inline condition badges. |
| `F-11.4` | **Map Export (PNG / PDF)** | M2 | P1 | Export Whole Map (100% bounds honoring active filters) or Current Viewport as crisp PNG or PDF. |
| `F-11.5` | **Node Topology View (`Nodes › Topology`)** | M2 | P1 | Hierarchical architecture grid: `Cluster → dashed Region → dashed Zone → Node cards`, each displaying health, roles, taints, conditions, CPU & Memory donuts vs. allocatable, and Pod status micro-squares. |
| `F-11.6` | **High-Density Pod/Node Tile Heatmap** | M2 | P1 | GPU-rendered tile grid grouping thousands of Pods by Node, Namespace, AZ, or custom Label and coloring tiles by Health Status, CPU %, Memory %, or Restart Count with instant drawer click-through. |
| `F-11.7` | **Network › Reachability Matrix (Zero-Agent)** | M2 | P1 | Pure-Rust static evaluator of Kubernetes `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` displaying an interactive source × destination workload reachability matrix—including **allowed/denied ports and L7 HTTP rules** with zero in-cluster agents. |
| `F-11.8` | **Reconstructed Change & Event Timeline (`:timeline`)** | M2 | P1 | Agent-free chronological timeline correlating **ReplicaSet / ControllerRevision diffs** (image tag, env var, resource limit changes), **Helm release revisions**, **Argo CD / Flux syncs**, pod restart spikes, and `events.k8s.io/v1` with collision-compacted badges—persisted locally in SQLite to survive K8s's 1-hour Event TTL. |
| `F-11.9` | **Local SQLite Config Snapshot Time-Machine (Point-in-Time Diff)** | M3 | P2 | Periodically capture sanitized resource snapshots in local SQLite while connected so operators can scrub back in time and diff cluster configuration before vs. after an incident. |
| `F-11.10` | **Live Traffic Flow Overlay (Hubble / Istio) & Kubeshark Companion** | M3 | P2 | Read-only overlay of *existing* Cilium Hubble / Istio RPS, error rate, and p95 latency onto topology edges, plus optional on-demand external `kubeshark tap` launcher for L4/L7 decrypted PCAP inspection when installed locally. |

---

### 3.12 Native Helm v3 Inspection, Helm CLI & GitOps (Argo CD / Flux)

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-12.1` | **Zero-CLI Native Helm v3 Release Inspector (`:helm`)** | M1 | P0 | Watches `sh.helm.release.v1.*` Secrets (falling back to 60s poll if watch forbidden; also supports ConfigMap driver). Pure-Rust decoder (base64 + base64 + gzip with 64 MiB zip-bomb cap + JSON) displays releases, status, revisions, user values, computed values, rendered manifests, hooks, release notes, and **instant `DiffView` between any two revisions**. |
| `F-12.2` | **Helm CLI Lifecycle Actions & Repo Browser** | M2 | P1 | Browse Helm & OCI repos with safe Markdown README rendering (`rune-kit/markdown`), install/upgrade with `--dry-run=server` manifest diff preview, 1-click rollback, and uninstall (with `--keep-history` toggle) invoking local `helm` explicitly scoped to `--kubeconfig`/`--kube-context`/`--namespace`. |
| `F-12.3` | **Argo CD Native CRD Views** | M2 | P1 | Auto-enabled when `argoproj.io` CRDs exist. Lists `Applications`, `ApplicationSets`, and `AppProjects` with Sync/Health badges, resource tree, sync windows, operation history, Refresh/Hard Refresh, Sync dialog (Prune, Dry-run, Apply-only, Force, revision selector), Terminate, and Rollback—using standard K8s RBAC. |
| `F-12.4` | **Flux CD Native CRD Views & Multi-Cluster GitOps Matrix** | M2 | P1 | Auto-enabled when `toolkit.fluxcd.io` CRDs exist (`GitRepository`, `OCIRepository`, `HelmRepository`, `Kustomization`, `HelmRelease`). Native annotation-based Reconcile & Suspend/Resume, GitOps pipeline lineage map, and Fleet-style Apps × Clusters sync matrix. |
| `F-12.5` | **Dynamic Helm Form UI from `values.schema.json`** | M3 | P2 | Automatically generate validated configuration forms when a Helm chart includes `values.schema.json`, synchronized live with values YAML. |

---

### 3.13 Agentless Cluster Sanitizer (Popeye), Pod Triage, Security/Trivy, Upgrade Pre-Checks & RBAC Explorer

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-13.1` | **Pure-Rust Cluster Sanitizer (`:popeye`)** | M1 | P0 | Agentless read-only linter running over cached `ClusterSnapshot` producing a **0–100% weighted health score** and categorized `CLV-xxx` findings (missing requests/limits/probes, `:latest` tags, root/privileged/hostNetwork/hostPath, Pod Security Standards violations, broken ConfigMap/Secret/PVC/SA refs, 0-endpoint Services, orphaned resources, wildcard RBAC), with per-cluster suppression rules in SQLite. |
| `F-13.2` | **Deterministic Pod Troubleshooting Cards** | M1 | P0 | Zero-LLM diagnostic cards surfaced inside failing Pod/Workload drawers: analyzes `CrashLoopBackOff`, `OOMKilled` (exit 137), `SIGTERM` (143), `ImagePullBackOff`, unschedulable `Pending` (taints/affinity/insufficient CPU-mem/unbound PVC), and failing probes—bundling last termination state, previous logs jump, and actionable remediation steps. |
| `F-13.3` | **Fast RBAC Discovery & Effective Permissions Explorer (`:rbac`)** | M1 | P0 | Runs **1 `SelfSubjectAccessReview`** admin fast-path; for non-admins runs **1 `SelfSubjectRulesReview` per namespace** with targeted SSAR fallback—dramatically accelerating connect time and cleanly disabling forbidden UI buttons with tooltips. Includes **RBAC Subject Tree** (`Users` / `Groups` / `ServiceAccounts` → Bindings → Roles → Rules) and reverse "Who can `<verb>` `<resource>`?" queries. |
| `F-13.4` | **Offline Upgrade Readiness & API-Deprecation Scanner** | M2 | P1 | Compares live resource `apiVersion` and `last-applied-configuration` against a bundled offline Kubernetes deprecation/removal matrix (`v1.30`–`v1.36+`) for a chosen target version, flagging removed APIs, kubelet version skew, and single-replica / missing PDB drain blockers. |
| `F-13.5` | **Cloud IAM ↔ RBAC Insights & ServiceAccount Kubeconfig Export** | M3 | P1 | Surfaces EKS IRSA (`eks.amazonaws.com/role-arn`), EKS Pod Identity, `kube-system/aws-auth`, GKE Workload Identity (`iam.gke.io/gcp-service-account`), and AKS Workload ID (`azure.workload.identity/client-id`) on ServiceAccounts/RBAC views; 1-click minting & export of scoped ServiceAccount kubeconfigs. |
| `F-13.6` | **Security Center: Local Trivy CLI + Trivy Operator CRDs + SBOM** | M3 | P1 | Optional on-demand local `trivy` binary scans (JSON output) for running container CVEs, manifest misconfigs, and CycloneDX/SPDX SBOMs, plus automatic read-only display of existing in-cluster **Trivy Operator** CRDs (`VulnerabilityReport`, `ConfigAuditReport`, `RbacAssessmentReport`, `SbomReport`). |
| `F-13.7` | **Custom Policy / Guardrail Rule Packs & SARIF Export** | M3 | P2 | User-authored guardrail packs (Pod Security Standards, required corporate labels, allowed image registries, quota compliance) validating both live cluster snapshots and local YAML with CI-ready SARIF export. |

---

### 3.14 Local-First FinOps & Rightsizing Estimator

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-14.1` | **Zero-Install Rightsizing & Overprovisioning Insights** | M2/M3 | P1 | Compares `requests`, `limits`, `metrics.k8s.io`/Prometheus actual p95/p99 usage, and existing **`VerticalPodAutoscaler` CRDs** (Guaranteed `target` vs Burstable `lower`/`upper`) to flag over-provisioned waste and OOM/throttling risk, generating copyable/PR-ready YAML strategic-merge patches. |
| `F-14.2` | **Optional OpenCost API + Offline Cloud Pricing Sheet** | M3 | P2 | Queries existing in-cluster **OpenCost** (`/allocation`) over K8s API Service Proxy for accurate spend attribution by Cluster/Namespace/Workload/Label; falls back to an optional, user-editable static cloud instance pricing table clearly badged **`Estimated`**. |
| `F-14.3` | **PDB & Single-Replica Reliability Guardrails on Rightsizing & Drains** | M2 | P1 | Cross-check `PodDisruptionBudget`, single-replica deployments, and pod anti-affinity constraints directly inside Node Drain previews and FinOps rightsizing recommendations. |

---

### 3.15 Extensibility, Declarative Plugins, "Ask First" AI Agent Panel & Read-Only MCP

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-15.1` | **Declarative Action Plugins (`plugins.toml`)** | M2 | P1 | Zero-overhead k9s-style user plugins binding hotkeys and context-menu entries to local commands/scripts with `$CONTEXT`, `$NAMESPACE`, `$NAME`, `$KIND`, `$CONTAINER` interpolation (e.g., `kubectl neat`, `kubeshark tap`, internal runbooks). |
| `F-15.2` | **ACP & BYOK/Ollama "Ask First" AI Agent Panel** | M3 | P2 | Opt-in AI troubleshooting panel supporting both **ACP (`agent-client-protocol`)** CLIs (Claude Code, Codex, Gemini CLI, OpenCode, Kiro CLI — auto-discovered across `~/.local/bin`, `~/.bun/bin`, nvm/fnm, Homebrew, flagging CLIs without ACP adapters, with per-agent remembered model picker) and **BYOK / local Ollama**. Runs against a strictly scoped synthetic kubeconfig containing only attached cluster(s), enforces per-cluster policy (**Ask every time** / **Read only** / **Don't ask**), namespace allowlists, **Secret value redaction**, collapsible read tool cards, and a mandatory **Approve / Deny diff gate** for every proposed mutation—plus inline **"Ask AI"** diff inside the YAML editor. |
| `F-15.3` | **Optional Local Read-Only MCP Server** | M3 | P2 | Opt-in Model Context Protocol server bound strictly to `127.0.0.1` with explicit namespace/verb allowlists and automatic Secret redaction so external coding/SRE agents inspect live cluster state safely. |
| `F-15.4` | **Sandboxed WASM Extension API** | M3 | P2 | Capability-scoped WASM plugin host (zero Node.js runtime) enabling community custom tabs, CRD inspectors, and sanitizer rule packs. |

---

### 3.16 Accessibility, Themes, i18n, Export & Supply-Chain

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-16.1` | **Theming System (Dark, Light, High-Contrast AAA, k9s High-Density)** | M1 | P0 | Adaptive OKLab `Kit` palette with crisp 5-level surface elevation, tabular numerals (`'tnum' 1`), WCAG AAA High-Contrast mode (disabling glass/glows), k9s-inspired high-density compact table mode, dynamic font scaling (`0.9..=1.3`), and reduced-motion compliance. |
| `F-16.2` | **OS Accessibility (AccessKit) & Localization (`clustivo-i18n`)** | M1 | P0 | Full keyboard focus traversal, ARIA roles/labels via `rune/accessibility`, and zero-UI `clustivo-i18n` tables with 100% key-parity CI checks. |
| `F-16.3` | **Export Bundles & Release CycloneDX SBOM** | M1/M3 | P1 | Export sanitized YAML, multi-pod log archives, capacity CSV/JSON, and sanitizer reports (M1); generate CycloneDX SBOM (`*.cdx.json`) on every release build (M3). |
| `F-16.4` | **Sanitized Workspace Preset Bundles (Team Sharing Without SaaS)** | M2 | P1 | Export and import Git-friendly TOML/JSON workspace bundles (catalog folder structure, color tags, aliases, PromQL snippets, sanitizer suppressions, network profile templates) strictly excluding all secrets/tokens. |
| `F-16.5` | **Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`)** | M3 | P2 | Non-GUI CLI flags backed by `clustivo-core` outputting JSON/JSONL cluster health snapshots, Popeye sanitizer scores, and capacity matrices for scripts and CI pipelines. |

---

### 3.17 Cross-Platform Fail-Closed Auto-Updater

Modeled on Broomie's battle-tested pure-Rust self-update engine (see [research-broomie-updater.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-updater.md)): zero shell/PowerShell relaunch scripts, zero `curl` subprocesses, zero telemetry, and fail-closed cryptographic verification across Linux, macOS, and Windows.

| ID | Feature | Milestone | Priority | Specification |
| :--- | :--- | :---: | :---: | :--- |
| `F-17.1` | **Install-Method & Package-Manager Detection Matrix** | M1 | P0 | Canonicalizes `current_exe()` and deterministically classifies 14 install origins: Homebrew Formula (`Cellar`), Homebrew Cask (`Caskroom`), macOS `.app` bundle, macOS App Translocation (`/AppTranslocation/`), read-only mounted macOS DMG (`/Volumes/*` via `statfs` `MNT_RDONLY`), Linux Flatpak (`$FLATPAK_ID`/`/.flatpak-info`), Snap (`$SNAP`), Nix (`/nix/store/`), AppImage (absolute `$APPIMAGE`), Linux distro packages (`pacman`/AUR, `apt`/`dpkg`, `dnf`/`zypper`/`rpm`, plus root-owned `/usr/bin/*` fallback), Windows Scoop, Windows MSI / `Program Files` (`\\?\` UNC-aware), Cargo (`~/.cargo/bin`), and Standalone Binary / Portable Zip. In-app self-update is enabled only for safe mutable targets (`MacAppBundle`, `LinuxAppImage`, `WindowsInstaller`, `Homebrew`, `BinarySwap`); all externally managed targets disable self-swap and display a copyable package-manager upgrade command + release link. |
| `F-17.2` | **Release Discovery, Channels, 12h ETag Cache & Zero-Telemetry Opt-Out** | M1 | P0 | Queries GitHub Releases API over a hardened pure-Rust HTTP/TLS client (`ureq` + `rustls` + `rustls-platform-verifier` for corporate CAs, DNS-rebinding-proof `SsrfPolicy::public_only()`, HTTPS-only, strict `ALLOWED_UPDATE_HOSTS` redirect pinning, cooperative cancellation, optional explicit `NetworkProfile` proxy). Supports `Stable` (`/releases/latest`) and `Beta` (`/releases?per_page=10`) channels with exact SemVer 2.0.0 §11.4.3 prerelease precedence. Schedules startup + periodic 12-hour `WAKE_UPDATE_CHECK` checks (paused when hidden), persists a 12-hour atomic JSON cache in `state_dir/update_check_cache.json` with conditional `If-None-Match` (`304 Not Modified` = zero GitHub API quota burn), version-change invalidation, rate-limit wait formatting (`X-RateLimit-Reset`/`Retry-After`), silent offline throttling (`ErrorKind::UpdateCheckUnavailable`, never retry-looping or falsely reporting "Up to date"), `CLUSTIVO_NO_UPDATE_CHECK` env opt-out, and `AppConfig.auto_check_updates` switch. |
| `F-17.3` | **Fail-Closed Ed25519 Minisign, Streaming SHA-256 & Safe Archive Extraction** | M1 | P0 | Before modifying any live install, verifies `SHA256SUMS` against its exact paired `SHA256SUMS.minisig` using pure-Rust `ed25519-dalek` `verify_strict` (supporting `Ed` legacy and `ED` BLAKE2b-512 prehashed signatures + `trusted comment` global signature) pinned to a compiled-in public key (`DEFAULT_RELEASE_MINISIGN_PUBKEY` / `option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY")`). Streams payload directly to a private staging tempdir (`<cache_dir>/updates`) through an incremental FIPS 180-4 SHA-256 hasher enforcing `512 MiB` cap, exact asset byte-size match, constant-time digest equality, magic-byte validation (`\x7FELF` AppImage, OLE `.msi`, `CFBundleIdentifier == "dev.clustivo.app"`), and pure-Rust streaming extraction (`.tar.xz`, `.tar.gz`, `.tar`, `.zip`) rejecting zip-slip (`..`), absolute paths, leading `-`, Windows drive prefixes, symlinks, hardlinks, and zip bombs (`256 MiB` extracted cap). |
| `F-17.4` | **Pure-Rust Self-Updating Trampoline, 3-OS Atomic Swap & 3-Second Rollback Watchdog** | M1 | P0 | Eliminates `/bin/sh -c` and Windows `.ps1` scripts. Runs a pre-quit `--version` smoke probe (`5s` timeout), writes an atomic `0o600` symlink-checked `state_dir/update_handoff.json` manifest (`PendingSwap` → `AppliedUnverified` → `Confirmed` / `RolledBack`), and spawns a detached pure-Rust trampoline (`<staged> --apply-staged-update --manifest <path>`, `process_group(0)` on Unix; `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` on Windows). Waits cleanly for `parent_pid` (`kill`/`SIGTERM`/`SIGKILL` on Unix; `WaitForSingleObject`/`TerminateProcess` on Windows), executes 3-OS atomic swap with `.old` backup (Windows running-exe rename or `msiexec /i <msi> /passive /norestart`; macOS read-only `hdiutil attach`, `ditto` staging, `EPERM` `osascript` argv-quoted fallback, `xattr` quarantine clear, `lsregister`, `open -n`; Linux atomic rename), relaunches with `--post-update-handoff` (5s single-instance lock retry backoff), and watches 3 seconds for early non-zero exit — automatically rolling back `.old` on crash. On healthy boot, transitions to `Confirmed`, prunes `.old` and stale staging/MSI artifacts, and displays a one-time post-update toast or rollback alert. |
| `F-17.5` | **macOS Code-Signing Anti-Downgrade & TCC Preservation** | M1/M2 | P1 | Inspects `codesign -dv` + `codesign -d -r-` Designated Requirements before macOS `.app` replacement, strictly blocking signature downgrades from Apple Developer ID to ad-hoc/self-signed builds and preserving local persistent code-signing identities so macOS Keychain/TCC grants survive in-app updates without repeated prompts. |
| `F-17.6` | **Desktop Update UX, Release Notes Preview, Skip Version & Active-Session Guardrails** | M1 | P0 | Non-intrusive update banner and queued "New Version Available" modal (never interrupting active dialogs) with boilerplate-stripped Markdown release notes (`rune_kit::Markdown`), Stable/Beta channel selector, live `Progress` bar + byte readout + Cancel button (disabled once atomic install starts), "Check for Updates", "Download & Restart", "Remind Me Later", "Skip This Version" (clearable in Settings), 12h cooldown readout, and a Clustivo-specific **Active K8s Session Guard** warning before restart if live Pod exec/local shells, active port-forwards, or unsaved YAML edits are open. Sets `quitting_for_update = true` to bypass minimize-to-tray with a 1.5s exit watchdog. |
| `F-17.7` | **Day-1 Signed Release Pipeline Alignment (`release.yml`)** | M1 | P0 | Aligns `.github/workflows/release.yml` so `v0.1.0` upgrades seamlessly from Day 1: unified canonical GitHub repo slug, `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` injected into `dist build`, `SHA256SUMS` + `SHA256SUMS.minisig` + `minisign -V` publish gate, two-phase Windows Authenticode signing (binaries signed *before* `.zip`/`.msi` packing), dynamic `Info.plist` versioning + `.icns` bundling for macOS `.dmg`, and pinned `appimagetool` Linux `.AppImage` publishing. |

---

## 4. Milestone Roadmap (M1 / M2 / M3)

### 4.1 Milestone 1 (M1) — Foundation & Live Multi-Cluster Daily Driver

**Goal:** Ship a real, compiling, thoroughly tested, visually verified native desktop Kubernetes IDE that replaces daily-driver usage of Freelens + k9s + Stern + Popeye + `kube-capacity` + `kubectl-tree` in one binary.

- **Workspace & Core Infrastructure:** 9-crate layered DAG (`clustivo-types` → `clustivo-platform` → `clustivo-k8s` / `clustivo-helm` / `clustivo-analysis` / `clustivo-terminal` → `clustivo-core` / `clustivo-i18n` → `clustivo-gui`), strict lints, `MockCoreBackend`, `fakekube` HTTP/WS mock server, headless `Runtime` layout audits, `CpuPainter` PNG snapshots.
- **Multi-Cluster Explorer:** Multi-file kubeconfig watch, catalog folders + auth/TLS/Read-Only badges, fault-isolated simultaneous connections, merged multi-cluster/multi-namespace live tables, Hotbar, instant context/namespace switcher (`-` previous toggle), Prod Read-Only safety lock, exec-plugin `Sign-in needed` detection.
- **Dual Navigation UX:** 3-pane `SplitView` shell + 64 px collapsible icon rail + `DockLayout` / `TabStrip` + Command Palette (`Cmd/Ctrl+K`) + k9s `:command` mode + custom `aliases.toml` + Vim/k9s hotkeys + `?` cheat sheet.
- **Tables, Filtering & Intelligence:** Virtualized 100k+ row `Table`, Property Filter DSL (`=`, `:`, `!:`, `/regex/`, `>`, `<`, `-l`, hidden-column match chips), Error Zoom (`Ctrl+z`), `:all` exhaustive sweep, Derived Worst-Pod Workload Status + hover breakdown, Node Allocatable bars & virtual Node Pools, Gateway API, DRA, dynamic aggregated CRDs (`additionalPrinterColumns`).
- **Inspector, YAML & Safe Edits:** Slide-out Inspector Drawer (hover-to-copy, internal Back links, **Minimize-to-Dock-Tab**), Live YAML `CodeEditor` (`managedFields` strip), `DiffView` on save + cross-cluster diff, `--dry-run=All` + Server-Side Apply, In-Place Secret decode/reveal, Scale / Rollout Restart / Delete / Force Delete / **Force Finalize**.
- **Logs, Exec, Local Shell & Port-Forward:** Stern-style multi-pod color-coded streaming logs (20-stream cap, include/exclude regex, search, previous container, JSON inspector, raw-line copy), `alacritty_terminal` GPU grid for Pod `exec`/`attach` + Local Context Shell (`portable-pty`) + Node Debug Shell, resilient Port-Forward manager (`:pf`) with Service auto-rebind & Open in Browser.
- **Health, Metrics, Helm, Sanitizer & Topology:** Control Plane Health Strip (`not visible`-aware), Triage-First Cluster Pulse, `metrics.k8s.io` live metrics + Unified Capacity Matrix (`kube-capacity`), Zero-CLI Native Helm v3 Secret Inspector + revision diff, Pure-Rust Popeye Cluster Sanitizer (0–100% + `CLV-xxx` rules) + Deterministic Pod Triage cards, Fast RBAC (1-SSAR / per-ns SSRR) + RBAC Subject Tree, XRay Tree, and 4-Layout GPU Topology Map (`Architecture`, `Lanes`, `Grouped`, `Force`) + 1/2-hop Ego Map + Blast Radius.
- **Cross-Platform Fail-Closed Auto-Updater (`F-17`):** 14-origin install-method detection (in-app swap vs copyable package-manager command), 12h ETag-cached GitHub Releases (`Stable`/`Beta`, `CLUSTIVO_NO_UPDATE_CHECK` opt-out, silent offline throttling), pure-Rust Ed25519 Minisign + streaming SHA-256 + zip-slip-safe extraction, pure-Rust self-updating trampoline with 3-second crash-rollback watchdog, K8s active-session restart guard, and Day-1 `release.yml` Minisign/DMG/AppImage/two-phase-Windows alignment.

### 4.2 Milestone 2 (M2) — Full Operational Mutations, Tunnels, Metrics & GitOps

**Goal:** Close every day-2 operator and observability gap for production clusters behind corporate networks and GitOps pipelines.

- **Full Mutations & Audit Trail:** Node Cordon/Uncordon/Drain (with PDB/single-replica guardrails) + taint/label editor, Rollout Pause/Resume/Rollback, CronJob Trigger & Suspend, Safe PVC Resize dialog, In-Place Secret Edit (raw/base64 + per-key undo), IngressClass default setter, Multi-Document dependency-ordered Apply + `Ctrl+s` quick-save YAML, Local SQLite Write-Audit Log with before/after diffs.
- **Network Profiles & Tunnels:** Named HTTP/HTTPS/SOCKS5 proxies + SSH Bastion / Jump Host / Coder Workspace tunnels (`~/.ssh/config` + VS Code host picker, interactive MFA/passphrase, keychain storage, `NO_PROXY`) + interactive exec-plugin device-code SSO prompts + Application Projects + Local Dev Cluster badges.
- **Observability & Metrics Charts:** Auto-discovered Prometheus over K8s API Service Proxy + external Prometheus/Mimir/Thanos (`X-Scope-OrgID`, path prefix, cluster label, keychain auth/mTLS), Interactive PromQL Explorer & saved `promql.toml` snippets, Live Events Viewer (`:ev`) + burst histogram, interactive `LineChart`/`BarChart` + Accessible Table View, CPU CFS Throttling %, PSI contention metrics, OOMKill Memory Wall correlation, kubelet disk/PVC/inode stats, GPU `dcgm-exporter` metrics, Prometheus Alerts view.
- **Advanced Visualizations:** Node Topology (`Region → Zone → Node`), High-Density Pod Tile Heatmap, Zero-Agent **Network › Reachability Matrix** (`NetworkPolicy` + Cilium), Reconstructed **Change & Event Timeline** (with SQLite history), Map PNG/PDF Export.
- **Helm CLI, GitOps & Operator Productivity:** Helm repo browser + install/upgrade dry-run diff + rollback/uninstall, Argo CD & Flux CD native views + multi-cluster GitOps matrix, TLS Cert Expiry Inspector, Offline API-Deprecation / Upgrade Readiness scanner, Declarative Action Plugins (`plugins.toml`), Developer/Operator persona toggle, Multi-Cluster Fleet Overview, System Tray `OverlayHandle` quick-switcher & Dock reopen, Multi-Window tab tear-out, Custom Label Columns, Sanitized Workspace Preset Bundles.

### 4.3 Milestone 3 (M3) — Cloud Wizards, Schema Docs, Security, FinOps, AI/MCP & Packaging

**Goal:** Deliver best-in-class onboarding, intelligent authoring, DevSecOps/FinOps depth, guarded AI/MCP workflows, and polished cross-platform distribution.

- **Cloud Onboarding:** Guided AWS EKS, Azure AKS, and GCP GKE import wizards using local cloud CLIs.
- **Schema-Driven Authoring:** Side-by-side live `/openapi/v3` field docs, hover tooltips, autocomplete, 36 cluster-aware YAML templates, bidirectional Form ↔ YAML scaffolding, Local Folder/Kustomize/Helm template drift diff, Helm `values.schema.json` dynamic forms, RFC 9535 JSONPath query bar, opt-in Container/PVC File Browser.
- **Security, Observability & FinOps:** Security Center (`trivy` CLI + Trivy Operator CRDs + SBOM), Custom Policy/Guardrail packs + SARIF export, Cloud IAM ↔ RBAC insights + ServiceAccount kubeconfig export, Synchronized Time-Cursor correlation, Local SQLite Config Snapshot Time-Machine, Live Hubble/Istio traffic overlay & Kubeshark companion, External Tracing/Log deep links, Local-First Rightsizing (VPA/Goldilocks + OpenCost API + editable static cloud price sheet + PR-ready patches), HTTP Port-Forward Burst Benchmark.
- **Opt-In AI, MCP & Extensions:** ACP + BYOK/Ollama "Ask First" AI Agent Panel (auto-discovered CLIs, scoped kubeconfig, Secret redaction, human diff approval gate, inline YAML "Ask AI"), Optional Local Read-Only MCP Server (`127.0.0.1`), Headless CLI Snapshot Companion (`--snapshot`/`--sanitize`), Ecosystem Operator micro-views (cert-manager, KEDA, Karpenter, CNPG, ESO, KubeVirt, OLM), Sandboxed WASM Extension API.
- **Cross-Platform Packaging & Supply Chain:** `cargo-dist` 6-target release pipeline (`.dmg` notarized + Homebrew, `.msi` + Winget/Scoop, `.AppImage`/`.deb`/`.rpm`/Flatpak/AUR/Nix) + automated CycloneDX SBOM generation.

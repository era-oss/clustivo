# Open-Source Kubernetes Management Tools — Research & Feature Inventory

> **Purpose:** Catalog the strengths, killer features, and architectural lessons of every major open-source Kubernetes management tool (desktop IDEs, web UIs, TUIs, and power-user CLIs) so **Clustivo** (native Rust + Rune desktop app) can synthesize the strongest capabilities from across the ecosystem into a single fast, cohesive, cross-platform application.
>
> **Companion Report:** See [research-skopos-ide.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-skopos-ide.md) for a deep clean-room feature & UX breakdown of **SkoposIDE** (`tinyorbitvn/skopos-ide` — *source-available* under PolyForm Shield 1.0.0, **not** open source, so tracked separately).

---

## Table of Contents

1. [Executive Summary & Ecosystem Landscape](#1-executive-summary--ecosystem-landscape)
2. [Desktop & Web IDEs / Dashboards](#2-desktop--web-ides--dashboards)
   - [2.1 Freelens](#21-freelens)
   - [2.2 OpenLens](#22-openlens)
   - [2.3 Headlamp (CNCF / Kubernetes SIG UI)](#23-headlamp-cncf--kubernetes-sig-ui)
   - [2.4 Seabird](#24-seabird)
   - [2.5 Kubenav](#25-kubenav)
   - [2.6 Octant](#26-octant)
   - [2.7 Kubevious](#27-kubevious)
   - [2.8 Monokle](#28-monokle)
   - [2.9 Kubernetes Dashboard (Archived / EOL)](#29-kubernetes-dashboard-archived--eol)
   - [2.10 Skooner](#210-skooner)
   - [2.11 KubeSphere](#211-kubesphere)
   - [2.12 Rancher (OSS Cluster Explorer)](#212-rancher-oss-cluster-explorer)
   - [2.13 Portainer CE](#213-portainer-ce)
   - [2.14 Cyclops](#214-cyclops)
   - [2.15 Emerging Modern Tools: Radar & Kubewall](#215-emerging-modern-tools-radar--kubewall)
3. [TUIs & Power-User CLI Tools](#3-tuis--power-user-cli-tools)
   - [3.1 k9s](#31-k9s)
   - [3.2 Stern](#32-stern)
   - [3.3 Popeye](#33-popeye)
   - [3.4 Kubeshark](#34-kubeshark)
   - [3.5 kubectl-tree](#35-kubectl-tree)
   - [3.6 Goldilocks](#36-goldilocks)
   - [3.7 kube-capacity](#37-kube-capacity)
   - [3.8 kubectx & kubens](#38-kubectx--kubens)
   - [3.9 ketall](#39-ketall)
   - [3.10 ktop](#310-ktop)
   - [3.11 Rust TUI Reference Points: kubetui & kdash](#311-rust-tui-reference-points-kubetui--kdash)
4. [Comparative Matrix](#4-comparative-matrix)
5. [Deduplicated Open-Source Feature Inventory](#5-deduplicated-open-source-feature-inventory)
   - [5.1 Cluster & Context Management](#51-cluster--context-management)
   - [5.2 Navigation & Power-User UX](#52-navigation--power-user-ux)
   - [5.3 Workloads & Core Resources](#53-workloads--core-resources)
   - [5.4 Networking & Traffic](#54-networking--traffic)
   - [5.5 Storage & Config / Secrets](#55-storage--config--secrets)
   - [5.6 Helm, GitOps, Operators & CRDs](#56-helm-gitops-operators--crds)
   - [5.7 Logs, Exec, Port-Forward & Debugging](#57-logs-exec-port-forward--debugging)
   - [5.8 Topology, XRay & Visualization](#58-topology-xray--visualization)
   - [5.9 Diagnostics, Linting, Security & RBAC](#59-diagnostics-linting-security--rbac)
   - [5.10 Extensibility, Templates & YAML Authoring](#510-extensibility-templates--yaml-authoring)
6. [Top Differentiator Feature Clusters for Clustivo (Rust + Rune)](#6-top-differentiator-feature-clusters-for-clustivo-rust--rune)

---

## 1. Executive Summary & Ecosystem Landscape

The open-source Kubernetes UI ecosystem has fractured into three distinct camps, each leaving glaring gaps:

1. **Heavy Electron / Web Desktop IDEs (Freelens, Headlamp Desktop, Monokle):** Rich GUIs, plugin ecosystems, charts, and Helm UIs, but slow startup, high RAM consumption (500 MB–1.5 GB+ per window), sluggish large-table virtualization, and weaker keyboard-first ergonomics.
2. **In-Cluster Platforms & Dashboards (Rancher, KubeSphere, Portainer CE, Kubevious, Cyclops, Skooner):** Great for multi-tenant governance, visual diagrams, or self-service Helm forms, but require deploying agents/controllers into every cluster—non-starters for ad-hoc local debugging or restricted RBAC environments.
3. **Blazing-Fast TUIs & CLI Power Tools (k9s, Stern, Popeye, Kubeshark, kubectl-tree, kube-capacity, ktop, kubectx/kubens, ketall):** Unmatched keyboard speed, XRay trees, multi-pod color logs, cluster sanitization, capacity auditing, and eBPF inspection—yet fragmented across separate binaries and constrained by terminal cell grids (no rich topology graphs, sparklines, split diffs, or drag-and-drop docks).

Meanwhile, the official **Kubernetes Dashboard** (`kubernetes/dashboard`) has been **archived and retired** (moved to `kubernetes-retired/dashboard`), with Kubernetes SIG UI endorsing **Headlamp** as its successor.

**Clustivo's strategic opportunity:** Deliver a **single, agentless, native Rust + Rune desktop binary** that fuses **Lens/Freelens's IDE polish**, **k9s's keyboard-driven speed**, **Headlamp's RBAC-aware extensibility & GitOps awareness**, **Octant/Kubevious/Radar's relationship & blast-radius topology**, **Popeye/Goldilocks/kube-capacity's proactive health & right-sizing**, and **Stern's multi-pod log tailing**—all at a fraction of Electron's memory footprint and with instant startup.

---

## 2. Desktop & Web IDEs / Dashboards

### 2.1 Freelens
- **Repo / License:** `freelensapp/freelens` | MIT | Electron + TypeScript/React (cross-platform: macOS, Linux, Windows)
- **Role:** Active, community-driven open-source continuation of OpenLens after commercial Lens introduced paywalls and mandatory logins.
- **Unique Strengths & Killer Features:**
  - **Zero login / zero telemetry:** Strictly local-first, MIT-licensed desktop IDE with automatic `kubeconfig` discovery.
  - **Hotbar:** Customizable pinned-icon rail on the left for 1-click switching between favorite clusters, namespaces, or views.
  - **Catalog:** Centralized registry aggregating discovered clusters, cloud entities, and metadata across multiple kubeconfig sources.
  - **Bottom Dock Workspace:** Resizable tabbed dock hosting context-scoped local terminals (bundled `kubectl` & `helm`), interactive pod shells (`exec`), log viewers, and YAML edit tabs side-by-side.
  - **Integrated Metrics Charts:** Auto-discovers or connects to in-cluster Prometheus (via K8s API proxy) / Metrics Server to plot live CPU, memory, disk, and network charts for cluster, nodes, pods, and containers.
  - **Built-in Helm Management:** Browse repos, install, inspect values, upgrade, view revisions, and roll back Helm releases.
  - **Extension Marketplace (`freelens-marketplace`):** Updated v2 extension API with official operator/tooling extensions:
    - `freelens-resource-map-extension` (force-directed resource relationship graph)
    - Operator-specific UIs: **Karpenter**, **Gateway API**, **CloudNativePG (CNPG)**, **External Secrets Operator (ESO)**, **Kamaji**, **Sveltos**, **Kafka**, **KubeSwift**
    - AI integrations: `freelens-ai-extension`, `freelens-for-claude-extension`, `freelens-agentbridge-extension`
  - **Bundled modern tooling:** Ships current `kubectl` and `helm` binaries matching modern K8s versions (v1.32+).

### 2.2 OpenLens
- **Repo / License:** Community OpenLens fork (largely archived / read-only; superseded by Freelens)
- **Role:** Historical first open-source fork of Lens; established the mental model most desktop K8s users expect.
- **Unique Strengths & Killer Features (Lessons to Preserve):**
  - Classic **Hotbar + Catalog + Sidebar Resource Tree + Tabbed Bottom Dock** spatial layout.
  - Slide-out **Right Detail Drawer** on row click (status badges, conditions, events, metadata, quick action icons for Logs / Shell / Edit / Port-Forward / Restart / Delete) so users never lose list context.
  - Community-demanded restoration extensions (e.g., `openlens-node-pod-menu`) proved how critical **1-click Shell / Node Shell / Logs / Attach** buttons on every Pod and Node row are.

### 2.3 Headlamp (CNCF / Kubernetes SIG UI)
- **Repo / License:** `kubernetes-sigs/headlamp` | Apache-2.0 | Desktop app + In-cluster Web UI (Go backend + React/TS)
- **Role:** Official CNCF-hosted, vendor-neutral successor to the retired Kubernetes Dashboard under Kubernetes SIG UI.
- **Unique Strengths & Killer Features:**
  - **Dual Deployment Mode:** Works identically as a local kubeconfig desktop app or as an in-cluster multi-user web UI.
  - **Strict RBAC-Driven UI:** Automatically inspects permissions and hides/disables mutating controls (delete, scale, edit, rollback) that the active user token cannot perform.
  - **Application-Centric "Projects":** Logical grouping of native K8s resources across single or multiple clusters without requiring proprietary CRDs.
  - **Built-in Map View:** Interactive visual topology graph linking resources (Deployments, ReplicaSets, Pods, Services, ConfigMaps, Secrets) within a namespace or cluster.
  - **First-Class CNCF Plugin Ecosystem:**
    - **Flux Plugin:** Dedicated GitOps overview, controller log/terminal access, Flagger progressive delivery, and **GitOps Topology Map** (sources → Kustomizations → HelmReleases → workloads).
    - **Argo CD Plugin:** Native CRD-driven sync/refresh using standard K8s RBAC (no separate Argo REST token required).
    - **Ecosystem Plugins:** KEDA, cert-manager, OPA Gatekeeper, Karpenter, Knative, KubeVirt, AI assistants.
  - **Multi-cluster & CRD views:** Clean dynamic CRD discovery and multi-cluster navigation.

### 2.4 Seabird
- **Repo / License:** `getseabird/seabird` | MPL-2.0 (no CLA) | Native **Go + GTK 4 / Libadwaita** desktop app
- **Role:** Lightweight, non-Electron native desktop Kubernetes IDE proving demand for native toolkit apps.
- **Unique Strengths & Killer Features:**
  - **True Native Footprint:** Snappy GTK 4 / Libadwaita UI with native OS feel and dramatically lower memory usage than Electron IDEs.
  - **Inline Diff-on-Save Manifest Editor:** Editing resource YAML shows a clear diff preview before committing changes back to the API server.
  - **Embedded API Reference:** Quick access to Kubernetes API field documentation directly alongside the manifest editor.
  - **Native Terminal (VTE):** Embedded container exec terminal without external windows.
  - **Live Watch Updates + Metrics Server:** Automatic informer-driven live updates plus live CPU/memory metrics for nodes, pods, and containers.
  - **Standard Auth Support:** Full kubeconfig support including token, certificate, and exec auth plugins.

### 2.5 Kubenav
- **Repo / License:** `kubenav/kubenav` | MIT | Cross-platform (Desktop: Win/macOS/Linux, Mobile: iOS/Android, Web) | Go + TypeScript / Ionic / Flutter lineage
- **Role:** Portable multi-platform Kubernetes navigator with strong cloud-auth and observability plugins.
- **Unique Strengths & Killer Features:**
  - **Native Cloud Provider Auth Flows:** Seamless built-in integration for **GKE**, **EKS** (`aws-iam-authenticator`), **AKS**, DigitalOcean, and Rancher clusters.
  - **Built-in Prometheus Plugin:** View Prometheus metrics and custom observability dashboards right inside the client.
  - **Built-in Jaeger & Elasticsearch Plugins:** Distributed trace inspection (Jaeger) and centralized log search (Elasticsearch) correlated with cluster workloads.
  - **1-Click Port-Forward & Open in Browser:** Forward to a pod/service and immediately launch the local URL.
  - **Requests vs. Limits vs. Actual Usage Breakdown:** Clean visual comparison on workload and node detail views.
  - **Responsive Mobile/Compact Mode:** Proves value of clean card/compact layouts for narrow panes or split screens.

### 2.6 Octant
- **Repo / License:** `vmware-tanzu/octant` (archived, community conceptual blueprint) | Apache-2.0 | Go + Angular (local-first web UI)
- **Role:** Pioneering local-first developer debugging UI whose **Resource Viewer** set the gold standard for Kubernetes relationship visualization.
- **Unique Strengths & Killer Features:**
  - **Resource Viewer (DAG Dependency Graph):** Real-time color-coded topology graph connecting `Ingress → Service → Deployment → ReplicaSet → Pod` (plus ConfigMaps, Secrets, ServiceAccounts, PVCs), making broken selectors or unhealthy children obvious at a glance.
  - **Unified Summary View:** Replaces chains of `kubectl get` / `kubectl describe` with a single composed page aggregating status, selectors, conditions, pod templates, events, and live sub-resource tables.
  - **Pod Traffic / gRPC Plugin Architecture:** Strongly-typed component-based gRPC plugin API enabling third-party plugins to inject custom tabs, graphs, status summaries, and traffic/service-mesh panels into core resource views.
  - **Label-First Navigation & Local Credentials:** Filter entire cluster views by label selectors using strictly local kubeconfig credentials.

### 2.7 Kubevious
- **Repo / License:** `kubevious/kubevious` | Apache-2.0 | In-cluster web UI + `kubevious` shift-left CLI
- **Role:** Visual validation, guardrail, and forensics engine focused on *application correctness* rather than flat resource tables.
- **Unique Strengths & Killer Features:**
  - **Application-Centric Visual Hierarchy Diagram:** Automatically cross-correlates namespaces, apps, Services, Ingresses, cert-manager issuers, RBAC roles, ServiceAccounts, ConfigMaps, and Secrets into one navigable tree/graph.
  - **Blast Radius Analysis:** Clicking a shared object (e.g., ConfigMap, Secret, ServiceAccount, Role, NetworkPolicy) highlights every dependent workload/pod impacted if it changes.
  - **Custom Rules & Guardrails Engine (`Kubik` DSL):** Built-in + user-authored policy rules (editable live in the UI) flagging missing limits, broken selector references, unmounted/missing secrets, RBAC over-permissioning, and namespace quota violations directly as badges on diagram nodes.
  - **Time-Machine / Config Diff Forensics:** Captures historical cluster configuration snapshots so operators can "time travel" to compare state before vs. after a deployment or outage.
  - **Shift-Left CLI Parity:** Same validation rules run locally against raw YAML, Helm charts, and Kustomize overlays in CI/CD.

### 2.8 Monokle
- **Repo / License:** `kubeshop/monokle` | MIT | Desktop IDE + CLI (`@monokle/cli`) + GitHub Action
- **Role:** Manifest-authoring and pre-deployment IDE bridging local Git repositories and live clusters.
- **Unique Strengths & Killer Features:**
  - **Local Folder / Git Repo Project Mode:** Browse, edit, and validate local YAML manifests alongside live clusters.
  - **Kustomize Visualization & Live Preview:** Maps dependencies across `kustomization.yaml` bases and overlays, and dry-run renders output before apply.
  - **Helm Dry-Run Template Preview:** Pair any local Helm chart with custom `values.yaml` files to preview exact rendered Kubernetes manifests and track dependencies.
  - **Cluster vs. Local & Environment Diff:** Side-by-side semantic diff comparing local files, dry-run outputs, Git branches, staging vs. prod overlays, or live cluster state ("drift detection").
  - **Real-Time OPA / Rego Policy Validation:** Continuous validation against K8s JSON schemas, Pod Security Standards, and custom OPA/Rego policies—inline editor squiggles/tooltips across raw YAML, Helm/Kustomize renders, and live cluster objects (with SARIF export in CI).
  - **Form + YAML Dual Authoring:** Edit structured manifest fields via schema-driven forms synchronized with raw YAML.

### 2.9 Kubernetes Dashboard (Archived / EOL)
- **Repo / License:** `kubernetes-retired/dashboard` | Apache-2.0 | **Archived / EOL**
- **Role:** Historical official upstream web dashboard; retired due to lack of maintainers, with SIG UI directing users to **Headlamp**.
- **Lessons to Preserve:** Simple category-grouped overview rings (healthy/warning/error ratios for workloads), straightforward token/kubeconfig login, and basic resource creation via YAML upload/paste.
- **Anti-Patterns to Avoid:** Rigid non-extensible views, no multi-cluster support, weak log/exec ergonomics, and requiring in-cluster deployment.

### 2.10 Skooner
- **Repo / License:** `skooner-k8s/skooner` (formerly `k8dash`) | Apache-2.0 | CNCF Sandbox web dashboard
- **Role:** Ultra-responsive, lightweight real-time web UI built for speed.
- **Unique Strengths & Killer Features:**
  - **Instant Real-Time State Sync:** Push-driven live updates across all views with zero manual refresh.
  - **Inline API Documentation in YAML Editor:** Field-level schema docs right inside the manifest editor while typing/editing.
  - **Quick Scaling & Streamlined CRUD:** Minimal-friction inline controls for common operations.
  - **Direct Native OIDC:** Simple auth without mandatory external auth proxies.
  - **100% Responsive Layout:** Clean scaling down to narrow/compact viewports.

### 2.11 KubeSphere
- **Repo / License:** `kubesphere/kubesphere` | Apache-2.0 | Full-stack enterprise web platform
- **Role:** Turnkey cloud-native platform ("K8s operating system") layering multi-tenancy, DevOps, and observability atop Kubernetes.
- **Unique Strengths & Killer Features:**
  - **Multi-Tenant Hierarchy:** `Cluster → Workspace → Project (Namespace)` isolation model—good inspiration for logical workspace grouping in Clustivo.
  - **Service Mesh (Istio) Traffic Governance UI:** Visual traffic routing, canary weights, circuit breakers, and topology edges.
  - **Multi-Dimensional Observability & Auditing:** Unified dashboards combining metrics, log search, alerting/notifications, and dynamic audit event querying.
  - **Visual CI/CD Pipelines:** Integrated Jenkins-backed pipeline visualization and S2I/B2I workflows (out of scope for core Clustivo, useful as optional plugin inspiration).

### 2.12 Rancher (OSS Cluster Explorer)
- **Repo / License:** `rancher/rancher` | Apache-2.0 | Enterprise multi-cluster platform + Cluster Explorer UI
- **Role:** Industry standard for multi-cluster fleet management and deep resource exploration.
- **Unique Strengths & Killer Features:**
  - **Multi-Cluster Fleet Overview:** Unified health summary across RKE/RKE2/K3s/EKS/AKS/GKE/edge clusters with fast switching and centralized RBAC.
  - **Rich Cluster Explorer:** Clean, consistent CRUD tables covering workloads, storage classes, network policies, ingresses, webhooks, and CRDs.
  - **Form-Based App Catalog & Helm Wizard:** Guided chart installation with friendly value forms and live YAML preview.
  - **Compliance & Security Tooling:** Built-in **CIS Kubernetes Benchmark** scans and OPA Gatekeeper policy views.
  - **Global Enterprise Auth:** AD, LDAP, SAML, OIDC mapping inspiration.

### 2.13 Portainer CE
- **Repo / License:** `portainer/portainer` | Zlib | Lightweight container/K8s web UI
- **Role:** Simplest onboarding GUI for developers, small teams, and homelabs.
- **Unique Strengths & Killer Features:**
  - **Opinionated Simplified Creation Flows:** Guided forms for deploying an app (image, ports, env vars, volumes, ingress, replicas) without writing boilerplate YAML.
  - **Application Templates Library:** One-click reusable app templates/stacks.
  - **Low Cognitive Overhead:** Abstracts noisy Kubernetes fields (managedFields, verbose status blocks) away by default for newcomers while still exposing raw YAML.
  - **Multi-Runtime Concept:** Demonstrates value of a unified UX if users also inspect local Docker/Podman/kind/k3d contexts (optional future extension).

### 2.14 Cyclops
- **Repo / License:** `cyclops-ui/cyclops` | Apache-2.0 | Go controller + React UI
- **Role:** Developer self-service UI that converts any Helm chart into a validated web form using CRDs and JSON Schema.
- **Unique Strengths & Killer Features:**
  - **Dynamic Form Generation from `values.schema.json`:** Reads standard Helm JSON Schemas (plus extended ordering and syntax-highlighting hints) to auto-generate rich, validated configuration forms—no proprietary templating format.
  - **Multi-Source Template Registry:** Pulls chart templates from GitHub repos, standard Helm repos, or OCI registries.
  - **Module Grouping & Diff/Rollback:** Groups all Kubernetes resources deployed by a template instance into a single "Module" card with health rollup and history.

### 2.15 Emerging Modern Tools: Radar & Kubewall
Recent open-source entrants validate the exact gaps Clustivo targets:

- **Skyhook Radar (`skyhook-io/radar` | Apache-2.0 | Single Go Binary + Web UI):**
  - Advanced **ownership & workload topology graph**.
  - **Event timeline** (historical SQLite/memory timeline storage of cluster changes & issues).
  - **Native GitOps visibility** (Argo CD + Flux sync states).
  - **Live service traffic integration** (Cilium/Hubble, Istio).
  - **Helm revision diff & rollback**.
  - **Built-in MCP (Model Context Protocol) server** so local/autonomous AI agents can safely inspect cluster state and diagnose failures.
- **Kubewall (`kubewall/kubewall` | Apache-2.0 | Single Binary + Web UI):**
  - **Real-time Server-Sent Events (SSE)** table streaming with zero manual refresh.
  - **Independent per-cluster filters & sidebar switching** across multiple clusters simultaneously.
  - **Optional Local/Cloud AI Troubleshooting Assistant** (Ollama, LMStudio, OpenAI, Claude, DeepSeek) wired directly to failing pods/logs/events.

---

## 3. TUIs & Power-User CLI Tools

### 3.1 k9s
- **Repo / License:** `derailed/k9s` | Apache-2.0 | Go TUI
- **Role:** Undisputed gold standard for high-velocity keyboard-driven Kubernetes operations. Nearly *every* UX pattern below belongs natively in Clustivo:
- **Unique Strengths & Killer Features:**
  - **Command Mode (`:`):** Jump directly to any resource or view by short name (`:po`, `:dp`, `:svc`, `:ns`, `:ctx`, `:helm`, `:xray`, `:pulse`, `:popeye`, `:pf`, `:aliases`).
  - **Custom Aliases (`aliases.yaml`):** User-defined global or context-specific command shortcuts mapping short names to GVRs or custom views.
  - **Context-Aware Hotkeys (`hotkeys.yaml` & `?` cheat sheet):** Single-key mnemonics visible in the header/status bar (`d` describe, `y` YAML, `e` edit, `l` logs, `s` shell/scale, `x` decode secret, `Shift+f` port-forward, `Ctrl+d` delete with confirm, `Ctrl+k` force kill, `Ctrl+l` rollback, `Ctrl+s` save YAML to disk, `Shift+c`/`Shift+m` sort by CPU/Memory).
  - **Smart Filtering (`/`):** Regex filtering, fuzzy search (`-f <term>`), inverse/exclude filter (`/!<term>`), label selector (`/-l app=web`), and **Error Zoom (`Ctrl+z`)** to instantly hide healthy rows and show only broken/warning items.
  - **Pulses (`:pulse`):** Real-time high-level cluster health dashboard showing component counts, readiness ratios, CPU/memory sparklines, and warning highlights at a glance.
  - **XRay (`:xray <resource>`):** Interactive hierarchical dependency tree (e.g., `Deployment → ReplicaSet → Pod → Container → ConfigMap/Secret/SA`), with inline health counts and drill-down.
  - **Embedded Popeye Sanitizer (`:popeye`):** In-app cluster linting and scoring without leaving the tool.
  - **Built-in HTTP Benchmarking (`Ctrl+b`):** Integrates `hey` load testing against a port-forwarded Service/Pod to quickly validate latency/throughput under load and tune limits.
  - **Logs Excellence:** Live tail, `0` from beginning, `p` previous terminated container, `w` wrap toggle, `t` timestamps, fuzzy/regex search within logs, autoscroll toggle, fullscreen, and save/copy.
  - **Shell / Attach / Node Shell:** One-key `exec` into container (`s`), `attach` to PID 1, and ephemeral **Node Shell** pod spawning (configurable image) for node-level debugging.
  - **Decoded Secrets (`x`):** Toggle plain-text base64 decoding for Secrets directly inside the viewer without piping to `base64 -d`.
  - **Full Lifecycle Actions:** Cordon, Uncordon, Drain (evict workloads), Rollout Restart, Scale replicas, Rollback revision, Force Kill (grace period 0), Describe, Edit, YAML dump/save.
  - **Port-Forward Manager (`:pf`):** Dedicated view listing all active port-forwards across namespaces with stop/benchmark controls.
  - **Skins & Themes:** Full user-customizable color palettes.
  - **Plugins (`plugins.yaml`):** Declarative user shortcuts binding arbitrary CLI commands/scripts to selected resource context variables (`$NAMESPACE`, `$NAME`, `$CONTEXT`, `$CLUSTER`).
  - **Read-Only Mode (`--readonly`):** Global safety lock stripping all mutating/destructive actions for safe production browsing.

### 3.2 Stern
- **Repo / License:** `stern/stern` | Apache-2.0 | Go CLI
- **Role:** Gold standard for multi-pod / multi-container live log tailing.
- **Unique Strengths & Killer Features:**
  - **Multi-Pod & Multi-Container Aggregation:** Tail by regex, resource (`deployment/api`), label selector, or across all namespaces (`-A`).
  - **Dynamic Discovery:** Automatically attaches to newly spawned pods (during scaling/rollouts) and cleanly detaches deleted pods.
  - **Deterministic Per-Pod/Container Color-Coding:** Instant visual separation in interleaved streams.
  - **Granular Filters:** `--container` / `--exclude-container` regex, `--include` / `--exclude` line regex, `--container-state` (`running`, `waiting`, `terminated`), `--since`, `--tail`, `--timestamps`, `--only-log-lines` (strip prefixes for piping/copying), and configurable `--qps` / `--burst` API throttling protection.

### 3.3 Popeye
- **Repo / License:** `derailed/popeye` | Apache-2.0 | Go CLI (same author as k9s)
- **Role:** Read-only Kubernetes cluster sanitizer and linter producing actionable scores.
- **Unique Strengths & Killer Features:**
  - **0–100% Health Score:** Aggregates issues into a single numeric grade per scan and per resource kind (great for dashboard KPIs and CI thresholds).
  - **Structured Diagnostic Codes (`POP-xxx`):** Categorized Error / Warning / Info checks covering:
    - Missing CPU/memory requests & limits (`POP-107`), missing liveness/readiness probes (`POP-103`/`POP-104`), over/under-utilization via Metrics Server.
    - Security issues: running as root (`POP-306`), weak/missing `SecurityContext`, unnecessary `automountServiceAccountToken` (`POP-303`), broken ConfigMap/Secret refs (`POP-304`).
    - Workload & API hygiene: orphaned Services/ConfigMaps/Secrets/PVCs, zero-scale unpaused Deployments, deprecated API versions (`POP-403`).
  - **Custom Exclusions & Thresholds (`spinach.yaml`):** Per-code, per-namespace, and per-resource suppression rules plus tunable utilization thresholds.
  - **Strictly Read-Only:** Safe to run on production clusters anytime.

### 3.4 Kubeshark
- **Repo / License:** `kubeshark/kubeshark` | Apache-2.0 | eBPF DaemonSet + CLI/Web UI
- **Role:** "Wireshark for Kubernetes" — deep L4/L7 API and network traffic inspection.
- **Unique Strengths & Killer Features:**
  - **eBPF Zero-Instrumentation Capture:** No sidecars, no service mesh, no code changes, no pod restarts.
  - **Sidecar-less TLS Decryption:** Captures plaintext HTTPS/TLS traffic by hooking user-space TLS libraries without managing keys.
  - **L7 Protocol Dissection:** Parses **HTTP/1.x, HTTP/2, gRPC, GraphQL, Kafka, AMQP, Redis, PostgreSQL**.
  - **K8s Context Enrichment:** Every packet/request is tagged with Pod, Namespace, Deployment, ServiceAccount, and Node metadata for semantic filtering.
  - **PCAP Export:** Export captured slices for offline Wireshark inspection.
  - **MCP Support:** Exposes traffic queries to AI agents via Model Context Protocol.
  - *(Note: Requires privileged in-cluster eBPF agents, so in Clustivo this should be an **optional on-demand integration/companion** rather than always-on.)*

### 3.5 kubectl-tree
- **Repo / License:** `ahmetb/kubectl-tree` | Apache-2.0 | Go `kubectl` plugin
- **Role:** Fast, accurate object ownership hierarchy explorer.
- **Unique Strengths & Killer Features:**
  - **`ownerReferences` Lineage Traversal:** Cleanly renders `parent → child` trees across core resources AND Custom Resources (CRDs) (e.g., Argo/Flux/Crossplane/Operator hierarchies).
  - **Condition Status Highlighting:** Filter/display specific Kubernetes conditions (`Ready`, `Progressing`, `Available`) inline on each tree node.
  - **Scoped Scans:** `--all-namespaces` (including cluster-scoped objects), `--selector`, `--api-groups`, `--resources`.

### 3.6 Goldilocks
- **Repo / License:** `FairwindsOps/goldilocks` | Apache-2.0 | Go controller + dashboard (Fairwinds)
- **Role:** Right-sizing FinOps helper built atop Vertical Pod Autoscaler (VPA) recommender mode.
- **Unique Strengths & Killer Features:**
  - **Dual QoS Recommendations:**
    - **Guaranteed QoS:** Maps VPA `target` (set `request == limit`).
    - **Burstable QoS:** Maps VPA `lowerBound` (request) and `upperBound` (limit).
  - **Actionable Patch Snippets:** Side-by-side comparison of *current* vs. *recommended* CPU/memory with copyable YAML snippets.
  - *(For Clustivo: Read existing `VerticalPodAutoscaler` CRDs natively when present, and also surface heuristic right-sizing recommendations from Metrics Server / Prometheus history without requiring Goldilocks to be installed.)*

### 3.7 kube-capacity
- **Repo / License:** `robscott/kube-capacity` | Apache-2.0 | Go CLI / `kubectl` plugin
- **Role:** Single-table resource capacity audit bridging `kubectl describe` (requests/limits) and `kubectl top` (actual usage).
- **Unique Strengths & Killer Features:**
  - **Unified Matrix:** Cluster totals + Node rows + optional expandable Pod (`-p`) and Container (`-c`) rows showing **CPU/Memory Requests, Limits, and Actual Usage** (both absolute values and % of node allocatable).
  - **Available Capacity Mode (`-a`):** Quickly spot how much unallocated headroom remains for scheduling.
  - **Rich Filtering & Sorting:** Filter by namespace, namespace labels, node labels, pod labels; sort by CPU/mem util, requests, or limits; export JSON/YAML.

### 3.8 kubectx & kubens
- **Repo / License:** `ahmetb/kubectx` | Apache-2.0 | Go CLI
- **Role:** Muscle-memory instant switching of kubeconfig contexts and default namespaces.
- **Unique Strengths & Killer Features:**
  - **Fuzzy Interactive Selection** and **instant previous toggle (`-`)** to bounce between two contexts or two namespaces (e.g., `staging ↔ prod`).
  - **Context Renaming / Cleanup** and alias ergonomics.

### 3.9 ketall
- **Repo / License:** `corneliusweig/ketall` | Apache-2.0 | Go CLI / `kubectl` plugin
- **Role:** Truly exhaustive "get all" via dynamic API discovery.
- **Unique Strengths & Killer Features:**
  - **No Hardcoded Omissions:** Uses Kubernetes API discovery to enumerate *every* installed resource type (including ConfigMaps, Secrets, Ingresses, PVCs, RBAC, NetworkPolicies, and CRDs).
  - **Targeted Sweeps:** `--all-namespaces`, `--exclude` noisy resource types, `--selector`, and **time-window filters** ("show everything created/changed in the last hour").

### 3.10 ktop
- **Repo / License:** `vladimirvivien/ktop` | Apache-2.0 | Go TUI
- **Role:** `htop`/`btop`-inspired live cluster performance monitor requiring zero cluster installation.
- **Unique Strengths & Killer Features:**
  - **Multi-Tab Shared-Telemetry Workspace:** Overview, Workloads, Storage, Network, Events, and Devices/Accelerators tabs.
  - **Accelerator & DRA Visibility:** Tracks extended GPU/TPU resources (`nvidia.com/gpu`, `amd.com/gpu`, `google.com/tpu`) and Kubernetes **Dynamic Resource Allocation (DRA)** `ResourceSlices` / `ResourceClaims`.
  - **Deep Kernel Contention Metrics:** **Pressure Stall Information (PSI)** for CPU/memory/I/O and container **CFS CPU throttling rates**.
  - **Graceful Metrics Fallback Chain:** `Prometheus → kubelet / cAdvisor / SLI endpoints → Metrics Server → raw requests/limits`.
  - **3-Column Detail Cards:** System, Pod, and Container cards side-by-side.
  - **Headless Snapshot Mode (`--noui`):** Outputs JSON/JSONL health snapshots and cluster health scores for automation.

### 3.11 Rust TUI Reference Points: kubetui & kdash
Both prove Rust (`kube` + async tokio) delivers ultra-fast Kubernetes UX:
- **`kubetui` (`sarub0b0/kubetui` | MIT | Rust):**
  - **Column-Aware Table Filtering (`COL:<regex>`):** Filter specific columns, negate matches, mix client-side regex with server-side label selectors.
  - **Multi-Namespace Log Streaming:** Aggregate logs across namespaces simultaneously with graceful inline notices for inaccessible/missing resources (never aborting the whole stream).
  - **Custom Label Columns:** Expose arbitrary K8s labels as table columns via config.
- **`kdash` (`kdash-rs/kdash` | MIT | Rust):**
  - Ultra-lightweight startup and low memory footprint.
  - Fast context switching, `$EDITOR` YAML editing, scaling, rollout restarts, background port-forward management, and previous/current log toggling.

---

## 4. Comparative Matrix

| Tool | Type | Runtime / UI | In-Cluster Agent Required? | Multi-Cluster | Topology / Tree | Live Metrics / Capacity | Multi-Pod Logs | Linting / Rules | GitOps / Helm | Extensibility |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Freelens** | Desktop IDE | Electron / TS | No | Yes (Hotbar) | Extension | Prometheus + MS | Single/pod | Extension | Helm built-in + ext | Rich JS Marketplace |
| **Headlamp** | Desktop + Web | Go + React | Optional | Yes | Built-in Map | MS / Plugins | Single | Gatekeeper plugin | Flux & Argo plugins | Official CNCF Plugins |
| **Seabird** | Desktop IDE | Go + GTK 4 | No | Yes | No | Metrics Server | Single | No | Basic | No |
| **Kubenav** | Desktop/Mob/Web | Go + TS/Ionic | Optional | Yes (+Cloud auth) | No | Prometheus plugin | Single | No | Basic | Plugins (Jaeger/ES) |
| **Octant** *(arch.)* | Local Web UI | Go + Angular | No | Yes | Resource Viewer DAG | Basic | Single | No | No | gRPC Plugins |
| **Kubevious** | Web + CLI | Node/TS + K8s | Yes | Multi-inst | App Hierarchy + Blast | Yes | No | Kubik DSL + Time Diff | CLI Helm/Kust | Custom Kubik rules |
| **Monokle** | Desktop + CLI | Electron / TS | No | Yes | Resource links | No | No | OPA/Rego + Schema | Kust/Helm dry-run | Policy packs |
| **K8s Dashboard** *(EOL)* | Web UI | Go + Angular | Yes | No | No | Basic | Single | No | No | None |
| **Skooner** | Web UI | Node + React | Yes | No | No | Basic | Single | No | No | None |
| **KubeSphere** | Web Platform | Go + React | Yes (heavy) | Yes | Service Mesh | Full observability | Search | Auditing | App Store | Extensions |
| **Rancher** | Web Platform | Go + Vue | Yes (heavy) | Yes (Fleet) | Basic | Prometheus | Single | CIS Benchmark | Helm Catalog | Extensions |
| **Portainer CE** | Web UI | Go + React/Ang | Yes (agent) | Yes | No | Basic | Single | No | Templates | Templates |
| **Cyclops** | Web UI | Go + React | Yes (CRDs) | No | Module view | No | Single | JSON Schema | Helm forms | Helm Templates |
| **Radar** | Local/Web UI | Go (1 binary) | Optional | Yes | Ownership DAG | Events/Timeline | Single | Audit | Argo/Flux + Helm diff | MCP Server |
| **Kubewall** | Local/Web UI | Go (1 binary) | No | Yes (SSE) | No | Basic | Single | AI Assistant | Helm | AI Providers |
| **k9s** | TUI | Go | No | Yes (`:ctx`) | XRay Tree | Pulses + MS | Single (pod) | Embedded Popeye | Helm view | Plugins/Skins/Aliases |
| **Stern** | CLI | Go | No | Flag | No | No | **Best-in-class** | No | No | Templates |
| **Popeye** | CLI | Go | No | Flag | No | Utilization checks | No | **0–100% `POP-xxx`** | No | `spinach.yaml` |
| **Kubeshark** | CLI + Web UI | eBPF + Go | Yes (DaemonSet) | Per-tap | Service map | L4/L7 latency | No | API checks | No | Scripting + MCP |
| **kubectl-tree** | CLI Plugin | Go | No | Flag | **`ownerReferences`** | No | No | Condition status | Works on CRDs | N/A |
| **Goldilocks** | Controller + UI | Go | Yes (VPA) | No | No | VPA Right-Sizing | No | QoS recs | No | VPA policies |
| **kube-capacity** | CLI Plugin | Go | No | Flag | Nested Node/Pod | **Req/Lim/Actual** | No | Overcommit flags | No | JSON/YAML export |
| **kubectx/ns** | CLI | Go | No | Instant `-` | No | No | No | No | No | Fuzzy picker |
| **ketall** | CLI Plugin | Go | No | Flag | No | No | No | No | No | API Discovery |
| **ktop** | TUI | Go | No | Flag | No | **GPU/DRA/PSI/CFS** | Streaming | Health score | No | Fallback chain |
| **kubetui / kdash** | TUI | **Rust** | No | Yes | No | Basic | Multi-ns (`kubetui`) | No | No | Config themes |

---

## 5. Deduplicated Open-Source Feature Inventory

Priority legend for Clustivo roadmap planning:
- **P0 (Core MVP):** Required to match baseline Freelens + k9s parity and be a daily driver.
- **P1 (High-Value Differentiator):** Features that immediately win power users over Freelens, Headlamp, and k9s.
- **P2 (Power / Advanced):** Deep observability, shift-left authoring, ecosystem plugins, and enterprise features.

### 5.1 Cluster & Context Management
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| Multi-file `kubeconfig` auto-discovery & live file watching | P0 | Freelens, Seabird, k9s | Watch `KUBECONFIG` / `~/.kube/config` for changes without restart. |
| Exec credential plugins (EKS, GKE, AKS, Teleport, OIDC) + client certs & corporate CAs | P0 | Kubenav, Seabird, Freelens | Graceful error surfacing when SSO token expires with 1-click re-auth prompt. |
| **Cluster Hotbar / Pinned Favorites Rail** | P0 | Freelens / OpenLens | Pin clusters, namespaces, or custom views with custom icons/badges/colors (e.g., red border for `PROD`). |
| **Instant Context & Namespace Switcher + Previous Toggle (`-`)** | P0 | `kubectx`, `kubens`, k9s | Fuzzy switcher + 1-hotkey flip back to prior cluster/namespace. |
| **Cluster Catalog & Workspaces / Projects Grouping** | P1 | Freelens, Headlamp, KubeSphere | Group clusters or cross-cluster resources into logical environments (`Dev`, `Staging`, `Prod`, `Customer A`). |
| **Independent Per-Cluster State** | P1 | Kubewall, Freelens | Keep separate active namespace, filters, open tabs, and scroll positions per cluster. |
| **Read-Only Safety Mode** (global & per-cluster badge) | P0 | k9s (`--readonly`) | Lock out delete/edit/scale/drain/apply; essential for safe production viewing (e.g., default prod clusters to Read-Only). |
| **Environment Color Coding & Confirmation Guardrails** | P1 | k9s, Freelens | Persistent warning banner/accent border on production contexts; require typing resource name for destructive deletes in prod. |
| **Multi-Cluster Fleet Overview Dashboard** | P2 | Rancher, Headlamp | Side-by-side health cards (nodes, pods, version, alerts, Popeye score) across all connected clusters. |
| Client-side API QPS / Burst & retry/backoff controls | P1 | Stern | Prevent overwhelming small or rate-limited API servers during wide watches. |

### 5.2 Navigation & Power-User UX
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Hybrid Dual-Mode Navigation: Sidebar Tree + Command Mode (`:po`, `:dp`, `:ns`)** | P0 | Freelens + k9s | Mouse users get a clean sidebar; keyboard users press `:` or `Cmd/Ctrl+K` to jump anywhere instantly. |
| **Custom Resource Aliases** | P1 | k9s (`aliases.yaml`) | User-defined short names globally or per cluster (e.g., `:pg` → CloudNativePG clusters). |
| **Vim-friendly + Customizable Hotkeys + Live Cheat Sheet (`?`)** | P0 | k9s (`hotkeys.yaml`), kdash | Consistent single-key actions (`d` describe, `y` YAML, `e` edit, `l` logs, `s` shell, `x` decode, `f` port-forward). |
| **Unified Smart Filter Bar** | P0 | k9s, `kubetui` | Supports fuzzy match, regex (`/err`), inverse/exclude (`/!health`), column-specific (`STATUS:Crash`), and server-side label selectors (`-l app=api`). |
| **Error Zoom Toggle (`Ctrl+z` / toolbar chip)** | P0 | k9s | Instantly filter any table to show only non-Ready, Pending, Warning, or Failed resources. |
| **Custom Label Columns & Saved Table Views** | P1 | `kubetui` | Promote arbitrary labels/annotations (e.g., `version`, `team`, `owner`) to sortable table columns; persist per resource kind. |
| **Non-Destructive Slide-Out Detail Drawer** | P0 | Freelens / OpenLens | Click any row to inspect overview, conditions, labels, annotations, events, owners, and action buttons without losing table scroll/filter. |
| **Multi-Tab Workspace + Resizable Bottom Dock + Split Panes** | P0 | Freelens | Run live YAML diff, terminal, multi-pod logs, and pod table side-by-side. |
| **Exhaustive "All Resources" Sweep (`ketall` View)** | P1 | `ketall` | Dynamically discover *every* API resource (core + CRDs) with time-window ("created in last 1h"), namespace, exclude, and label filters. |
| **Customizable Skins / Themes (Dark, Light, High-Contrast, System)** | P1 | k9s, `kubetui` | Match OS theme or user palette; crisp monospace data tables with semantic status colors. |
| **100% Virtualized High-Speed Tables** | P0 | Skooner, Rust TUIs | Smoothly render 10,000+ pods/events with zero frame drops via informer delta updates. |

### 5.3 Workloads & Core Resources
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| Full coverage: Nodes, Namespaces, Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, ReplicationControllers | P0 | All IDEs | Live watch/informer updates with zero manual refresh. |
| **1-Click Workload Actions:** Scale replicas, Rollout Restart, Rollout Pause/Resume, Rollout Status, Rollback to previous/selected revision, Trigger CronJob now, Suspend/Resume CronJob | P0 | k9s, Freelens, Rancher | Available in row hover/context menu, detail drawer, AND keyboard shortcuts. |
| **Node Management:** Cordon, Uncordon, Drain (grace period, ignore DaemonSets, delete emptyDir options), Taint/Label editor | P0 | k9s, Freelens | Show node allocatable bars, conditions, taints, and pods scheduled on that node. |
| **Pod/Container Quick Actions:** Logs, Previous Logs, Exec Shell, Attach, Ephemeral Debug Container, Port-Forward, Kill / Force Kill (grace 0), Evict | P0 | OpenLens (`node-pod-menu`), k9s | Zero extra clicks from row or drawer. |
| **Cluster Pulse / Overview Dashboard** | P0 | k9s (`:pulse`), K8s Dashboard | At-a-glance health ratios, CPU/Mem gauges, pod phase breakdown, recent Warning events, failing workloads jump-list. |
| **Events Viewer & Live Timeline** | P1 | Radar, Freelens, `ktop` | Filterable Warnings-only toggle, histogram/timeline of event bursts, and persisted local event history (SQLite) for post-mortems. |
| **Requests vs. Limits vs. Actual Usage Matrix (`kube-capacity` View)** | P1 | `kube-capacity`, Kubenav | Single sortable table across Cluster → Nodes → Pods → Containers showing absolute & % requested, limited, actual, and **available headroom**. |
| **VPA / Goldilocks Right-Sizing Advisor** | P2 | Goldilocks | Display Guaranteed (`target`) & Burstable (`lower`/`upper`) recs from existing VPAs or local Metrics Server history, with 1-click patch preview. |
| **GPU / TPU / Accelerator & DRA View** | P2 | `ktop` | Surface `nvidia.com/gpu`, `amd.com/gpu`, `google.com/tpu`, and Dynamic Resource Allocation (`ResourceSlices`/`ResourceClaims`). |
| **Pressure Stall (PSI) & CFS Throttling Indicators** | P2 | `ktop` | Surface CPU/Mem/I/O contention and throttling rates when Prometheus/cAdvisor metrics are available. |
| **Guided Simplified Workload Creation Form** | P2 | Portainer CE | Optional quick-deploy form (image, ports, env, volume, replicas, ingress) generating clean YAML behind the scenes. |

### 5.4 Networking & Traffic
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| Services, Endpoints, **EndpointSlices**, Ingresses, IngressClasses, NetworkPolicies | P0 | All IDEs | Clearly flag Services with **0 ready endpoints** or unmatched selectors. |
| **Gateway API First-Class Support** (`GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TCPRoute`, `TLSRoute`, `ReferenceGrant`) | P1 | Freelens ext, modern K8s | Native route visualization linking Gateway → HTTPRoute → Service → Pods. |
| **NetworkPolicy Reachability Visualizer** | P2 | Kubevious, Octant | Show ingress/egress allow/deny rules affecting a selected Pod/Namespace (detect isolated or accidentally exposed pods). |
| **Built-in HTTP Load Benchmark (`hey`-style)** | P2 | k9s (`Ctrl+b`) | Quick latency/RPS burst test against any port-forwarded Service/Pod with p50/p95/p99 summary. |
| **Live Traffic Flow Overlay (Cilium/Hubble, Istio, Kube-Service)** | P2 | Radar, KubeSphere | Read existing Hubble/Istio telemetry to overlay live request rate, error rate, and latency onto topology edges. |
| **Optional Kubeshark Companion Integration** | P2 | Kubeshark | Detect installed Kubeshark or launch `kubeshark tap` externally for eBPF L4/L7 decrypted HTTP/gRPC/Kafka/Postgres inspection and PCAP export. |

### 5.5 Storage & Config / Secrets
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| ConfigMaps, Secrets, PersistentVolumes (PV), PersistentVolumeClaims (PVC), StorageClasses, VolumeSnapshots | P0 | All IDEs | Show bound/unbound status, reclaim policy, access modes, and mounted-by pod references. |
| **Inline Secret Decoder Toggle (`x`) & Copy Value** | P0 | k9s, Freelens | Base64 decode/re-encode seamlessly in a safe viewer (masked by default with per-key eye reveal + TLS cert expiry parsing for `kubernetes.io/tls`!). |
| **TLS Certificate Expiry Inspector** | P1 | Kubevious / cert-manager | Parse X.509 certs inside `kubernetes.io/tls` secrets and `cert-manager` CRDs; badge soon-to-expire/expired certs. |
| **Reverse Reference / "Used By" Links** | P1 | Kubevious | On any ConfigMap, Secret, PVC, or ServiceAccount, list every Pod/Workload mounting or referencing it—and flag **orphaned/unused** objects. |
| **Safe ConfigMap/Secret Key-Value Form Editor** | P1 | Freelens, Rancher | Edit individual keys with auto base64 encoding for Secrets and diff preview before save. |
| **External Secrets Operator (ESO) Awareness** | P2 | Freelens ext | Surface `ExternalSecret` / `ClusterSecretStore` sync status & errors natively when CRD exists. |
| **PVC Usage Gauges & Pod Volume Browser** | P2 | Freelens, `ktop` | Show actual disk % used via kubelet stats/Prometheus; browse mounted files via exec helper if authorized. |

### 5.6 Helm, GitOps, Operators & CRDs
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Zero-CLI Native Helm v3 Release Inspector** | P0 | Freelens, Radar | Read `sh.helm.release.v1.*` secrets directly for instant listing of releases, status, revisions, chart version, values, and rendered manifests. |
| **Helm Revision Diff & 1-Click Rollback** | P1 | Radar, Freelens | Visual diff of values and rendered manifests between any two Helm revisions, plus rollback. |
| **Helm Lifecycle Actions** (repo search, install, upgrade, uninstall, dry-run preview) | P1 | Freelens, Monokle | Invoke `helm` CLI seamlessly with live values editor & rendered-template diff before apply. |
| **Dynamic CRD Discovery & Generic Resource Browser** | P0 | All modern IDEs | Auto-group CRDs by API group; respect `additionalPrinterColumns` defined in the CRD schema for native-feeling tables! |
| **Argo CD Native Integration** (CRD-driven) | P1 | Headlamp, Radar | List `Applications` / `ApplicationSets`, show Sync/Health badges, resource tree, and trigger Refresh/Sync via standard K8s RBAC (no separate Argo token required). |
| **Flux CD Native Integration** (CRD-driven) | P1 | Headlamp, Radar | List `GitRepository`, `HelmRepository`, `OCIRepository`, `Kustomization`, `HelmRelease`; reconcile/suspend/resume + GitOps topology map. |
| **Kustomize Local Overlay Preview & Build** | P2 | Monokle | Select a local `kustomization.yaml` directory, preview rendered manifests, and diff against live cluster. |
| **Ecosystem Operator Micro-Views** (Auto-shown only when CRD exists) | P2 | Freelens, Headlamp | Tailored summary columns/status panels for **cert-manager**, **KEDA**, **Karpenter**, **CloudNativePG**, **External Secrets**, **KubeVirt**, **Prometheus Operator**. |

### 5.7 Logs, Exec, Port-Forward & Debugging
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Multi-Pod / Multi-Container Color-Coded Log Tailing (Stern-style)** | P0 | Stern, `kubetui` | Tail a Deployment/StatefulSet/DaemonSet/label selector or regex across namespaces; auto-attach new pods & detach terminated ones with unique color badges. |
| **Power Log Controls:** Previous terminated container, init container picker, timestamps toggle, relative `since` (`5m`, `1h`, `24h`), tail count, wrap toggle, autoscroll lock, fullscreen, save/export | P0 | k9s, Stern | Include **JSON log pretty-printing** & level coloring (`ERROR`, `WARN`, `INFO`). |
| **Log Search + Include / Exclude Regex Filters** | P0 | Stern, k9s | Highlight matches, jump next/prev match, filter out noisy lines (e.g., exclude `/healthz`). |
| **Copy Raw Log Lines Only** (strip pod/timestamp prefixes) | P1 | Stern (`--only-log-lines`) | Crucial for pasting JSON logs into `jq` or bug reports. |
| **Graceful Partial-Failure Handling in Multi-Stream Logs** | P1 | `kubetui` | Surface missing/forbidden pods as inline banners without aborting remaining healthy streams. |
| **Embedded Interactive Pod Shell (`exec`) & `attach`** | P0 | Freelens, k9s, Seabird | Auto-detect available shell (`bash` → `sh` → `ash`), container switcher, resize/copy/paste, split terminal tabs. |
| **Context-Scoped Local Shell Terminal** | P0 | Freelens | Terminal pre-configured with `KUBECONFIG` & active context/namespace for ad-hoc `kubectl`/`helm` commands. |
| **1-Click Ephemeral Node Shell & Debug Containers** | P1 | k9s (`nodeShell`) | Spawn privileged debug pod on a node (configurable image, auto-cleanup on exit) or attach `kubectl debug` ephemeral container to distroless pods. |
| **Unified Port-Forward Manager** | P0 | k9s (`:pf`), Freelens, Kubenav | Create/persist/auto-reconnect forwards for Pods & Services across namespaces, pick local port or random, **1-click Open in Browser**, copy URL, stop/restart. |
| **Pod Restart / CrashLoopBackOff Root-Cause Helper** | P1 | Radar, k9s | Automatically bundle `describe`, last `TerminationState` (exit code `137` OOMKilled vs `1` Error), previous container logs, and related events in one triage tab. |
| **Distributed Tracing / External Log Links** | P2 | Kubenav | Configurable deep links to Jaeger, Grafana/Loki, Elasticsearch, or Datadog pre-filled with namespace/pod/time range. |

### 5.8 Topology, XRay & Visualization
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Interactive XRay Resource Tree (`ownerReferences` + refs)** | P0 | k9s (`:xray`), `kubectl-tree` | Expandable tree from Namespace/Deployment/CRD down to ReplicaSets, Pods, Containers, plus linked ConfigMaps, Secrets, PVCs, SAs, and Services—with inline health/condition badges. |
| **Visual Topology / Resource Graph (DAG)** | P1 | Octant, Headlamp Map, Radar | Interactive zoomable node-link graph (`Ingress/Gateway → Service → Deployment → RS → Pod → Node` + configs/storage), color-coded by health. |
| **Blast Radius Highlighting** | P1 | Kubevious | Select any node (especially shared ConfigMap/Secret/SA/Role/NetworkPolicy) to dim unrelated items and illuminate every downstream/upstream impacted resource. |
| **Live Time-Series Metrics Charts & Sparklines** | P0 | Freelens, Kubenav, `ktop` | Graceful fallback chain: **Prometheus (auto-discovered via K8s API proxy) → Metrics Server → Requests/Limits**, with inline sparklines in tables and zoomed range charts in drawers. |
| **GitOps Pipeline Topology Map** | P2 | Headlamp Flux plugin, Radar | Visual flow from `Git/OCI Source → Kustomization/HelmRelease → Deployed Workloads` with sync/drift badges. |
| **Historical Config Time-Machine / State Diff** | P2 | Kubevious, Radar | Store periodic/watch snapshots locally in SQLite so users can scrub back in time and diff cluster state before vs. after an incident. |

### 5.9 Diagnostics, Linting, Security & RBAC
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Built-in Read-Only Cluster Sanitizer (Popeye Engine)** | P1 | Popeye, k9s | Pure-Rust read-only scan producing a **0–100% health score**, categorized `POP-xxx`-style checks (missing limits/probes, running as root, broken refs, orphaned objects, deprecated APIs), and user suppression rules. |
| **RBAC-Aware UI Controls** | P0 | Headlamp | Check `SelfSubjectAccessReview` (cached per GVR/namespace/verb) to gracefully hide/disable forbidden actions and show clear permission hints. |
| **RBAC Explorer & Effective Permissions Matrix ("Who Can" / "What Can I")** | P1 | Headlamp, Kubevious | Visualize `Role/ClusterRole ↔ Binding ↔ Subject` graphs; answer "which ServiceAccounts have `cluster-admin`?" or "why can't this pod read Secret X?" |
| **Pod Security Standards (PSS) & Misconfig Badges** | P1 | Monokle, Popeye | Flag privileged containers, `hostNetwork`, `hostPath`, root UID, missing `readOnlyRootFilesystem`, and automounted SA tokens right inside resource tables & drawers. |
| **Custom Policy / Guardrail Rules Engine** | P2 | Kubevious (`Kubik`), Monokle (OPA) | Validate live resources and local YAML against configurable policy packs (Pod Security, corporate labels, resource limits, allowed registries). |
| **CIS Benchmark & Vulnerability Scan Viewer** | P2 | Rancher, Trivy Operator | Read existing CIS/Trivy Operator `VulnerabilityReport` CRDs when present (no heavy built-in scanner required). |
| **Optional AI / Local LLM Troubleshooting & MCP Server** | P2 | Radar, Kubewall, Freelens | Export a local read-only **MCP server** for coding/SRE agents, plus optional pluggable local (Ollama/LMStudio) or cloud LLM "Explain Failure" button wired to pod events/logs/YAML. |

### 5.10 Extensibility, Templates & YAML Authoring
| Feature | Priority | Inspired By | Notes |
| :--- | :---: | :--- | :--- |
| **Full-Featured YAML Editor with ManagedFields Stripping** | P0 | Freelens, Seabird, Skooner | Syntax highlighting, line numbers, search/replace, fold/format, **auto-strip `metadata.managedFields`** (and noisy status toggle), and live save (`Server-Side Apply` + `--dry-run`). |
| **Diff-on-Save Preview (3-Way / Unified / Side-by-Side)** | P0 | Seabird, Monokle | Always inspect exact semantic diff before mutating a live resource; support copying sanitized YAML to clipboard or saving to disk (`Ctrl+s`). |
| **Inline Kubernetes Schema Docs & Validation** | P1 | Skooner, Monokle | Hover/sidebar OpenAPI field documentation + live schema validation errors before applying. |
| **Local Manifest Folder / Git Repo Mode & Cluster-vs-Local Diff** | P2 | Monokle | Open a local directory of YAML/Kustomize/Helm files, validate offline, and diff against any live cluster context (drift detection). |
| **Declarative Action Plugins (`plugins.toml`/`yaml`)** | P1 | k9s | Zero-runtime-cost user-defined actions (context menus + hotkeys) passing `$CONTEXT`, `$NAMESPACE`, `$NAME`, `$KIND` to local scripts/CLIs (e.g., `kubectl neat`, `stern`, `kubeshark`, custom runbooks). |
| **Dynamic Form UI from `values.schema.json` (Helm)** | P2 | Cyclops | Render friendly validated install/upgrade forms automatically for any Helm chart that ships a JSON Schema. |
| **Export & Share Bundles** | P1 | k9s (`screen-dump`), Popeye | Export sanitized resource YAML, multi-pod log archives, capacity tables (CSV/JSON), or cluster health diagnostic reports. |
| **Sandboxed WASM / Extension API** | P2 | Headlamp, Octant, Freelens | Long-term plugin story without Node.js/Electron bloat—custom views, tabs, and CRD inspectors. |

---

## 6. Top Differentiator Feature Clusters for Clustivo (Rust + Rune)

No existing open-source tool combines these six clusters in one fast, agentless native desktop binary:

1. **Speed + Dual-Mode Ergonomics ("k9s inside Freelens"):**
   Instant startup, tiny RAM footprint, 60 fps virtualized informer tables, and a **first-class GUI + keyboard command mode (`:po`, `:` palette, custom aliases, hotkeys, Error Zoom `Ctrl+z`, Read-Only prod lock, Hotbar)** so neither terminal loyalists nor GUI users compromise.
2. **Instant Root-Cause Triage Workbench:**
   Clicking any unhealthy resource opens a cohesive slide-out/split view combining **XRay / `ownerReferences` tree**, **Stern-style color-coded multi-pod log tailing** (auto-attaching/detaching, include/exclude regex, previous container, raw-line copy), **OOM/exit-code diagnostics**, **embedded `exec`/node debug shell**, and **persisted port-forwards**.
3. **True Visual Understanding & Blast Radius:**
   An interactive **DAG topology map** (`Gateway/Ingress → Service → Workload → Pod → Node` + linked configs/storage/RBAC) paired with **Kubevious-style Blast Radius highlighting** and **Argo CD / Flux GitOps lineage**—rendered smoothly on native GPU hardware via Rune without browser DOM lag.
4. **Proactive Cluster Health & Capacity Intelligence (Zero Agents):**
   Pure-Rust **Popeye-style sanitizer scoring (`0–100%` + `POP-xxx` rules)**, unified **`kube-capacity` Requests/Limits/Actual matrix**, **TLS cert expiry badges**, **orphaned resource detection**, and **graceful metrics fallback** (`Prometheus via K8s API proxy → Metrics Server → raw requests/limits`).
5. **Safe-by-Default Authoring & Native Helm/CRD Depth:**
   **Diff-on-save YAML editing** with automatic `managedFields` stripping, Server-Side Apply / dry-run preview, inline OpenAPI docs, **zero-CLI native Helm v3 secret inspection + revision diffs**, **RBAC-aware UI (`SelfSubjectAccessReview`)**, and **CRD `additionalPrinterColumns` rendering**.
6. **Future-Ready AI/MCP & Zero-Bloat Extensibility:**
   Declarative **k9s-style command plugins** from day one, an optional **read-only local MCP server** (inspired by Radar & Kubeshark) for safe AI-assisted incident diagnosis, and optional **Cyclops-style `values.schema.json` forms** and **Monokle-style local-vs-cluster drift diff** as Clustivo matures.

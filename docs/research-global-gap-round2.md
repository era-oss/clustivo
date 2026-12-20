# Global Kubernetes Tooling Competitive Research & Feature Gap Audit — Round 2 (2025–2026)

> **Research Scope:** Second-wave global competitive audit spanning **48 Kubernetes management tools** (**18 Paid / Commercial Enterprise** + **30 Open-Source Desktop, Web, TUI & `kubectl`/Krew Power Tools**) across 2025–2026 releases, compared line-by-line against Clustivo's **120-feature Master Specification** ([FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md), `F-01.1`–`F-18.6`) plus the planned **`F-19` Cross-Platform User-Space Daemon** (`clustivo --daemon`).
> **Baseline Companions:** Round 1 reports ([research-oss-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-oss-tools.md), [research-commercial-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-commercial-tools.md), [research-skopos-ide.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-skopos-ide.md)) and [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md).
> **Clean-Room Notice:** For all commercial, proprietary, and source-available / PolyForm-licensed tools (Mirantis Lens Pro/Enterprise, Aptakube, K8Studio, JetBrains Ultimate, Skopos IDE, OpenShift Console, Datadog, Komodor, CAST AI, Kubecost, CloudZero, Rancher Prime, Portainer Business, Wiz, Aqua, Snyk, Loft/vCluster, Groundcover, MetalBear MirrorD, Krust), this document records **strictly high-level concepts, public UX workflows, and feature capabilities** — zero proprietary source code, copy, or assets.
> **Date:** December 2026

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Tool-by-Tool 2025–2026 Feature Delta Table](#2-tool-by-tool-20252026-feature-delta-table)
   - [2.1 Paid / Commercial & Enterprise Tools (18)](#21-paid--commercial--enterprise-tools-18)
   - [2.2 Open-Source Desktop & Web UIs (16)](#22-open-source-desktop--web-uis-16)
   - [2.3 Open-Source TUIs, `kubectl`/Krew Power Tools & Ecosystem Standards (14)](#23-open-source-tuis-kubectlkrew-power-tools--ecosystem-standards-14)
3. [Prioritized Net-New Feature Recommendations (Local-First & Zero-Agent)](#3-prioritized-net-new-feature-recommendations-local-first--zero-agent)
   - [3.1 P0 — Must-Have High-Impact Gaps (`F-20.1`–`F-20.8`)](#31-p0--must-have-high-impact-gaps-f-201f-208)
   - [3.2 P1 — High-Value Power-User Additions (`F-21.1`–`F-21.8`)](#32-p1--high-value-power-user-additions-f-211f-218)
   - [3.3 P2 — Optional / Post-v0.1.0 Strategic Expansions (`F-22.1`–`F-22.4`)](#33-p2--optional--post-v010-strategic-expansions-f-221f-224)
   - [3.4 Summary Execution Matrix & Pure-Rust Quick Wins](#34-summary-execution-matrix--pure-rust-quick-wins)
4. [Explicitly Excluded SaaS & Anti-Pattern Features](#4-explicitly-excluded-saas--anti-pattern-features)

---

## 1. Executive Summary

### 1.1 Benchmark Totals & Competitive Standing

| Dimension | Count / Metric | Notes |
| :--- | :---: | :--- |
| **Total Global Tools Benchmarked** | **48** | **18** Paid / Commercial Enterprise + **30** Open-Source (16 Desktop/Web UIs + 14 TUI / `kubectl` / Krew / CRD tools) |
| **Clustivo Current Spec Coverage** | **120 features + `F-19` Daemon** | `113` implemented & verified (`F-01`–`F-17`), `1` partially deferred (`F-02.6` OS window tear-out), `6` in progress (`F-18` Error Logs), plus `F-19` User-Space Daemon |
| **Global Parity vs. 2025–2026 Market** | **~86% already covered** | Clustivo already surpasses every single desktop peer in breadth (4-layout GPU topology, zero-agent Reachability Matrix, Helm v3/v4, Popeye sanitizer, SSH/Coder tunnels, ACP AI, hardened MCP, fail-closed auto-updater, Error Logs, and `F-19` persistent daemon) |
| **Net-New Local-First Gaps Found** | **20** | **8 P0** (`F-20.1`–`F-20.8`) · **8 P1** (`F-21.1`–`F-21.8`) · **4 P2** (`F-22.1`–`F-22.4`) |
| **Zero-Dep Pure-Rust `clustivo-analysis` Wins** | **9 of 20 (45%)** | Nearly half of the newly discovered gaps require **zero new crates, zero network agents, and zero `tokio` I/O** — running purely over existing `ClusterSnapshot` data inside Layer 1 `clustivo-analysis` |
| **Explicitly Rejected SaaS / Anti-Patterns** | **12 categories** | Mandatory logins, telemetry, paid air-gap tiers, mandatory in-cluster agents, autonomous unapproved writes, cloud billing backends, etc. |

### 1.2 Where Clustivo Already Leads Globally (2025–2026)

Compared across all 48 tools in late 2026, Clustivo's existing 120 features + `F-19` Daemon already establish an unmatched native local-first baseline:
- **Zero-WebView Native GPU Performance:** Unlike Lens/Freelens/Monokle (Electron), Headlamp (Electron/Web), or Aptakube/Kubeli/Telescope/Skopos (Tauri WebView), Clustivo renders 100k+ row tables, 4-layout topology maps, Pod heatmaps, and `alacritty_terminal` VT100 grids natively in Rust + Rune (`wgpu`).
- **Simultaneous Multi-Cluster + Enterprise Networking:** Combines Aptakube's merged live multi-cluster tables (`F-01.4`) with SSH Bastion/Coder/SOCKS5 network profiles (`F-01.9`), cloud import wizards (`F-01.10`), and zero node caps.
- **Persistent User-Space Daemon (`F-19`):** Shares warm informer caches, port-forwards, SSH bastion tunnels, SQLite WAL state, Error Logs, and local MCP across GUI and headless CLI invocations — solving the cold-start & tunnel-drop pain common across desktop clients.
- **Hardened Zero-Telemetry Security:** Fail-closed Ed25519 Minisign auto-updater (`F-17`), auto-Production Read-Only `SafetyGuard` (`F-01.7`), OS keychain hygiene, local Error Logs with two-tier K8s secret redaction (`F-18`), and a `127.0.0.1` CSPRNG-Bearer MCP server (`F-15.3`).

### 1.3 What Round 2 Uncovered (The 5 Defining 2025–2026 Shifts)

Despite strong Round 1 coverage, global K8s tooling accelerated sharply in 2025–2026 across five areas where Clustivo has clear, high-leverage local-first gaps:

1. **Kubernetes 1.33–1.35 Native Operations:** **In-Place Pod Vertical Resizing** (`PATCH /pods/{name}/resize`, GA in K8s 1.35), **Native Sidecar** (`initContainers` with `restartPolicy: Always`, GA in 1.33), **`MutatingAdmissionPolicy`** (1.32+), **`VolumeAttributesClass`** (online CSI IOPS/throughput tuning, GA in 1.34), and **`ServiceCIDR`/`IPAddress`** (GA in 1.33) are now mainstream — yet absent from Clustivo's current spec (`F-20.5`).
2. **Graph-Correlated Security & Incident Reduction (Zero-Agent):** Industry leaders (Wiz, Aqua, K8Studio DevSec, OpenShift 4.19/4.20 Korrel8r) moved past flat lint checklists to **Toxic Combination Attack Paths** (`Public Entrypoint → Vulnerable/Privileged Workload → Over-Privileged RBAC/IAM → Unsegmented Lateral Movement`, `F-20.4`), **Alert/Event Incident Correlation** (`F-20.6`), and universal **`wgpolicyk8s.io/v1alpha2` `PolicyReport`** hubs (`F-20.3`) that unify Kyverno, Gatekeeper, Trivy, Kubescape, and Falco in one schema.
3. **Power-User `kubectl`/Krew Surgical Diagnostics:** Four beloved Krew power tools remain completely missing as native first-class views in Clustivo: **`kubectl-blame`** (`managedFields` `fieldsV1` line-by-line ownership blame + SSA conflict debugging, `F-20.1`), **`kor`** (comprehensive 20+ kind Orphaned/Unused Resource Sweeper, `F-20.2`), **`kubectl-df-pv`** (dedicated PVC disk/inode utilization dashboard with 1-click Resize, `F-20.7`), and **`kubectl-images`/`nova`/`kubectl-outdated`** (cluster image & chart inventory + opt-in freshness audit, `F-21.1`).
4. **Multi-Cluster Velocity & Day-2 Guardrails:** Saved **Multi-Cluster Workspaces** (Aptakube), **Cross-Cluster + Cross-Kind Global Search** (Karpor), **Time-Boxed Break-Glass Prod Unlock** (`F-20.8`), **Pod Startup Latency Waterfall** (`lfk`, `F-20.6`), and **Stranded Capacity / Scheduling-Blocker Analysis** (Komodor, `F-21.3`).
5. **Day-2 Operator & Local-Dev Ecosystem Parity:** **Velero DR**, **Argo Rollouts / Flagger Progressive Delivery**, **Bitnami `SealedSecrets`**, **Deep Karpenter Provisioning Lifecycle** (`F-21.4`), **k9s `views.toml` custom JSONPath columns & manual GVK registration under restricted CRD RBAC** (`F-21.5`), **Container `tail -F` / `.tar` download / `kubectl-slice` GitOps directory export** (`F-21.6`), companion **`MirrorD`/`telepresence`/`kubectl-sniff` local-dev intercept launchers** (`F-21.7`), and **AI/LLM workload CRDs** (`InferencePool`, `LeaderWorkerSet`, `KubeRay`, `F-22.1`).

---

## 2. Tool-by-Tool 2025–2026 Feature Delta Table

**Legend:**
- `F-xx.y` / `F-19` — Already covered by Clustivo's existing spec or planned `F-19` User-Space Daemon.
- **`NEW GAP (F-2x.y)`** — Net-new local-first capability recommended in Section 3.
- `EXCLUDED (§4)` — Commercial SaaS, proprietary, or agent-mandatory anti-pattern intentionally rejected.

### 2.1 Paid / Commercial & Enterprise Tools (18)

| # | Tool (2025–2026) | Signature & Newest 2025–2026 Capabilities | Clustivo Mapping / Gap Verdict |
| :-: | :--- | :--- | :--- |
| 1 | **Mirantis Lens Desktop / Pro / Ent** | Lens Prism RBAC-scoped AI copilot; Security Center (Trivy Operator CVEs, misconfigs, RBAC, SBOM); Smart Terminal (`kubectl` version match); Hotbar/Catalog; Prometheus charts; Helm/OCI; Teamwork/Spaces; Lens Desktop Kube (`k0s`); mandatory Lens ID login | `F-01.2`, `F-01.5`, `F-08.5`, `F-10.4`, `F-12.1`–`F-12.2`, `F-13.6`, `F-15.2`, `F-16.4`; Spaces SaaS relay, Lens ID & bundled `k0s` → `EXCLUDED (§4)` |
| 2 | **Aptakube** | Simultaneous multi-cluster merged tables; **saved Multi-Cluster Workspaces**; **time-boxed Protected/Read-Only temporary unlock**; **Container Files tab w/ `tail -F` follow & multi-file `.tar` archive download**; inline CPU/Mem req & limit columns; **Argo Rollouts** scheduling condition support; cross-cluster diff; Windows ARM64; 5-node free cap | `F-01.4`, `F-01.7`, `F-05.7`, `F-06.5`, `F-07.1`, `F-09.1`, `F-17.7`; **`NEW GAP (F-20.8)`** Workspaces + timed break-glass unlock; **`NEW GAP (F-21.6)`** `tail -F` + `.tar` download/upload; **`NEW GAP (F-21.4)`** Argo Rollouts; 5-node cap → `EXCLUDED (§4)` |
| 3 | **K8Studio (v3/v4)** | CloudMaps™ spatial namespace islands & purpose regions (5k+ workloads); **DevSec Public-Entrypoints map overlay & workload risk tags (`escape-host`, `privilege-sa`, `cluster-escalation`, `read-secrets`)**; Helm manager (3k+ line YAML editor); Object Topology tab; Events Timeline; RBAC Subject Tree; paid Airtight offline SKU | `F-06.3`, `F-11.1`–`F-11.3`, `F-11.8`, `F-12.1`–`F-12.2`, `F-13.1`, `F-13.3`; **`NEW GAP (F-20.4)`** DevSec public-entrypoint overlay & attack-path risk chaining; paid Airtight license → `EXCLUDED (§4)` |
| 4 | **JetBrains Kubernetes Plugin (Ultimate)** | Live cluster/CRD schema sync (up to K8s v1.37); Helm template preview & `values.schema.json`; Kustomize build preview & related-patch tracking; live local-vs-cluster diff; ephemeral `kubectl debug` presets; **Skaffold / MirrorD / Telepresence** traffic-intercept & local debugging plugins | `F-06.4`, `F-06.7`, `F-06.9`, `F-08.4`, `F-12.5`; **`NEW GAP (F-21.7)`** companion `MirrorD` / `telepresence` local-dev intercept launchers; full Go-template IDE refactoring → `EXCLUDED (§4)` |
| 5 | **Skopos IDE (v0.21.0, clean-room concepts)** | Unified kubeconfig catalog w/ nested folders & auth/TLS badges; AWS/Azure/GCP import wizards; named HTTP/SOCKS5/SSH/Coder tunnels; 4-layout Resource Map; Node Topology; static `NetworkPolicy`/Cilium Reachability Matrix; DCGM GPU metrics; `/openapi/v3` docs + 36 templates; ACP approval-first AI agents | `F-01.1`–`F-01.10`, `F-02.1`, `F-03.2`–`F-03.3`, `F-04.2`, `F-04.4`, `F-04.7`, `F-06.1`–`F-06.8`, `F-10.1`, `F-10.4`–`F-10.5`, `F-11.1`–`F-11.7`, `F-13.3`, `F-15.2`; PolyForm source/assets & web server SKU → `EXCLUDED (§4)` |
| 6 | **Red Hat OpenShift Console (4.18–4.20)** | Unified console perspective (4.19+); **Incident Detection & Alert-Storm Correlation (COO / Korrel8r)** grouping cascading alerts into root-cause incidents; OpenShift Lightspeed (MCP + inline charts + causal RCA evidence); Developer Topology; OperatorHub; PromQL & Alerts | `F-02.5`, `F-05.6`, `F-10.5`, `F-10.7`, `F-11.1`, `F-15.2`–`F-15.3`; **`NEW GAP (F-20.6)`** Agentless Alert/Event Incident Correlation; in-cluster COO/Perses platform → `EXCLUDED (§4)` |
| 7 | **Datadog Kubernetes Explorer** | High-density live Container/Pod tile heatmap; native OpenTelemetry Collector ingestion; Golden Signals (CFS throttling, OOMKill wall); Bits AI conversational dashboards & automated anomaly remediation | `F-10.5`, `F-11.6`, `F-13.2`, `F-15.2`; SaaS ingestion, Bits AI autonomous remediation & OTel cloud backend → `EXCLUDED (§4)` |
| 8 | **Komodor (KAOP)** | Unified Change Timeline (RS/Helm/GitOps/Events); deterministic triage playbooks; **Proactive Stranded Capacity & Scheduling-Blocker Analyzer** (conflicting PDBs, rigid anti-affinity, unevictable workloads); 50+ specialist AI SRE agents w/ approval gates; PodMotion live migration | `F-11.8`, `F-13.2`, `F-14.3`, `F-15.2`; **`NEW GAP (F-21.3)`** Stranded Capacity & Scheduling-Blocker Diagnostics; SaaS agent & autonomous PodMotion → `EXCLUDED (§4)` |
| 9 | **CAST AI** | Autonomous GPU autoscaling & OMNI Compute; Spot interruption fallbacks; **In-Place Pod Vertical Resizing** (zero-restart `resize` subresource); Container Live Migration; Cluster Hibernation; Karpenter coexistence; OpsPilot AI | `F-04.4`–`F-04.5`, `F-14.1`, `F-14.3`; **`NEW GAP (F-20.5)`** manual diff-gated In-Place Pod Vertical Resize (`pods/resize`); **`NEW GAP (F-22.1)`** idle-GPU efficiency attribution; autonomous mutating autoscaler agent → `EXCLUDED (§4)` |
| 10 | **Kubecost 3.0 (IBM) & CloudZero** | ClickHouse-backed multi-cloud cost allocation; **GPU Cost & Utilization Efficiency Tracking**; MCP server & Claude Code FinOps plugin; unit-economics & AI/LLM token spend attribution; NLP FinOps queries | `F-14.1`–`F-14.2`, `F-15.3`; **`NEW GAP (F-22.1)`** GPU utilization/idle-waste FinOps attribution; ClickHouse/SaaS cloud billing ingestion → `EXCLUDED (§4)` |
| 11 | **SUSE Rancher Prime** | Fleet multi-cluster GitOps matrix; K3k virtual-cluster GPU multi-tenancy; SUSE Virtualization (KubeVirt); NeuVector composite security score; MCP AI Agent Crews w/ human approval | `F-01.11`, `F-05.6`, `F-12.4`, `F-13.1`, `F-15.2`–`F-15.3`; management cluster & hosted observability → `EXCLUDED (§4)` |
| 12 | **Portainer Business 3.0** | Kubernetes-first 3.x rewrite; specialized Operations / IDP / AI-Run consoles; bidirectional low-code forms; write activity audit; Talos/Sidero Omni provisioning; OIDC/LDAP shadow accounts | `F-02.5`, `F-06.6`, `F-06.9`; server-side platform, provisioning & shadow-account sync → `EXCLUDED (§4)` |
| 13 | **Wiz / Aqua / Snyk Container** | **Attack Path & Toxic Combination Graph Analysis** (internet exposure + CVE/privileged pod + over-privileged RBAC/Cloud IAM + missing egress NetPol); SBOM tracking; runtime eBPF image drift detection | `F-13.1`, `F-13.3`, `F-13.5`–`F-13.6`, `F-16.3`; **`NEW GAP (F-20.4)`** Agentless Toxic Combination & Attack Path Graph Analyzer; SaaS CNAPP & kernel runtime agent → `EXCLUDED (§4)` |
| 14 | **Loft / vCluster (v4.5 / v0.30+)** | Private Nodes & Standalone vClusters; PV snapshots; CRD Resource Proxy; AI GPU tenancy; `vind` (vCluster in Docker); virtual-cluster sleep/wakeup lifecycle | `F-01.14`; **`NEW GAP (F-22.3)`** vCluster host↔virtual lineage & opt-in local CLI sleep/wakeup/snapshot companion; commercial control-plane platform → `EXCLUDED (§4)` |
| 15 | **Groundcover** | Zero-code Flora eBPF kernel telemetry (metrics, logs, traces); automatic Postgres/ClickHouse DB query correlation; LLM token telemetry; BYOC host-based pricing | `F-07.4`, `F-10.5`, `F-11.10`; mandatory kernel eBPF DaemonSet & BYOC storage backend → `EXCLUDED (§4)` |
| 16 | **MetalBear MirrorD** *(CLI binary lowercase)* | Process-level syscall hooking to run local code inside remote pod context; safe traffic mirroring & `--steal` with HTTP header/path filters; Team Queue Splitting (SQS/Kafka) & DB branching | **`NEW GAP (F-21.7)`** opt-in local MetalBear MirrorD CLI intercept/mirror launcher in embedded terminal; paid Team queue-splitting/DB-branching operator → `EXCLUDED (§4)` |
| 17 | **Krust** | Native desktop client; OS keychain credential hygiene; auto-reconnecting port-forwards w/ stable local DNS; Argo CD resource trees; local AI agent troubleshooting; dual GUI/TUI | `F-01.8`, `F-02.2`, `F-02.4`, `F-09.2`, `F-12.3`, `F-15.2`, `F-19`; separate standalone TUI binary → `EXCLUDED (§4)` |
| 18 | **AWS EKS / GKE / AKS Consoles** | Managed node pool grouping; GKE proactive Upgrade Pre-checks; EKS Auto Mode / Pod Identity / Access Entries; GKE Workload Identity; AKS Workload ID & maintenance windows | `F-01.10`, `F-04.5`, `F-13.4`–`F-13.5`; cloud-provider-only infra provisioning & IAM control plane → `EXCLUDED (§4)` |

### 2.2 Open-Source Desktop & Web UIs (16)

| # | Tool (2025–2026) | Signature & Newest 2025–2026 Capabilities | Clustivo Mapping / Gap Verdict |
| :-: | :--- | :--- | :--- |
| 19 | **Freelens (v2.0 / v2.1)** | ESM/Vite/React 19 rewrite; HTTP/2; **YAML Theme Engine (8 built-in themes: Dracula, Catppuccin, Ayu, Solarized, High Contrast + import/export + custom accent color)**; **`MutatingAdmissionPolicy`** tracking; **manual CRD/custom-resource access when global CRD `list` is RBAC-forbidden**; combined pod logs; ephemeral containers; cert secret details; v2 extension credential store | `F-01.5`, `F-05.4`, `F-05.8`, `F-07.1`, `F-08.4`, `F-12.1`, `F-16.1`; **`NEW GAP (F-20.3)`** `MutatingAdmissionPolicy`; **`NEW GAP (F-21.5)`** manual GVK registration under restricted CRD RBAC; **`NEW GAP (F-21.8)`** importable theme packs + custom accent; JS/Node extension runtime → `EXCLUDED (§4)` |
| 20 | **Headlamp + CNCF Plugins** | SIG UI official successor; **Projects** (v0.35+); AI Assistant plugin; **Karpenter provisioning & pending-pod lifecycle plugin**; cert-manager plugin; **Flux + Flagger progressive delivery & Map View**; Prometheus/OpenCost/Hubble; strict RBAC-driven UI | `F-01.13`, `F-05.6`, `F-11.1`, `F-12.3`–`F-12.4`, `F-13.3`, `F-14.2`, `F-15.2`; **`NEW GAP (F-21.4)`** Flagger progressive delivery + deep Karpenter `NodePool`→`NodeClaim`→Pending-Pod lifecycle; in-cluster multi-user web server → `EXCLUDED (§4)` |
| 21 | **Seabird** | Native Go + GTK 4 desktop client; inline diff-on-save YAML editor; embedded API docs; native VTE terminal; Metrics Server | `F-06.4`, `F-06.7`, `F-08.1`–`F-08.2`, `F-10.4` *(Full parity + surpassed)* |
| 22 | **Kubenav (v5.4–v5.6)** | K8s v1.36 compatibility; **`tls-server-name` kubeconfig SNI preservation**; AWS SSO pagination; multi-doc SSA apply; 1-click port-forward to browser; Prometheus/Jaeger/ES plugins | `F-01.8`, `F-06.10`, `F-07.4`, `F-09.1`, `F-10.4`; **`NEW GAP (F-21.8)`** explicit `tls-server-name` SNI preservation across kubeconfig & SSH bastion profiles; mobile iOS/Android app → `EXCLUDED (§4)` |
| 23 | **Karpor (KusionStack)** | **Cross-Cluster + Cross-Kind Global Search** across all connected clusters simultaneously; automatic multi-cluster sync; compliance posture insights; interactive topology; natural-language search | `F-01.4`, `F-01.11`, `F-03.6`, `F-11.1`, `F-13.1`; **`NEW GAP (F-20.8)`** Cross-Cluster + Cross-Kind Global Search Index; in-cluster management server → `EXCLUDED (§4)` |
| 24 | **Cyclops UI** | Dynamic forms from Helm `values.schema.json`; GitHub/OCI template registry; Module resource rollup & rollback | `F-12.2`, `F-12.5`; in-cluster Module CRD controller → `EXCLUDED (§4)` |
| 25 | **Meshery (v1.0, CNCF Incubating)** | Semantic infrastructure knowledge graph; topology-aware AI governance diffs; Helm generation; multi-load-generator benchmarking | `F-09.3`, `F-11.1`, `F-15.2`; server-side Meshery control plane → `EXCLUDED (§4)` |
| 26 | **Devtron (v2.0)** | KubeVirt VMs & GPU workload scheduling; FinOps; Argo CD + Flux + progressive delivery; Agentic SRE | `F-04.7`, `F-05.6`, `F-12.3`–`F-12.4`, `F-14.1`–`F-14.2`; **`NEW GAP (F-21.4)`** progressive delivery; **`NEW GAP (F-22.1)`** AI/GPU workload visibility; in-cluster platform → `EXCLUDED (§4)` |
| 27 | **Kuboard (v4)** | Multi-cluster microservice web UI (`kuboard-agent`), RBAC, EN/ZH localization | `F-01.3`, `F-01.13`, `F-16.2`; in-cluster agent server → `EXCLUDED (§4)` |
| 28 | **KubeSphere** | Multi-tenant Cluster/Workspace/Project hierarchy; Istio service mesh governance; unified observability & auditing | `F-01.13`, `F-11.10`, `F-10.5`; heavy in-cluster platform & CI pipelines → `EXCLUDED (§4)` |
| 29 | **KubeView** | Real-time SSE topological node map linking Pods to ConfigMaps/Secrets via env-var ref tracing; health color-coding | `F-11.1`–`F-11.2` *(Full parity + surpassed via 4-layout GPU canvas)* |
| 30 | **Telescope** | Rust/Tauri native desktop IDE + high-speed log explorer w/ MCP & AKS integration | `F-01.10`, `F-07.1`–`F-07.3`, `F-15.3` *(Full parity + zero WebView)* |
| 31 | **Skyhook Radar (`skyhook-io/radar`)** | Single Go binary local-first UI; ownership topology; SQLite event/change timeline; Argo CD/Flux; Helm diff; live Hubble/Istio traffic; **`wgpolicyk8s.io` PolicyReport** visibility; built-in MCP server | `F-11.1`, `F-11.8`, `F-11.10`, `F-12.1`, `F-12.3`–`F-12.4`, `F-15.3`; **`NEW GAP (F-20.3)`** `wgpolicyk8s.io/v1alpha2` PolicyReport Hub |
| 32 | **Monokle** | Shift-left local YAML/Kustomize/Helm preview & drift diff; 100+ OPA/Rego policy rules; **Automated Quick-Fix suggestions** for manifest misconfigurations; SARIF export | `F-06.9`, `F-13.7`; **`NEW GAP (F-22.2)`** Diff-Gated Safe Auto-Fix Quick-Actions for sanitizer & compliance findings |
| 33 | **Kubevious** | App-centric hierarchy; blast-radius highlighting; Kubik guardrail DSL; Time-Machine config diff | `F-11.1`–`F-11.2`, `F-11.9`, `F-13.7` *(Full parity + agentless)* |
| 34 | **Pixie (OSS) & 2025–2026 Native Clients (`PodSteer`, `kubeNimbus`, `lfk`, `Kubeli`)** | Pixie: zero-code eBPF PXL tracing; `PodSteer`/`Kubeli`: native desktop + local MCP; `kubeNimbus`: NativeAOT ~150ms triage findings quoting exact YAML fields; **`lfk`: Pod Startup Latency Waterfall Timeline** | `F-13.2`, `F-15.3`, `F-19`; **`NEW GAP (F-20.6)`** Pod Startup Latency Waterfall Timeline (`Created → Scheduled → ImagePull → Init → Ready`); Pixie kernel DaemonSet → `EXCLUDED (§4)` |

### 2.3 Open-Source TUIs, `kubectl`/Krew Power Tools & Ecosystem Standards (14)

| # | Tool / Ecosystem Standard | Signature & Power-User Capabilities | Clustivo Mapping / Gap Verdict |
| :-: | :--- | :--- | :--- |
| 35 | **k9s (v0.40–v0.60)** | `:command`, aliases, hotkeys, Error Zoom, Pulses, XRay, Popeye, HTTP benchmarks (`benchmarks.yaml`), plugins (`plugins.yaml`), **custom per-GVK table columns (`views.yaml` w/ JSONPath + `T`/`N`/`W` flags)**, custom skins, `scale-daemonsets` | `F-02.2`, `F-02.4`, `F-03.4`, `F-09.3`, `F-10.2`, `F-11.3`, `F-13.1`, `F-15.1`, `F-16.1`; **`NEW GAP (F-21.5)`** Declarative `views.toml` custom JSONPath columns + wide/numeric/time flags |
| 36 | **kdash & kubetui (Rust TUIs)** | Lightweight Rust TUIs; column-aware regex filters; multi-ns log streaming w/ partial-error notices; custom label columns | `F-03.2`, `F-03.5`, `F-07.1`, `F-07.3` *(Full parity + GPU GUI)* |
| 37 | **`kor` (Orphaned Resource Detector)** | Scans **20+ K8s resource kinds** (ConfigMaps, Secrets, Services, PVCs, PVs, HPAs, PDBs, Ingresses, Roles, ClusterRoles, Bindings, ServiceAccounts, StorageClasses, NetworkPolicies, PriorityClasses, 0-replica Workloads, completed Jobs, empty ReplicaSets, unused CRDs), honors `kor/used` annotations, quantifies reclaimed storage/objects | `F-05.4` & `F-13.1` *(partial: only basic CM/Secret/PVC/Role findings)* → **`NEW GAP (F-20.2)`** Dedicated 20+ Kind Orphaned & Unused Resource Sweeper |
| 38 | **`kubectl-blame` (`managedFields`)** | Parses `.metadata.managedFields` (`fieldsV1` `f:`/`k:`/`v:` trees) to render `git blame`-style per-line field manager ownership, operation, timestamp, and SSA conflict attribution | `F-06.3` *(strips `managedFields`, does not parse or display ownership)* → **`NEW GAP (F-20.1)`** `managedFields` Field-Ownership Blame & SSA Conflict Inspector |
| 39 | **`kubectl-images`, `FairwindsOps/nova` & `kubectl-outdated`** | Cluster-wide container image inventory (registry/tag/digest/skew/workload mapping) + checking OCI registries & Helm chart repos for outdated versions and digest drift | `F-12.1`, `F-13.1` *(`:latest` rule only)* → **`NEW GAP (F-21.1)`** Image & Helm Chart Inventory + Opt-In Freshness / Tag-Skew Audit |
| 40 | **`kubectl-df-pv`** | Unix `df -h`-style table of all PVCs showing mounted Pod, Node, StorageClass, Capacity, Used, Available, `% Used`, and `Inodes %` via kubelet stats | `F-05.2`, `F-10.5` *(scattered metrics, no unified `df-pv` view)* → **`NEW GAP (F-20.7)`** Dedicated `df-pv` Storage & PVC Disk-Free Capacity Dashboard w/ 1-Click Resize |
| 41 | **`kubescape` & `FairwindsOps/polaris`** | Structured compliance scorecards mapping cluster state to **NSA-CISA Hardening Guide**, **CIS Kubernetes Benchmark**, and **MITRE ATT&CK Containers** with control IDs & remediation | `F-13.1`, `F-13.7` *(generic `CLV-xxx` & custom packs, no framework scorecard)* → **`NEW GAP (F-21.2)`** NSA-CISA / CIS / MITRE ATT&CK Compliance Scorecard |
| 42 | **`goldilocks` & VPA** | Guaranteed (`target`) & Burstable (`lower`/`upper`) right-sizing recommendations from VPA CRDs + patch snippets | `F-14.1` *(Covered)* + enhanced by **`NEW GAP (F-20.5)`** In-Place Pod Vertical Resizing |
| 43 | **`keda` & `karpenter` Autoscaling** | `ScaledObject`/`ScaledJob` trigger lag & HPA status; Karpenter `NodePool`→`NodeClaim`→Pending-Pod provisioning/consolidation/drift | `F-04.5`, `F-05.6` *(basic summary rows)* → **`NEW GAP (F-21.4)`** Deep Karpenter Provisioning Lifecycle & KEDA/HPA scaling diagnostics |
| 44 | **`velero` (Backup / Restore)** | `Backup`, `Restore`, `Schedule`, `BackupStorageLocation` (BSL health & read-only toggle), `VolumeSnapshotLocation`; trigger manual backup/restore | **Not covered** → **`NEW GAP (F-21.4)`** Auto-Activated Velero Disaster Recovery Micro-View |
| 45 | **`kubevirt` (VMs on K8s)** | `VirtualMachine` / `VirtualMachineInstance` power actions (start/stop/restart/migrate) & console links | `F-05.6` *(Covered)* |
| 46 | **`kyverno` / `gatekeeper` (`wgpolicyk8s.io`)** | Standard CNCF WG-Policy `PolicyReport` & `ClusterPolicyReport` CRDs unifying Kyverno, Gatekeeper, Trivy, Kubescape, and Falco violations | **Not covered** → **`NEW GAP (F-20.3)`** Universal `wgpolicyk8s.io/v1alpha2` Policy Reports Hub |
| 47 | **`cert-manager`, `external-secrets` & `sealed-secrets`** | `Certificate`/`Issuer`/`Order`/`Challenge`; `ExternalSecret`/`SecretStore` sync; **Bitnami `SealedSecret` (`bitnami.com/v1alpha1`) decrypt status & `kubeseal` encryption** | `F-05.4`, `F-05.6` *(cert-manager & ESO covered; `SealedSecret` missing)* → **`NEW GAP (F-21.4)`** Bitnami `SealedSecrets` Micro-View + local `kubeseal` helper |
| 48 | **`kubectl-sniff`, `kubectl-slice`, `telepresence` & K8s 1.33–1.35 / SIG AI CRDs** | Pod PCAP capture (`kubectl-sniff`); GitOps multi-doc YAML splitter (`kubectl-slice`); service intercept (`telepresence`); **K8s 1.33–1.35** (`InPlacePodVerticalScaling`, Native Sidecars, `VolumeAttributesClass`, `ServiceCIDR`); **AI CRDs** (`InferencePool`, `LeaderWorkerSet`, `KubeRay`) | **`NEW GAP (F-20.5)`** K8s 1.33–1.35 primitives; **`NEW GAP (F-21.6)`** `kubectl-slice` GitOps dir export; **`NEW GAP (F-21.7)`** `telepresence`/`kubectl-sniff` launchers; **`NEW GAP (F-22.1)`** AI/LLM CRD micro-views |

---

## 3. Prioritized Net-New Feature Recommendations (Local-First & Zero-Agent)

All **20 recommendations** below strictly preserve Clustivo's architectural invariants ([AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md)):
- **Strict 9-Crate Acyclic DAG** (`clustivo-analysis` remains 100% pure in-memory with zero `tokio`/I/O; Layer 1 crates never depend on each other or `clustivo-core`; `clustivo-gui` never imports Layer 1 crates directly).
- **Zero-Telemetry, Local-First, Agentless Posture** (zero accounts, zero phone-home, zero mandatory in-cluster agents; optional external lookups only on explicit user click).
- **`SafetyGuard` Enforcement** (every cluster mutation honors `global_read_only`, per-cluster `read_only`, and Production confirmation gates).

---

### 3.1 P0 — Must-Have High-Impact Gaps (`F-20.1`–`F-20.8`)

#### `F-20.1` — `managedFields` Field-Ownership Blame & SSA Conflict Inspector (`:blame`)
- **Fits Existing Pillar:** Pillar `3.6` (Inspector Drawer, YAML & Server-Side Apply) or new Pillar `3.20`
- **Inspired By:** `kubectl-blame` (`knight42/kubectl-blame`), `kubectl-fieldlord`, Kubernetes Server-Side Apply (`fieldsV1`)
- **Why It Matters to Real Kubernetes Engineers:** When GitOps (`argocd-application-controller`), Helm, HPA, Karpenter, and manual `kubectl`/`clustivo` edits fight over the same Deployment or ConfigMap, engineers waste huge amounts of time figuring out *which controller* owns `spec.replicas` or overwrote an annotation — and why an SSA apply failed with `Apply failed with 1 conflict`. Today Clustivo hides `managedFields` to reduce clutter (`F-06.3`), leaving this goldmine unused. A toggleable **Blame Gutter** inside the YAML Viewer (identical to `git blame` in an IDE) shows manager name, operation (`Apply`/`Update`), subresource, and last-modified timestamp on every line, with color-coded manager pills and an SSA Conflict Breakdown card.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/ops.rs`): Add `YamlBlameLine { line_no, manager, operation, subresource, timestamp_epoch_ms }`, `FieldOwnershipSummary`, and `CoreCommand::ComputeYamlBlame { key }` / `CoreEvent::YamlBlameReady`.
  - `clustivo-analysis` (`src/blame.rs`, **100% pure in-memory**): Parse `metadata.managedFields[*].fieldsV1` (`f:`, `k:{...}`, `v:`, `.: {}`) against the rendered canonical YAML/JSON tree to attribute every YAML line to its owning manager(s) and highlight conflicting fields.
  - `clustivo-core`: Wire `ComputeYamlBlame` using the full object fetched via `clustivo-k8s` (`FetchResourceFull` raw JSON already preserves `managedFields`).
  - `clustivo-i18n` + `clustivo-gui`: Add a **`Blame`** toggle pill in the Inspector YAML tab (`views/inspector.rs`) rendering a compact gutter beside `CodeView` + manager filter chips and SSA conflict callout.
- **Effort:** `S`

#### `F-20.2` — Comprehensive Orphaned & Unused Resource Sweeper (`:kor` / `:orphans`)
- **Fits Existing Pillar:** Pillar `3.13` (Cluster Sanitizer & Hygiene)
- **Inspired By:** `yonahd/kor`, Popeye, Kubevious
- **Why It Matters to Real Kubernetes Engineers:** Real production clusters accumulate hundreds of stale ConfigMaps, old Helm-leftover Secrets, unattached PVCs still accruing cloud EBS/PD storage charges, orphaned Services with empty selectors, dead HPAs/PDBs pointing to deleted Deployments, stale `Completed`/`Failed` Jobs, empty `0`-replica ReplicaSets, unused Roles/ClusterRoles/ServiceAccounts, and obsolete CRDs. Clustivo's `F-13.1` currently surfaces only basic ConfigMap/Secret/PVC/Role findings mixed into the Popeye score. A dedicated **Orphan Sweeper** cross-references **20+ resource kinds**, honors `kor/used: "true"` and user ignore rules, tallies reclaimable PVC GiB and object counts, and enables safe, selective `SafetyGuard`-gated deletion (with YAML backup export before delete!).
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/sanitizer.rs` / `src/ops.rs`): Add `OrphanedResourceEntry { key, category, reason, reclaimable_storage_bytes, age_ms }`, `OrphanSweepReport`, `CoreCommand::ScanOrphanedResources { cluster_id, namespace, include_kinds }`, `CoreEvent::OrphanedResourcesReady`.
  - `clustivo-analysis` (`src/orphans.rs`, **100% pure in-memory**): Full 20+ kind reference graph over `&ClusterSnapshot` (Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, ConfigMaps, Secrets, Services, Ingresses/HTTPRoutes, PVCs, PVs, StorageClasses, HPAs, PDBs, NetworkPolicies, ServiceAccounts, Roles, ClusterRoles, RoleBindings, ClusterRoleBindings, PriorityClasses, CRDs) honoring `kor/used` / `clustivo.dev/keep` annotations.
  - `clustivo-core`: Execute scan over cached snapshot (reusing `F-19` warm daemon store when available); selective delete routes strictly through `SafetyGuard` + SQLite audit trail.
  - `clustivo-i18n` + `clustivo-gui`: Dedicated `:orphans` / `:kor` tab with kind summary chips, reclaimable storage banner, multi-select checkboxes, YAML backup export, and Read-Only-safe confirmation modal.
- **Effort:** `M`

#### `F-20.3` — Universal Policy Reports Hub (`wgpolicyk8s.io/v1alpha2`) & `MutatingAdmissionPolicy`
- **Fits Existing Pillar:** Pillar `3.5` (`F-05.8` Admission) & Pillar `3.13` (Security / Policy)
- **Inspired By:** Kyverno, Policy Reporter UI, Skyhook Radar, OPA Gatekeeper, Kubescape, Trivy Operator, Falco, Freelens v2.1 (`MutatingAdmissionPolicy`)
- **Why It Matters to Real Kubernetes Engineers:** Rather than building separate proprietary UIs for every admission/policy engine, the CNCF Policy Working Group standardized **`wgpolicyk8s.io/v1alpha2` `PolicyReport` and `ClusterPolicyReport`**. Kyverno, Trivy Operator, Kubescape, and Falco adapters all write directly to this schema. Adding one native read-only Policy Reports Hub (plus Gatekeeper `Constraint`/`ConstraintTemplate` audit counts and Kubernetes 1.32+ CEL **`MutatingAdmissionPolicy`** inside `F-05.8`) gives platform engineers a single pass/fail/warn compliance dashboard AND surfaces policy violations inline inside every Pod/Deployment Inspector Drawer — with zero extra agents.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust Parser Win:**
  - `clustivo-types` (`src/intelligence.rs`): Add `PolicyReportSummary`, `PolicyReportFinding { policy, rule, source, category, severity, result, message, target }`, extend `WebhookKind` with `MutatingAdmissionPolicy` & `MutatingAdmissionPolicyBinding`, add `CoreCommand::InspectPolicyReports` / `CoreEvent::PolicyReportsReady`.
  - `clustivo-analysis` (`src/policy_reports.rs` + `src/webhooks.rs`, **100% pure in-memory**): Parse `wgpolicyk8s.io/v1alpha2` `PolicyReport`/`ClusterPolicyReport`, Kyverno `ClusterPolicy`/`Policy`, and Gatekeeper `Constraint` `status.violations`; extend `analyze_webhooks` for `MutatingAdmissionPolicy` CEL inspection.
  - `clustivo-k8s` + `clustivo-core`: Auto-discover & watch `wgpolicyk8s.io` / `constraints.gatekeeper.sh` / `MutatingAdmissionPolicy` CRDs/APIs when present; index findings per `ObjectKey` so Inspector Drawer shows inline policy badges.
  - `clustivo-i18n` + `clustivo-gui`: Policy Reports view (`:policies` / `:policyreports`) grouped by source (`kyverno`, `trivy`, `kubescape`, `gatekeeper`) and severity, plus inline drawer badge section.
- **Effort:** `M`

#### `F-20.4` — Agentless Attack Path & Toxic Combination Graph Analyzer + DevSec Map Overlay
- **Fits Existing Pillar:** Pillar `3.11` (Topology) & Pillar `3.13` (Security Center)
- **Inspired By:** Wiz (Attack Paths & Toxic Combinations), Aqua Security, Snyk Container, K8Studio v4 (DevSec Public Entrypoints & Risk Tags)
- **Why It Matters to Real Kubernetes Engineers:** Flat security tables with 400 medium/high lint findings cause alert fatigue. Security and SRE teams care about **toxic combinations** — multi-hop chains that actually enable compromise: e.g., *Internet-exposed `Ingress`/`Gateway`/`LoadBalancer` → Pod running privileged/root or carrying Critical Trivy CVEs → mounted ServiceAccount bound to `cluster-admin`/`secrets:get`/`pods/exec` or AWS IRSA admin role → zero egress `NetworkPolicy` allowing lateral pivot*. Clustivo *already* has all four underlying graphs (`topology.rs`, `reachability.rs`, `rbac.rs`, `cloud_iam.rs`, plus Trivy `VulnerabilityReport` CRDs)! Chaining them in pure Rust delivers Wiz/K8Studio-grade attack path visibility **100% offline and agent-free**.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/intelligence.rs` & `src/topology.rs`): Add `AttackPathRiskTag` (`PublicEntrypoint`, `HostEscape`, `PrivilegedSa`, `ClusterEscalation`, `SecretReadAccess`, `CloudIamRole`, `NoEgressNetPol`, `CriticalCve`), `AttackPathChain { id, severity, score, hops: Vec<ObjectKey>, risk_tags, summary, remediation }`, `AttackPathReport`, and `TopologyOverlayMode::DevSecAttackSurface`.
  - `clustivo-analysis` (`src/attack_paths.rs`, **100% pure in-memory**): Compose existing `topology`, `reachability`, `rbac`, `cloud_iam`, and optional Trivy CRD summaries into ranked multi-hop toxic-combination chains and per-node DevSec badges.
  - `clustivo-core`: Expose `CoreCommand::AnalyzeAttackPaths { cluster_id, namespace }` / `CoreEvent::AttackPathsReady`.
  - `clustivo-i18n` + `clustivo-gui`: Add a **`DevSec Overlay`** toggle on the GPU Topology Canvas (`views/topology_canvas.rs`) highlighting public entrypoints and red attack-path edges, plus a ranked Attack Paths panel inside Security Center (`:attackpaths`).
- **Effort:** `M`

#### `F-20.5` — Native Kubernetes 1.33–1.35 Primitives: In-Place Pod Vertical Resizing (`pods/resize`), Native Sidecars, `VolumeAttributesClass` & `ServiceCIDR`
- **Fits Existing Pillar:** Pillar `3.4` (Workloads) & Pillar `3.5` (Networking / Storage)
- **Inspired By:** Kubernetes 1.33–1.35 GA releases, CAST AI (In-Place Pod Resizing), Kubenav v5.6
- **Why It Matters to Real Kubernetes Engineers:** Kubernetes 1.33–1.35 shipped four major production GA primitives that every modern 2026 cluster runs:
  1. **In-Place Pod Vertical Resizing (`InPlacePodVerticalScaling`, GA in 1.35):** Operators can increase or decrease CPU/Memory requests & limits on a running Pod (`PATCH /api/v1/namespaces/{ns}/pods/{name}/resize`) **without restarting stateful workloads, caches, or long-running jobs**, while watching `status.resize` (`Proposed` / `InProgress` / `Deferred` / `Infeasible`) and `allocatedResources`.
  2. **Native Sidecars (GA in 1.33):** `initContainers` with `restartPolicy: Always` run for the Pod's entire lifetime (Istio/Envoy, log shippers, Vault Agent); displaying them cleanly with a **`Sidecar`** badge distinct from one-shot init containers prevents constant triage confusion.
  3. **`VolumeAttributesClass` (`storage.k8s.io/v1`, GA in 1.34):** Enables online CSI IOPS/throughput tier upgrades on bound PVCs without detaching volumes.
  4. **`ServiceCIDR` & `IPAddress` (`networking.k8s.io/v1`, GA in 1.33):** Core multi-CIDR Service IP pool visibility and exhaustion awareness.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types`: Add `PodContainerResizeSpec`, `PodResizeStatus`, `ContainerRoleKind` (`Main | Init | Sidecar | Ephemeral`), `CoreCommand::ResizePodInPlace { key, container_resizes, dry_run }` (classified as `is_cluster_mutation() == !dry_run`) and `CoreCommand::UpdatePvcVolumeAttributesClass`.
  - `clustivo-k8s`: Implement `PATCH .../pods/{name}/resize` subresource call with cluster API capability detection (clean explanation if cluster <1.33 or feature disabled) and `VolumeAttributesClass`/`ServiceCIDR` discovery mapping.
  - `clustivo-analysis`: Classify `initContainers` with `restartPolicy == "Always"` as `ContainerRoleKind::Sidecar` in `triage.rs`/`capacity.rs`; flag `status.resize == "Infeasible" | "Deferred"` in `triage.rs`; integrate in-place resize eligibility into `rightsizing.rs`.
  - `clustivo-core`: Enforce `SafetyGuard` (Read-Only lock, Prod confirmation, SQLite audit log) on `ResizePodInPlace`.
  - `clustivo-i18n` + `clustivo-gui`: Add **"Resize In-Place"** dialog on Pod drawer + Rightsizing tab (showing `restartPolicy` per resource, allocated vs. actual, live `status.resize` chip), **`Sidecar`** pills in container lists, and `VolumeAttributesClass`/`ServiceCIDR` sidebar entries.
- **Effort:** `M`

#### `F-20.6` — Pod Startup Latency Waterfall Timeline & Alert/Event Incident Correlation
- **Fits Existing Pillar:** Pillar `3.10` (Observability) & Pillar `3.11` (Timeline) & Pillar `3.13` (Pod Triage)
- **Inspired By:** `lfk` (Pod Startup Timeline), `kubeNimbus` (field-quoted triage findings), Red Hat OpenShift 4.19/4.20 (Incident Detection / Korrel8r alert-storm grouping)
- **Why It Matters to Real Kubernetes Engineers:** Two high-frequency incident questions are painfully slow to answer today:
  1. **"Why did this Pod take 55s to become Ready?"** — A horizontal **Pod Startup Waterfall** breaks down exact durations for `Pending/Scheduling → VolumeAttach → ImagePull → InitContainers → ContainerStart → ReadinessProbe → Ready` purely from `pod.status.conditions`, container timestamps, and `Pulling`/`Pulled`/`Created`/`Started` Events.
  2. **"Which of these 38 firing alerts & warning events is the ACTUAL root cause?"** — During an outage (e.g., Node `NotReady` or broken ConfigMap), cascading Prometheus alerts, Pod `CrashLoopBackOff`, and `Unhealthy` events flood the screen. Grouping correlated alerts + events + failing workloads into collapsed **Incidents** (by time window + `TopologyGraph` owner/service/node edges) turns an alert storm into 1–3 actionable root-cause incident cards.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/sanitizer.rs` & `src/topology.rs`): Add `PodStartupPhase { phase_name, start_ms, duration_ms, detail, bottleneck }`, `PodStartupWaterfall`, `CorrelatedIncident { id, severity, root_candidate: Option<ObjectKey>, title, first_seen_ms, last_seen_ms, affected_resources, alerts, warning_events }`.
  - `clustivo-analysis` (`src/startup_waterfall.rs` & `src/incidents.rs`, **100% pure in-memory**): Compute per-Pod startup waterfall phases from Pod JSON + correlated Events; implement graph + temporal-window incident clustering over `ClusterSnapshot` + `PrometheusAlert`s + `TopologyGraph`.
  - `clustivo-core`: Attach `PodStartupWaterfall` inside `ResourceFullLoaded` for Pods; expose `CoreCommand::BuildIncidents { cluster_id, namespace }` / `CoreEvent::IncidentsReady`.
  - `clustivo-i18n` + `clustivo-gui`: Render compact horizontal Waterfall bar inside Pod Inspector Drawer (`views/inspector.rs`) and an **Incidents** rollup section at the top of Cluster Pulse (`:pulse`) & Events (`:ev`).
- **Effort:** `M`

#### `F-20.7` — Dedicated `df-pv` Storage & PVC Disk-Free Capacity Dashboard (with 1-Click Resize)
- **Fits Existing Pillar:** Pillar `3.5` (`F-05.2` Storage) & Pillar `3.10` (`F-10.3` Capacity)
- **Inspired By:** `kubectl-df-pv`, Grafana Cloud Persistent Storage Observability, `ktop` Storage tab
- **Why It Matters to Real Kubernetes Engineers:** Full persistent volumes silently crash PostgreSQL, Kafka, Prometheus, and Elasticsearch pods in production. While Clustivo already polls kubelet `nodes/proxy/stats/summary` (`F-04.4`) and Prometheus volume metrics (`F-10.5`), engineers have no single `df -h`-style view joining every bound `PersistentVolumeClaim` with its mounted Pod, Node, `StorageClass`, `allowVolumeExpansion`, **Capacity vs. Used vs. Available bytes**, **`% Full` progress bar**, and **Inode `%`**. Putting all of that into a dedicated `:dfpv` / **Storage › Volume Usage** view with amber (≥80%) / red (≥90%) fullness alerts and an inline 1-click **Resize PVC** button (`F-05.2`) turns storage monitoring into instant remediation.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/metrics.rs`): Add `PvcDiskUsageRow { pvc_key, pod_name, node_name, storage_class, volume_attributes_class, allow_expansion, capacity_bytes, used_bytes, available_bytes, used_percent, inodes_used_percent, source: MetricsSourceKind }`, `CoreCommand::ComputePvcDiskUsage`, `CoreEvent::PvcDiskUsageReady`.
  - `clustivo-k8s`: Reuse existing kubelet `/api/v1/nodes/{node}/proxy/stats/summary` (`KubeletVolumeStat`) with Prometheus `kubelet_volume_stats_*` fallback and graceful per-node RBAC note.
  - `clustivo-analysis` (`src/capacity.rs`): Pure-Rust join of `PVC` + `PV` + `StorageClass` + `Pod` mounts + `KubeletVolumeStat` sorted by `% Used` descending.
  - `clustivo-core`, `clustivo-i18n`, `clustivo-gui`: Add `:dfpv` command & **Storage › Disk Usage** table with inline utilization bars, inode pills, and 1-click Safe PVC Resize button.
- **Effort:** `S`

#### `F-20.8` — Saved Multi-Cluster Workspaces, Cross-Cluster Global Search & Time-Boxed Break-Glass Prod Unlock
- **Fits Existing Pillar:** Pillar `3.1` (`F-01.4`, `F-01.7`) & Pillar `3.3` (`F-03.6`)
- **Inspired By:** Aptakube (Workspaces & temporary Protected Context unlock), Karpor (Cross-Cluster + Cross-Kind Global Search)
- **Why It Matters to Real Kubernetes Engineers:** Platform engineers routinely juggle 10–30 clusters across environments and need three missing daily-driver capabilities:
  1. **Saved Multi-Cluster Workspaces:** Define named cluster groups (e.g., *"Payments Fleet (US+EU)"*, *"Local + Staging"*) persisted in `config.toml` so 1 click or `Cmd/Ctrl+K` connects and scopes all clusters in the workspace simultaneously.
  2. **Cross-Cluster + Cross-Kind Global Search (`:find` / `Cmd/Ctrl+Shift+F`):** Today `F-01.4` merges *one selected kind* across clusters and `F-03.6` (`:all`) sweeps *one cluster*. A unified global search index queries **all connected clusters × all cached kinds** at once (e.g., find every Deployment, CronJob, Pod, and Secret referencing `redis:7.2` or `payments-db` across 6 clusters in <20 ms).
  3. **Time-Boxed Break-Glass Prod Unlock:** Today unlocking a Production Read-Only cluster (`F-01.7`) requires flipping a permanent setting that engineers inevitably forget to re-enable. Offering a **Temporary Unlock (5m / 15m / 30m)** with a prominent amber countdown pill in the toolbar and automatic re-lock on expiry (plus audit entry!) dramatically improves both safety and incident-response speed.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/config.rs` & `src/command.rs`): Add `ClusterWorkspaceDef { id, name, cluster_ids, default_namespaces, color }`, `BreakGlassUnlock { cluster_id, expires_at_epoch_ms, reason }`, `GlobalSearchQuery` / `GlobalSearchHit`, and commands `ActivateWorkspace`, `GlobalSearchAcrossClusters`, `UnlockClusterTemporarily` / `RelockCluster`.
  - `clustivo-analysis` (`src/sweep.rs`): Pure-Rust cross-cluster + cross-kind inverted/DSL search across `&[ClusterSnapshot]` reusing `ColumnFilterExpr` (`F-03.2`).
  - `clustivo-core` (`src/safety.rs` & `src/real.rs`): Enforce deadline-checked break-glass state inside `SafetyGuard` (auto-expiring even if GUI timer is paused; recorded in SQLite audit trail; shared across GUI & CLI when running via `F-19` Daemon!).
  - `clustivo-i18n` + `clustivo-gui`: Workspace switcher chips in Hotbar/Palette, global search view (`Cmd/Ctrl+Shift+F`), and toolbar countdown pill (`Unlocked 04:32 · Re-lock`) with 1-click immediate lock.
- **Effort:** `M`

---

### 3.2 P1 — High-Value Power-User Additions (`F-21.1`–`F-21.8`)

#### `F-21.1` — Cluster Container Image & Helm Chart Inventory + Opt-In Freshness / Tag-Skew Audit
- **Fits Existing Pillar:** Pillar `3.12` (Helm) & Pillar `3.13` (Security / Hygiene)
- **Inspired By:** `kubectl-images`, `FairwindsOps/nova`, `kubectl-outdated`
- **Why It Matters to Real Kubernetes Engineers:** Answering *"Which images and versions are actually running in prod right now, and where do we have 4 divergent versions of `busybox`/`nginx`/`cert-manager`?"* requires ugly `kubectl get pods -o jsonpath` one-liners. Splitting this cleanly into an **instant 100% offline inventory** (zero outbound calls!) plus an **explicit user-clicked "Check Upstream Freshness"** action honors Clustivo's zero-telemetry air-gap posture while delivering full `kubectl-images` + `nova` + `kubectl-outdated` parity.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Offline Core = Pure-Rust In-Memory (`clustivo-analysis/src/images.rs`):** Extract every container/init/sidecar/ephemeral image (`registry`, `repository`, `tag`, `digest`, `pull_policy`, owning workloads, pod count), flag **mutable tags**, **missing digests**, **cross-namespace version skew** (same repo running multiple tags), and correlate deployed Helm charts.
  - **Opt-In Online Check (`clustivo-k8s` / `clustivo-helm`):** Triggered *only* by explicit user button (`CoreCommand::CheckOutdatedImagesAndCharts`, blocked offline with clear toast): queries OCI registry manifests (`rustls-platform-verifier`, optional local `~/.docker/config.json` read-only auth, SSRF-safe) and configured Helm repo indexes to show current vs. latest SemVer.
  - `clustivo-types` + `clustivo-core` + `clustivo-i18n` + `clustivo-gui`: Dedicated **Images & Freshness** (`:images`) table + CSV/JSON export.
- **Effort:** `M`

#### `F-21.2` — NSA-CISA, CIS Benchmark & MITRE ATT&CK Hardening Compliance Scorecard
- **Fits Existing Pillar:** Pillar `3.13` (`F-13.1`, `F-13.7`)
- **Inspired By:** `kubescape` (ARMO / CNCF Incubating), `FairwindsOps/polaris`, Rancher CIS Benchmark
- **Why It Matters to Real Kubernetes Engineers:** During SOC 2, ISO 27001, PCI-DSS, or internal security reviews, engineers are asked for compliance against named frameworks (**NSA-CISA Kubernetes Hardening Guide**, **CIS Kubernetes Benchmark Section 5**, **MITRE ATT&CK for Containers**), not bespoke lint IDs. Mapping API-evaluable Kubernetes controls into structured, offline compliance scorecards with per-control IDs, pass/fail ratios, affected resources, and OASIS SARIF 2.1.0 / CSV / Markdown export gives teams instant audit readiness without installing Kubescape operators.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/intelligence.rs`): Add `ComplianceFramework` (`NsaCisa | CisK8sApi | MitreAttackContainers`), `ComplianceControlResult { control_id, title, section, severity, passed_count, failed_count, failed_resources, remediation }`, `ComplianceScorecard`.
  - `clustivo-analysis` (`src/compliance.rs`, **100% pure in-memory**): Evaluate ~35–45 high-signal API-visible controls across Pods, Workloads, RBAC, NetworkPolicies, Secrets, and ServiceAccounts; reuse `export_sarif_2_1_0` (`policy.rs`) for CI export.
  - `clustivo-core` + `clustivo-i18n` + `clustivo-gui`: Add Compliance Scorecard tab inside Security Center (`:compliance`) + headless CLI `--compliance nsa-cisa` flag (`F-16.5`).
- **Effort:** `M`

#### `F-21.3` — Stranded Capacity & Scheduling-Blocker Diagnostics
- **Fits Existing Pillar:** Pillar `3.10` (`F-10.3` Capacity) & Pillar `3.14` (`F-14.3` Reliability)
- **Inspired By:** Komodor (Proactive Capacity Intelligence & Stranded Capacity), Karpenter consolidation diagnostics
- **Why It Matters to Real Kubernetes Engineers:** Clusters routinely sit at 35% CPU utilization yet refuse to scale down nodes or schedule new pods. The culprits are invisible in raw tables: PDBs with `disruptionsAllowed == 0` (e.g., `minAvailable: 1` on a 1-replica deployment), pods annotated `cluster-autoscaler.kubernetes.io/safe-to-evict: "false"` or `karpenter.sh/do-not-disrupt: "true"`, local `emptyDir`/`hostPath` pods pinning under-utilized nodes, or unschedulable `Pending` pods failing node taints/affinity/topologySpreadConstraints. Surfacing an exact per-node **Node-Eviction Blocker** & **Pending-Pod Fit Matrix** solves hours of head-scratching in seconds.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust In-Memory Win (Zero External Deps!):**
  - `clustivo-types` (`src/metrics.rs`): Add `SchedulingBlockerKind` (`BlockingPdb | DoNotDisruptAnnotation | LocalStoragePin | RigidAntiAffinity | TaintMismatch | InsufficientCpuMemGpu | UnboundPvc`), `StrandedCapacityFinding`, `PendingPodFitReport`.
  - `clustivo-analysis` (`src/scheduling.rs`, **100% pure in-memory**): Evaluate node taints vs. pod tolerations, nodeSelector/affinity, allocatable headroom, PDB `disruptionsAllowed`, and disruption annotations directly on `&ClusterSnapshot`.
  - `clustivo-core` + `clustivo-i18n` + `clustivo-gui`: Surface findings inside Capacity Matrix (`:cap`), Node Inspector Drawer, and Pending Pod Triage Cards (`F-13.2`).
- **Effort:** `S`

#### `F-21.4` — Expanded Auto-Activated Operator Micro-Views: Velero DR, Progressive Delivery (`Argo Rollouts` / `Flagger`), Bitnami `SealedSecrets` & Deep Karpenter Lifecycle
- **Fits Existing Pillar:** Pillar `3.5` (`F-05.6` Ecosystem Operators) & Pillar `3.12` (GitOps)
- **Inspired By:** Velero, Argo Rollouts, Flux Flagger, Bitnami Sealed Secrets, Headlamp Karpenter & Flux plugins, Aptakube
- **Why It Matters to Real Kubernetes Engineers:** Clustivo's `F-05.6` currently covers 8 operators (`cert-manager`, `KEDA`, `Karpenter`, `CNPG`, `ESO`, `KubeVirt`, `OLM`, `Prometheus Operator`), leaving three ubiquitous production operator ecosystems without native views and leaving Karpenter/KEDA at basic table rows:
  1. **Velero (`velero.io/v1`):** Backup/Restore/Schedule health, `BackupStorageLocation` availability (`ReadOnly` DR toggle), failed backup warnings, and 1-click **"Backup Now from Schedule"**.
  2. **Progressive Delivery (`Argo Rollouts` `argoproj.io/v1alpha1` & `Flagger` `flagger.app/v1beta1`):** Visual Canary step progress & traffic weight (`20% → 50% → 100%`), Blue-Green active/preview services, `AnalysisRun` metric status, and `SafetyGuard`-gated **Promote / Promote Full / Abort / Retry** actions.
  3. **Bitnami `SealedSecrets` (`bitnami.com/v1alpha1`):** Decryption/sync error surfacing, scope (`strict`/`namespace-wide`/`cluster-wide`), plus opt-in local `kubeseal` helper to seal a new key without touching plaintext Git files.
  4. **Deep Karpenter & KEDA:** Correlate `NodePool` → `NodeClaim` → provisioning/consolidation/drift reasons → matching Pending Pods; show KEDA `ScaledObject` trigger lag & HPA conditions.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/intelligence.rs` & `src/command.rs`): Extend `OperatorKind` (`Velero`, `ArgoRollouts`, `Flagger`, `SealedSecrets` — 12 total operators), add `ProgressiveDeliveryAction` (`Promote | PromoteFull | Abort | Retry`) & `VeleroTriggerBackup` commands (all `is_cluster_mutation() == true`).
  - `clustivo-analysis` (`src/operators.rs`): Pure-Rust extractors for the 4 new operator families + Karpenter `NodePool`↔`NodeClaim`↔Pending-Pod join.
  - `clustivo-k8s` + `clustivo-core`: CRD patch/create handlers (`SafetyGuard` + SQLite audit) and optional local `kubeseal` CLI bridge (`command_no_window`).
  - `clustivo-i18n` + `clustivo-gui`: Auto-activated operator cards & Canary/Blue-Green progress bars inside `views/operators.rs` and Inspector Drawer.
- **Effort:** `M`

#### `F-21.5` — Declarative Custom JSONPath Table Columns (`views.toml`) & Manual GVK Registration for Restricted-RBAC CRDs
- **Fits Existing Pillar:** Pillar `3.3` (`F-03.5`, `F-03.7`) & Pillar `3.5` (`F-05.5`)
- **Inspired By:** k9s (`views.yaml` custom JSONPath columns w/ `T`/`N`/`W` flags), Freelens v2.0 (manual CRD access when global CRD listing is forbidden)
- **Why It Matters to Real Kubernetes Engineers:** Two major power-user friction points in enterprise clusters:
  1. `F-03.5` promotes only `metadata.labels`/`annotations` to columns; platform teams routinely want custom JSONPath columns per GVK (e.g., `IMAGE:$.spec.containers[0].image`, `CLASS:$.spec.ingressClassName`, `PHASE:$.status.phase`, or numeric/time-formatted CRD fields) persisted in `views.toml` — and Clustivo *already* has a zero-dep pure-Rust RFC 9535 JSONPath engine in `clustivo-analysis/src/sweep.rs`!
  2. In multi-tenant enterprise clusters, developers frequently get `403 Forbidden` when listing cluster-scoped `CustomResourceDefinition` objects, yet *do* have namespace-scoped `get/list/watch` permissions on their team's CRDs (e.g., `cert-manager.io/v1/Certificate` or `argoproj.io/v1alpha1/Rollout`). Allowing manual pinned GVKs per cluster lets them browse and watch those resources seamlessly.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/config.rs`): Add `CustomViewColumnDef { header, jsonpath, format_hint: Text | Number | Duration, wide_only }`, `CustomGvkViewConfig`, and `ClusterUserSettings.pinned_gvks: Vec<ResourceKindRef>`.
  - `clustivo-platform` (`src/store.rs`): Atomic TOML persistence for `views.toml` (also exportable inside `WorkspacePresetBundle` `F-16.4`).
  - `clustivo-analysis` (`src/sweep.rs`): Evaluate configured `CustomViewColumnDef` columns via existing `eval_jsonpath` when projecting rows.
  - `clustivo-k8s` + `clustivo-core`: Merge `pinned_gvks` into `DiscoveryCache` whenever `Discovery::run_aggregated` cannot list CRDs.
  - `clustivo-i18n` + `clustivo-gui`: Column configurator popover + **"Wide Mode"** toggle (`w`) + Settings → Custom GVKs form.
- **Effort:** `S`

#### `F-21.6` — Enhanced Container File Browser (`tail -F`, Multi-File `.tar` Download/Upload) & `kubectl-slice` GitOps Directory Export
- **Fits Existing Pillar:** Pillar `3.5` (`F-05.7`) & Pillar `3.6` (`F-06.10`)
- **Inspired By:** Aptakube (Files tab w/ `tail -F` & multi-file `.tar` archive download), `kubectl-slice`
- **Why It Matters to Real Kubernetes Engineers:**
  1. Debugging on-disk app logs, heap dumps, or generated config files inside containers often needs live file tailing (`tail -F /var/log/app.log`) and downloading an entire directory as a `.tar` archive (or uploading a test config file in dev clusters) rather than single-file `cat`.
  2. Migrating a manually managed namespace or Helm release into GitOps requires splitting a multi-document YAML export into clean, `Neat`-stripped individual files (`<namespace>/<kind>/<name>.yaml`) — currently done with `kubectl-slice` + `kubectl-neat`.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types`: Extend `CoreCommand` with `TailContainerFile`, `DownloadContainerTarArchive` (read-only/exec-gated), `UploadContainerFile` (`is_cluster_mutation() == true`), and `ExportSlicedGitOpsDirectory { cluster_id, scope, output_dir, template_pattern }`.
  - `clustivo-k8s` + `clustivo-core`: Stream `tail -F` over existing non-interactive exec channel (bounded ring buffer & cancel token); stream bounded `tar cf -` (size/path-traversal capped!) for multi-file downloads; enforce `SafetyGuard` on uploads.
  - `clustivo-analysis` (`src/snapshot_diff.rs`): Pure-Rust `slice_manifests_to_paths` splitting multi-doc YAML + `NeatYaml` stripping with safe filename sanitization (rejecting `..`/absolute paths).
  - `clustivo-platform` + `clustivo-i18n` + `clustivo-gui`: Atomic directory write with overwrite guard; Files tab `Follow` toggle, multi-select Download `.tar`, and Export Menu → **"Export as GitOps Directory (Sliced)"**.
- **Effort:** `S`

#### `F-21.7` — Companion Local-Dev Traffic-Intercept & Packet-Capture Launchers (`MirrorD` / `telepresence` / `kubectl-sniff`)
- **Fits Existing Pillar:** Pillar `3.8` (Terminal & Debugging) & Pillar `3.9` (Port-Forward)
- **Inspired By:** JetBrains K8s Plugins (`MirrorD` & `Telepresence`), MetalBear `MirrorD`, Ambassador `Telepresence`, `kubectl-sniff`
- **Why It Matters to Real Kubernetes Engineers:** Port-forwarding (`F-09`) solves *local → cluster* access, but modern microservice development equally needs *cluster → local* traffic mirroring/interception (running a local service binary under your debugger while receiving real staging cluster traffic, env vars, and DNS) or live pod PCAP packet capture (`kubectl-sniff`). Clustivo must **never** bundle or auto-install privileged in-cluster agents — instead, detecting locally installed MetalBear MirrorD, `telepresence`, or `kubectl-sniff` binaries and offering pre-wired, context-scoped 1-click actions (running cleanly in Clustivo's embedded terminal tab with `SafetyGuard` Prod protection!) bridges the inner dev loop with zero bloat.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/ecosystem.rs` & `src/command.rs`): Add `LocalDevCompanionTool` (`MirrorD | Telepresence | KubectlSniff`), `DetectedDevCompanion`, `LaunchDevCompanionSpec { tool, cluster_id, namespace, target_kind, target_name, mode, http_header_filter, local_port, command }`.
  - `clustivo-platform` (`src/process.rs`): Probe user `PATH` (using hydrated macOS login `PATH` & `command_no_window`) for installed companions; strictly read-only discovery, zero auto-downloads.
  - `clustivo-core`: Gate traffic-steal / `telepresence intercept` / `kubectl-sniff` via `SafetyGuard` (blocked under Read-Only; Prod confirmation required); launch inside an isolated context-scoped `TerminalTarget::LocalContextShell` (`clustivo-terminal`) with safe argv (zero shell injection!).
  - `clustivo-i18n` + `clustivo-gui`: Contextual **"Local Dev / Intercept"** menu on Deployment/Service/Pod drawers when a companion binary is detected locally.
- **Effort:** `S`

#### `F-21.8` — Importable Community Theme Packs (`themes.toml`), Custom Accent Swatches & Kubeconfig `tls-server-name` SNI Preservation
- **Fits Existing Pillar:** Pillar `3.16` (`F-16.1` Theming) & Pillar `3.1` (`F-01.8`–`F-01.9` Auth & Tunnels)
- **Inspired By:** Freelens v2.1 (8 YAML themes: Dracula, Catppuccin, Ayu, Solarized + custom accent picker + import/export), Kubenav v5.5–v5.6 (`tls-server-name` SNI preservation)
- **Why It Matters to Real Kubernetes Engineers:**
  1. Engineers spend 8+ hours a day in their Kubernetes IDE; supporting beloved developer palettes (Catppuccin Mocha/Latte, Dracula, Solarized, Nord) plus user-importable TOML theme packs and custom accent swatches (while preserving WCAG AA/AAA semantic badge contrast guards!) drives daily-driver adoption.
  2. Preserving kubeconfig's `cluster.tls-server-name` (TLS SNI override) cleanly across direct connections AND SSH bastion / local-port-forwarded tunnels prevents frustrating `CertificateNotValidForName` errors on private corporate clusters accessed via `127.0.0.1` tunnels.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types` (`src/config.rs`): Add `CustomThemeSpec`, `AppConfig.custom_accent_hex: Option<String>`, and `ClusterUserSettings.tls_server_name_override: Option<String>`.
  - `clustivo-k8s` (`src/pool.rs`): Honor kubeconfig `tls-server-name` and `tls_server_name_override` explicitly when constructing `kube::Config` + `rustls` TLS connectors over SOCKS5/SSH bastion profiles.
  - `clustivo-platform`: Load/validate/export user theme packs from `<config_dir>/themes/*.toml`.
  - `clustivo-i18n` + `clustivo-gui` (`src/theme.rs`): Map validated theme tokens into `ClustivoTheme` with automatic contrast guardrails and Settings → Personalization import/export + accent swatch picker.
- **Effort:** `S`

---

### 3.3 P2 — Optional / Post-v0.1.0 Strategic Expansions (`F-22.1`–`F-22.4`)

#### `F-22.1` — Cloud-Native AI / LLM Workload Micro-Views (`InferencePool`, `LeaderWorkerSet`, `KubeRay`) & Idle-GPU Waste Attribution
- **Fits Existing Pillar:** Pillar `3.4` (`F-04.7` DRA/GPU) & Pillar `3.14` (`F-14.2` FinOps)
- **Inspired By:** Kubernetes SIG Network (`Gateway API Inference Extension`), `LeaderWorkerSet` (LWS), `KubeRay`, Kubecost 3.0 GPU Tracking, CAST AI GPU Efficiency, Devtron 2.0
- **Why It Matters to Real Kubernetes Engineers:** GPU nodes cost $10k–$40k+/month, and 2025–2026 AI clusters standardized on three open CNCF/SIG APIs: **`InferencePool`** (KV-cache-aware LLM routing), **`LeaderWorkerSet`** (multi-node distributed LLM serving), and **`KubeRay`** (`RayCluster`/`RayJob`/`RayService`). Auto-activating tailored views when those CRDs exist — and correlating `dcgm-exporter` GPU utilization (<10% idle GPU waste alerts!) with GPU instance reference pricing in FinOps (`F-14.2`) — makes Clustivo the premier native IDE for AI platform teams without requiring any proprietary agents.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-types`: Add `OperatorKind::{InferenceExtension, LeaderWorkerSet, KubeRay}` and GPU waste fields in `RightsizingRecommendation` / `LocalPricingConfig`.
  - `clustivo-analysis` (`src/operators.rs` & `src/capacity.rs`): Pure-Rust CRD extractors for `InferencePool`, `LeaderWorkerSet` (leader↔worker group health), and `RayCluster`/`RayJob`, plus idle-GPU waste calculator when DCGM metrics are present.
  - `clustivo-core` + `clustivo-i18n` + `clustivo-gui`: Auto-activated AI/ML section under Operators & GPU Idle Waste badges inside FinOps/Capacity views.
- **Effort:** `M`

#### `F-22.2` — Diff-Gated Safe Auto-Fix Quick-Actions for Sanitizer & Compliance Findings
- **Fits Existing Pillar:** Pillar `3.13` (`F-13.1`, `F-13.7`) & Pillar `3.6` (`F-06.4`)
- **Inspired By:** Monokle (Auto-Fix suggestions), Popeye, Polaris
- **Why It Matters to Real Kubernetes Engineers:** Reading a finding like *"Container `api` missing `allowPrivilegeEscalation: false` and `readOnlyRootFilesystem: true`"* is helpful, but generating a deterministic, minimal strategic-merge YAML patch that opens directly in Clustivo's `DiffView` + `--dry-run=All` + SSA approval modal (or copies cleanly as a GitOps PR patch) turns diagnosis into 2-click safe remediation — strictly preserving Clustivo's zero-autonomous-mutation guarantee.
- **Clustivo 9-Crate Architectural Mapping:**
  - **Pure-Rust Patch Generator (`clustivo-analysis/src/autofix.rs`):** Deterministic patch builders for safe, well-defined rules (`securityContext` hardening, `automountServiceAccountToken: false`, `imagePullPolicy`, adding missing resource requests/limits templates, removing stale finalizers).
  - `clustivo-types` + `clustivo-core` + `clustivo-gui`: Wire **"Preview Fix Diff"** button on supported Sanitizer (`F-13.1`) and Compliance (`F-21.2`) rows directly into existing `DryRunApplyYaml` + `DiffView` + `SafetyGuard` apply flow (plus "Copy Patch YAML" in Read-Only mode).
- **Effort:** `M`

#### `F-22.3` — vCluster Host↔Virtual Lineage & Opt-In Local CLI Lifecycle Companion
- **Fits Existing Pillar:** Pillar `3.1` (`F-01.14` Local Dev Badges)
- **Inspired By:** Loft / vCluster (v4.5 / v0.30+ & `vind`)
- **Why It Matters to Real Kubernetes Engineers:** Teams running multi-tenant `vCluster` environments often lose track of which host cluster/namespace owns which virtual kubeconfig context, or want a quick way to pause/sleep idle dev vClusters and check PV snapshot status. Recognizing vCluster host↔virtual metadata purely from existing labels/contexts and delegating opt-in pause/resume to the user's local `vcluster` CLI adds clean tenant clarity without any platform lock-in.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-analysis` (`src/local_dev.rs`): Correlate host-cluster vCluster StatefulSets/Services with discovered kubeconfig contexts (`vcluster_<name>_<ns>_<host>`).
  - `clustivo-core` + `clustivo-platform` + `clustivo-gui`: Display linked host↔virtual badges in Catalog/Topology and opt-in `vcluster pause`/`resume` CLI trigger (`command_no_window`, dev/non-RO gated).
- **Effort:** `S`

#### `F-22.4` — Full Sandboxed WASM Extension Runtime (`wasmtime`) & Daemon-Backed Persistent Background Notifications (`F-19` Synergy)
- **Fits Existing Pillar:** Pillar `3.15` (`F-15.4` WASM ABI) & Planned Pillar `3.19` (`F-19` User-Space Daemon)
- **Inspired By:** Headlamp / Freelens extension ecosystems (reimagined with zero Node.js), Radar / K8s desktop alert workflows
- **Why It Matters to Real Kubernetes Engineers:** Completing the capability-scoped `wasmtime` execution sandbox behind `F-15.4`'s existing ABI v1 validator lets platform teams ship custom internal CRD cards/columns in Rust/Go/TinyGo with sub-millisecond startup and strict memory/fuel limits. Pairing this with `F-19`'s persistent user-space daemon unlocks optional **local OS desktop notifications** (zero cloud push servers!) for critical events (Node `NotReady`, Prod `CrashLoopBackOff` spike, Firing Prometheus Alert, TLS Cert <7d expiry) even while the GUI window is closed.
- **Clustivo 9-Crate Architectural Mapping:**
  - `clustivo-core` (`src/wasm_runtime.rs` behind optional Cargo feature + `src/daemon/notifications.rs`): Fuel- and memory-bounded read-only WASM host ABI; daemon-side threshold watcher emitting `CoreEvent::DesktopAlertTriggered`.
  - `clustivo-platform` + `clustivo-gui`: Native OS notification bridge (opt-in per cluster, quiet hours, zero outbound network) and WASM card mount points in Inspector/Custom Views.
- **Effort:** `L`

---

### 3.4 Summary Execution Matrix & Pure-Rust Quick Wins

| ID | Priority | Proposed Feature | Pure-Rust `clustivo-analysis` Core? | Primary Crates Touched | Effort |
| :---: | :---: | :--- | :---: | :--- | :---: |
| `F-20.1` | **P0** | `managedFields` Field-Ownership Blame & SSA Conflict Inspector (`:blame`) | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-20.2` | **P0** | 20+ Kind Orphaned & Unused Resource Sweeper (`:kor` / `:orphans`) | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-20.3` | **P0** | Universal `wgpolicyk8s.io/v1alpha2` Policy Reports Hub & `MutatingAdmissionPolicy` | **Yes (parser/eval)** | `types`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-20.4` | **P0** | Agentless Attack Path & Toxic Combination Graph + DevSec Map Overlay | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-20.5` | **P0** | K8s 1.33–1.35 Primitives: In-Place Pod Resize (`pods/resize`), Native Sidecars, `VolumeAttributesClass`, `ServiceCIDR` | Partial | `types`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-20.6` | **P0** | Pod Startup Latency Waterfall Timeline & Alert/Event Incident Correlation | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-20.7` | **P0** | Dedicated `df-pv` Storage & PVC Disk-Free Capacity Dashboard w/ 1-Click Resize | Partial | `types`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-20.8` | **P0** | Saved Multi-Cluster Workspaces, Cross-Cluster Global Search & Time-Boxed Break-Glass Prod Unlock | Partial | `types`, `platform`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-21.1` | **P1** | Cluster Image & Helm Chart Inventory + Opt-In Freshness / Tag-Skew Audit | **Yes (offline core)** | `types`, `k8s`, `helm`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-21.2` | **P1** | NSA-CISA, CIS Benchmark & MITRE ATT&CK Hardening Compliance Scorecard | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-21.3` | **P1** | Stranded Capacity & Scheduling-Blocker Diagnostics | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-21.4` | **P1** | Expanded Operator Micro-Views: Velero DR, Argo Rollouts / Flagger, `SealedSecrets`, Deep Karpenter | Partial | `types`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-21.5` | **P1** | Declarative Custom JSONPath Columns (`views.toml`) & Manual GVK Registration | **Yes (reuses JSONPath)** | `types`, `platform`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-21.6` | **P1** | Container File Browser (`tail -F`, `.tar` Download/Upload) & `kubectl-slice` GitOps Dir Export | Partial (`slice` pure) | `types`, `platform`, `k8s`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-21.7` | **P1** | Companion Local-Dev Traffic-Intercept & PCAP Launchers (`MirrorD` / `telepresence` / `kubectl-sniff`) | No (local CLI bridge) | `types`, `platform`, `terminal`, `core`, `i18n`, `gui` | `S` |
| `F-21.8` | **P1** | Importable Community Theme Packs (`themes.toml`), Custom Accent & Kubeconfig `tls-server-name` SNI | No | `types`, `platform`, `k8s`, `i18n`, `gui` | `S` |
| `F-22.1` | **P2** | AI/LLM Workload Micro-Views (`InferencePool`, `LeaderWorkerSet`, `KubeRay`) & Idle-GPU Waste | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-22.2` | **P2** | Diff-Gated Safe Auto-Fix Quick-Actions for Sanitizer & Compliance Findings | **Yes (100% pure)** | `types`, `analysis`, `core`, `i18n`, `gui` | `M` |
| `F-22.3` | **P2** | vCluster Host↔Virtual Lineage & Opt-In Local CLI Companion | Partial | `types`, `platform`, `analysis`, `core`, `i18n`, `gui` | `S` |
| `F-22.4` | **P2** | Sandboxed WASM Extension Runtime (`wasmtime`) & `F-19` Daemon Background OS Notifications | No | `types`, `platform`, `core`, `i18n`, `gui` | `L` |

> **Recommended Fast-Track Wave (Maximum Impact, Zero New External Crates):** Shipping **`F-20.1` (`managedFields` Blame)**, **`F-20.2` (`kor` 20+ Kind Orphan Sweeper)**, **`F-20.4` (Attack Paths + DevSec Map Overlay)**, **`F-20.6` (Pod Startup Waterfall + Incident Correlation)**, and **`F-21.3` (Stranded Capacity)** first adds 5 headline enterprise/SRE capabilities purely in `clustivo-analysis` + `clustivo-gui` with **zero new Cargo dependencies** and deterministic sub-second unit tests!

---

## 4. Explicitly Excluded SaaS & Anti-Pattern Features

Every commercial/SaaS or architectural anti-pattern encountered across the 48 researched tools below is **explicitly rejected** to preserve Clustivo's local-first, zero-telemetry, zero-lock-in contract ([AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md) & [FEATURES.md §2](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md)):

| # | Excluded Category / Commercial Feature | Seen In (2025–2026) | Clustivo Rejection Rationale & Local-First Alternative |
| :-: | :--- | :--- | :--- |
| **1** | **Mandatory Cloud Login, Accounts, Telemetry & License Servers** | Mirantis Lens (Lens ID), Datadog, Komodor, CAST AI, CloudZero | Violates zero-telemetry & offline-by-default guarantee. Air-gapped execution is always free and default — never a paid "Airtight" SKU (K8Studio). |
| **2** | **Node-Count Caps & Commercial Paywalls** | Aptakube (≤5 nodes free), Portainer BE (≤3 nodes free), Lens Pro ($10M rev cap) | Clustivo has zero artificial node, cluster, or seat restrictions. |
| **3** | **Required Privileged In-Cluster Agents / Kernel eBPF DaemonSets** | Groundcover (Flora), Pixie, Datadog, Komodor, Kuboard, KubeSphere, Portainer, Kubeshark (always-on) | Core Clustivo must operate strictly over standard K8s RBAC with zero cluster footprint. Optional read-only integration only with *already-installed* components (Prometheus, OpenCost, Trivy Operator, Hubble, `PolicyReport`) or explicit external CLI companions (`kubeshark tap`, `kubectl-sniff`). |
| **4** | **Autonomous / Unapproved AI or Autoscaler Cluster Mutations** | CAST AI (autonomous node/pod writes & PodMotion), Komodor KAOP autonomous remediation, Datadog Bits active remediation | Violates `SafetyGuard` human-in-the-loop contract. Every mutation (including `F-20.5` In-Place Pod Resize and `F-22.2` Auto-Fix patches) requires an explicit reviewable diff/confirmation gate. |
| **5** | **Cloud-Mediated Cluster Sharing & Multi-Tenant Web Control Planes** | Mirantis Lens Teamwork/Spaces, Headlamp Web Server, Skopos Enterprise Web, Karpor Server, Rancher Prime Server | Clustivo is a single native desktop binary (plus local `F-19` user-space daemon). Team sharing uses zero-SaaS Git-friendly sanitized `WorkspacePresetBundle` files (`F-16.4`) and standard kubeconfigs/SSO. |
| **6** | **Cloud Billing Backends, ClickHouse Ingestion & LLM Token Billing SaaS** | Kubecost 3.0 ClickHouse, CloudZero AI ROI / Cloud Bill Ingestion | Heavy server-side data warehouses belong in backend FinOps platforms. Clustivo provides instant local efficiency (`F-14.1`), offline static reference pricing (`F-14.2`), idle-GPU detection (`F-22.1`), and optional read-only OpenCost proxy queries. |
| **7** | **Bundled Local Kubernetes Engines & Infrastructure Provisioning** | Lens Desktop Kube (`k0s`), Portainer Sidero Omni/Talos provisioning, Rancher CAPI/RKE2 lifecycle, `vind` | Provisioning belongs to Terraform, Cluster API, cloud CLIs, `k3d`, `kind`, and `vcluster`. Clustivo detects, badges (`F-01.14`), and inspects them cleanly. |
| **8** | **Operator-Backed Queue Splitting & Database Branching** | MetalBear MirrorD Teams/Enterprise (SQS/Kafka queue splitting, DB branching) | Requires proprietary in-cluster operators and cloud IAM hooks; Clustivo offers only a zero-agent local `MirrorD` / `telepresence` CLI launcher (`F-21.7`). |
| **9** | **In-Cluster CI/CD Pipelines & Internal Developer Portals (IDPs)** | KubeSphere Jenkins/S2I, Devtron CI, Portainer-IDP, Backstage portals | Out of scope for a desktop Kubernetes IDE; Clustivo integrates natively with GitOps state (`Argo CD`, `Flux`, `Argo Rollouts`, `Flagger`). |
| **10** | **Node.js / Electron / React Extension Runtimes** | Mirantis Lens, Freelens v2 Extension API, Headlamp JS plugins | Zero Node.js/Electron/WebView runtime bloat. Replaced by declarative `plugins.toml` (`F-15.1`), `views.toml` (`F-21.5`), and capability-scoped WASM extensions (`F-15.4`, `F-22.4`). |
| **11** | **Full Code Editor / Go-Template IDE Refactoring & Multi-Runtime Docker/Swarm/Nomad Managers** | JetBrains Ultimate Go-template refactor, Portainer Docker/Swarm/Nomad | Full repo editing delegates cleanly to the user's code editor; Clustivo stays sharply focused on Kubernetes operations and manifest diffing. |
| **12** | **PolyForm / Proprietary Code, Icons, Copy or Assets** | Skopos IDE (PolyForm Shield 1.0.0), Lens Pro, Aptakube, K8Studio | Strict clean-room boundary: zero non-permissive code, icons, wording, or proprietary assets ever enter Clustivo. |

# Clustivo — Comprehensive Research-to-Feature-Map & Audit Verification Report

> **Auditor:** `feature-map-auditor`
> **Verification Date:** December 2026
> **Baseline Commit Verified:** `69a2d24` (post-Feature Audit Rounds 1–3, Code Review Rounds 1–5, Stage C Live 2-Node `k3d` E2E, and Broomie Error Logging Blueprint)
> **Documents Audited:** All **7 research & stack documents** in `docs/`, `docs/ARCHITECTURE.md`, all **9 audit & test reports** in `docs/audits/`, and [docs/FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) cross-checked directly against the live 9-crate workspace (`crates/**`) and `.github/workflows/release.yml`.

---

## 1. Executive Summary

### 1.1 Final Feature Catalog Totals (`docs/FEATURES.md`)

After incorporating the new **Pillar 3.18 — Application Error Logging & Diagnostics (`F-18.1`–`F-18.6`)** and applying **15 targeted accuracy corrections**, [docs/FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) now tracks **120 features across 18 pillars (`F-01.1`–`F-18.6`)**:

| Implementation & Verification Status | Feature Count | % of 120 | Notes |
| :--- | :---: | :---: | :--- |
| **`IMPLEMENTED & TESTED`** | **113** | **94.2%** | End-to-end across backend, `CoreCommand`/`CoreEvent`, Rune GUI, Rounds 1–5 hardening (`COV-01`–`COV-22`), and Stage C live `k3d` E2E (`500+` automated tests across 9 crates) |
| **`PARTIALLY DEFERRED (F-02.6)`** | **1** | **0.8%** | `F-02.6`: M1 per-cluster SQLite workspace state persistence IS `IMPLEMENTED & TESTED`; M2 secondary OS window tab tear-out is explicitly `DEFERRED` post-v0.1.0 |
| **`IN PROGRESS (F-18)`** | **6** | **5.0%** | `F-18.1`–`F-18.6` Application Error Logging & Diagnostics (currently being implemented in parallel per [research-broomie-error-logs.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-error-logs.md)) |
| **`UNTRACKED / EXTRA CODE GAPS`** | **0** | **0.0%** | **Zero** newly discovered missing local-first features outside `F-18`! |
| **Total Master Catalog** | **120** | **100.0%** | 18 pillars (`3.1`–`3.18`) |

### 1.2 Source-by-Source Coverage Summary (7 Research Docs + Architecture + 9 Audit Reports)

| Source Document | Distinct Topics / Capabilities Audited | Mapped to `FEATURES.md` (`F-xx.y`) | Status Breakdown |
| :--- | :---: | :---: | :--- |
| [tech-stack-reference.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/tech-stack-reference.md) | 18 | 18 (100%) | 18 `IMPLEMENTED & TESTED` (stack, Rune shell/widgets, cross-OS, headless audits, packaging) |
| [research-oss-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-oss-tools.md) | 48 | 41 mapped · 7 excluded | 41 `IMPLEMENTED & TESTED` · 7 `INTENTIONALLY EXCLUDED` (agents/web servers/non-K8s runtimes) |
| [research-commercial-tools.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-commercial-tools.md) | 38 | 31 mapped · 7 excluded | 31 `IMPLEMENTED & TESTED` · 7 `INTENTIONALLY EXCLUDED` (SaaS login/telemetry/paywalls/autonomous agents) |
| [research-skopos-ide.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-skopos-ide.md) *(clean-room only)* | 35 | 31 mapped · 4 excluded | 30 `IMPLEMENTED & TESTED` · 1 `DEFERRED (F-02.6)` · 4 `INTENTIONALLY EXCLUDED` (PolyForm assets, web edition, external mock daemons) |
| [research-rust-k8s-crates.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-rust-k8s-crates.md) | 21 | 21 (100%) | 21 `IMPLEMENTED & TESTED` (updated `F-03.7` to reflect zero-dep pure-Rust JSONPath instead of `jsonpath-rust`) |
| [research-broomie-updater.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-updater.md) | 7 | 7 (`F-17.1`–`F-17.7`) | 7 `IMPLEMENTED & TESTED` (signing policy `optional`/`required` clarified in `F-17.3`/`F-17.7`) |
| [research-broomie-error-logs.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-error-logs.md) | 6 | 6 (`F-18.1`–`F-18.6`) | 6 `IN PROGRESS (F-18)` — newly added as Pillar `3.18` in `docs/FEATURES.md` |
| [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) | 9 crates + 6 cross-OS/test invariants | 100% aligned | Verified 9-crate acyclic DAG, `rune-ui` feature gate, `k8s-openapi/v1_34` binary-only rule, `aws_lc_rs` provider |
| **9 Audit & Test Reports** (`docs/audits/*.md`) | 100 findings + 22 `COV` + 16 `k3d` E2E areas | 100% reconciled | Every round's behavioral changes (`SEC-*`, `CONC-*`, `DOM-*`, `GUI-*`, `XPLAT-*`, `COV-*`, `k3d` fixes) verified against `docs/FEATURES.md` |

### 1.3 Pillar-by-Pillar Feature Count & Status Matrix (`docs/FEATURES.md`)

| Pillar | Section Title | Feature IDs | Count | Implemented & Tested | Partially Deferred | In Progress |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: |
| 3.1 | Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles | `F-01.1`–`F-01.14` | 14 | 14 | 0 | 0 |
| 3.2 | Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette | `F-02.1`–`F-02.7` | 7 | 6 | 1 (`F-02.6`) | 0 |
| 3.3 | Virtualized 100k+ Row Tables & Property Filter DSL | `F-03.1`–`F-03.7` | 7 | 7 | 0 | 0 |
| 3.4 | Workloads, Derived Worst-Pod Health & Node Intelligence | `F-04.1`–`F-04.7` | 7 | 7 | 0 | 0 |
| 3.5 | Core, Networking, Storage, Config/Secrets, RBAC & Dynamic CRDs | `F-05.1`–`F-05.8` | 8 | 8 | 0 | 0 |
| 3.6 | Inspector Drawer, Minimize-to-Dock, Live YAML/Diff, SSA, OpenAPI & Templates | `F-06.1`–`F-06.10` | 10 | 10 | 0 | 0 |
| 3.7 | Multi-Pod Stern-Style Streaming Logs | `F-07.1`–`F-07.4` | 4 | 4 | 0 | 0 |
| 3.8 | Embedded Terminal, Pod Exec & Node Debug Shell | `F-08.1`–`F-08.5` | 5 | 5 | 0 | 0 |
| 3.9 | Resilient Port-Forward Manager | `F-09.1`–`F-09.3` | 3 | 3 | 0 | 0 |
| 3.10 | Control Plane Health Strip, Cluster Pulse, Metrics & Capacity Matrix | `F-10.1`–`F-10.8` | 8 | 8 | 0 | 0 |
| 3.11 | 4-Layout Resource Map, Node Topology, Pod Heatmap, Reachability & Timeline | `F-11.1`–`F-11.10` | 10 | 10 | 0 | 0 |
| 3.12 | Native Helm v3/v4 Inspection, Helm CLI & GitOps (Argo CD / Flux) | `F-12.1`–`F-12.5` | 5 | 5 | 0 | 0 |
| 3.13 | Agentless Cluster Sanitizer, Pod Triage, Security/Trivy, Upgrade & RBAC | `F-13.1`–`F-13.7` | 7 | 7 | 0 | 0 |
| 3.14 | Local-First FinOps & Rightsizing Estimator | `F-14.1`–`F-14.3` | 3 | 3 | 0 | 0 |
| 3.15 | Extensibility, Declarative Plugins, "Ask First" AI Agent Panel & MCP | `F-15.1`–`F-15.4` | 4 | 4 | 0 | 0 |
| 3.16 | Accessibility, Themes, i18n, Export & Supply-Chain | `F-16.1`–`F-16.5` | 5 | 5 | 0 | 0 |
| 3.17 | Cross-Platform Fail-Closed Auto-Updater | `F-17.1`–`F-17.7` | 7 | 7 | 0 | 0 |
| 3.18 | **Application Error Logging & Diagnostics** *(added)* | `F-18.1`–`F-18.6` | 6 | 0 | 0 | 6 (`F-18`) |
| **Total** | **18 Pillars** | **`F-01.1`–`F-18.6`** | **120** | **113** | **1** | **6** |

---

## 2. Complete Research-to-`FEATURES.md` Traceability Matrix

### 2.1 `docs/tech-stack-reference.md` (Broomie Toolchain & Rune GUI Baseline)

| Research Topic / Pattern | `FEATURES.md` / Spec Target | Status | Verification Notes |
| :--- | :--- | :---: | :--- |
| Rust 1.100.1, Edition 2024, resolver 3, strict lints, `GPL-3.0-only` | Header & §2 / `ARCHITECTURE.md` | `IMPLEMENTED & TESTED` | Root `Cargo.toml`, `rust-toolchain.toml`, `mise.toml`, `deny.toml` |
| Rune + `rune-kit` (`syntax`, `markdown`, `serde`) & 9 `[patch.crates-io]` | Header, `F-02.1`, `F-06.3`, `F-12.2` | `IMPLEMENTED & TESTED` | Optional `rune-ui` default feature; `--no-default-features` compiles & tests cleanly |
| Strict 9-crate acyclic DAG & `CoreBackend` (`Real` + `Mock`) | §4.1 / `ARCHITECTURE.md` §1, §3.7 | `IMPLEMENTED & TESTED` | Verified across all 9 `Cargo.toml` files in Round 5 |
| `GuiHost` + `GuiTaskManager` (60 ms batching + `WakeKey` timers) | `F-01.12`, `F-03.1`, `F-07.3`, `F-17.2` | `IMPLEMENTED & TESTED` | FIFO terminal queue, `update_if` coalescing, hidden-window wake pause (`XPLAT-11`) |
| 3-pane `SplitView` shell, `Sidebar`, `Toolbar`, `Table`, `Tree`, `CodeEditor`, `DiffView`, `LineChart`, `BarChart`, `ToastStack` | `F-02.1`, `F-03.1`, `F-06.3`, `F-06.4`, `F-10.5`, `F-11.3` | `IMPLEMENTED & TESTED` | All views rendered and bounds-checked in `visual_layout_audit.rs` & `shell_audit.rs` |
| `OverlayHandle` tray quick-switcher & macOS `App::on_reopen` | `F-02.7` | `IMPLEMENTED & TESTED` | Verified in `round5_feature_coverage.rs` (`COV-09`) |
| 5-level surface hierarchy themes (`Adaptive`, `StudioLight`, `HighContrast` AAA, `K9sDense`) + `'tnum' 1` + font scale | `F-16.1` | `IMPLEMENTED & TESTED` | WCAG AA / AAA contrast ratios locked by `theme::semantic_status_badges_meet_wcag_aa_and_high_contrast_aaa` |
| Global `on_key_capture` + Linux `on_popup_menu` / `on_field_menu` | `F-02.4`, `F-03.4` | `IMPLEMENTED & TESTED` | Modal/text-focus guards, `Ctrl+Shift+D`, `Ctrl+Shift+Z`/`Alt+Z` (`GUI-04`) |
| `clustivo-i18n` zero-UI localization & AccessKit roles/labels | `F-16.2` | `IMPLEMENTED & TESTED` | 508 EN + VI keys at 100% key/placeholder parity; AccessKit audit (`GUI-21`) |
| `StandardPaths` + `CLUSTIVO_HOME`, atomic TOML, SQLite WAL + `ReaderPool`, OS Keychain | §2, `F-01.8`, `F-01.9`, `F-06.6` | `IMPLEMENTED & TESTED` | Private `0o700`/`0o600` Unix permissions (`SEC-19`), `spawn_blocking` isolation (`CONC-14`) |
| Windows 8 MiB stack (`/STACK:8388608`), `windows_subsystem`, `clustivo.ico`, `CREATE_NO_WINDOW` | `F-01.8`, `F-17.7` | `IMPLEMENTED & TESTED` | `.cargo/config.toml`, `assets/icons/clustivo.ico` (`XPLAT-14`), `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1` (`XPLAT-08`) |
| Headless `Runtime` layout audits, `CpuPainter` PNGs, `gui_smoke.sh` | §4.1 / `ARCHITECTURE.md` §6 | `IMPLEMENTED & TESTED` | 14 sharded layout audits (`960x620` & `1280x800`, EN+VI, 4 themes) + Xvfb Lavapipe smoke |
| `cargo-dist` 6-target packaging (`.dmg`, WiX `.msi`, `.AppImage`, `.deb`/`.rpm`/Flatpak/Snap/AUR/Nix, Homebrew, Scoop, WinGet) | `F-16.3`, `F-17.7`, §4.3 | `IMPLEMENTED & TESTED` | Verified by `dist plan` + `release_pipeline_contract.rs` (`XPLAT-01`, `COV-22`) |

### 2.2 `docs/research-oss-tools.md` (26 Open-Source Desktop, Web, TUI & CLI Tools)

| Research Capability / Tool Source | `FEATURES.md` ID | Status | Verification / Exclusion Rationale |
| :--- | :---: | :---: | :--- |
| Multi-file kubeconfig discovery & live watch (Freelens, Seabird, k9s) | `F-01.1` | `IMPLEMENTED & TESTED` | `KubeconfigCatalog`, `notify` watcher, OS-aware `;`/`:` splitting |
| Catalog folders, tags & auth badges (Freelens) | `F-01.2` | `IMPLEMENTED & TESTED` | `ActiveView::Catalog`, nested folders, `Exec plugin` / `TLS` / `RO` badges |
| Cluster Hotbar pinned rail (Freelens / OpenLens) | `F-01.5` | `IMPLEMENTED & TESTED` | Pinned rail, context menu, Shift-click split (`COV-03`) |
| Instant context/namespace switcher + previous `-` toggle (`kubectx`/`kubens`) | `F-01.6` | `IMPLEMENTED & TESTED` | `:ctx -` & `:ns -` toggles verified (`COV-04`) |
| Read-only mode & prod guardrails (k9s `--readonly`) | `F-01.7` | `IMPLEMENTED & TESTED` | Global `--read-only`, auto-prod RO defaults, typed confirmation gates (`SEC-01`, `SEC-02`, `SEC-07`) |
| Cloud exec auth plugins & SSO re-auth (Kubenav, Seabird) | `F-01.8` | `IMPLEMENTED & TESTED` | EKS/GKE/AKS/OIDC exec plugins, interactive device-code SSO, corporate CAs |
| Multi-cluster Fleet Overview dashboard (Rancher, Headlamp) | `F-01.11` | `IMPLEMENTED & TESTED` | `ActiveView::Fleet` health summary cards |
| Client-side API QPS / burst throttling (Stern) | `F-01.12` | `IMPLEMENTED & TESTED` | `ApiRateLimiter` + max-16 namespace semaphore (`COV-05`) |
| Application Projects cross-ns/multi-cluster grouping (Headlamp, KubeSphere) | `F-01.13` | `IMPLEMENTED & TESTED` | SQLite `app_projects` zero-CRD grouping |
| Dual GUI + k9s `:command` mode & custom aliases (k9s) | `F-02.1`, `F-02.2` | `IMPLEMENTED & TESTED` | `:po`, `:dp`, `:helm`, `:xray`, `:topo`, `:pulse`, `:popeye`, `:pf`, `:all`, `:errors`, `aliases.toml` |
| Vim/k9s hotkeys, custom `keymaps.toml` & `?` cheat sheet (k9s, kdash) | `F-02.4` | `IMPLEMENTED & TESTED` | `SaveKeymaps`/`LoadKeymaps`, `Ctrl+Shift+D`, `Ctrl+Shift+Z`/`Alt+Z` (`GUI-04`) |
| Independent per-cluster workspace state (Kubewall, Freelens) | `F-02.6` | `PARTIALLY DEFERRED` | M1 SQLite `kv_state` persistence `IMPLEMENTED & TESTED`; OS window tear-out `DEFERRED` |
| Virtualized 100k+ informer tables (Skooner, Rust TUIs) | `F-03.1` | `IMPLEMENTED & TESTED` | `rune_kit::Table`, 2k chunks, delta reconnect, sub-quadratic upserts (`CONC-14`) |
| Column-aware filter DSL + label selector (`kubetui`, k9s) | `F-03.2`, `F-03.3` | `IMPLEMENTED & TESTED` | Full lexer/parser/eval, hidden-column chips, regex, `-l` (`DOM-01`, `DOM-20`) |
| Error Zoom filter toggle (k9s) | `F-03.4` | `IMPLEMENTED & TESTED` | `Ctrl+Shift+Z` / `Alt+Z` + toolbar pill |
| Custom label columns & persistent column widths (`kubetui`) | `F-03.5` | `IMPLEMENTED & TESTED` | `AddCustomLabelColumn`, auto-fit/reset (`COV-10`) |
| Exhaustive `:all` dynamic API sweep (`ketall`) | `F-03.6` | `IMPLEMENTED & TESTED` | Live `k3d` verified (`62` kinds, `170+` records), exclude chips, time-window filter |
| Full workload CRUD, scale, restart, rollback, CronJob trigger/suspend, evict (k9s, Freelens, Rancher) | `F-04.1`, `F-04.3` | `IMPLEMENTED & TESTED` | RFC 6902 rollback (`DOM-05`), live `k3d` scale/restart/delete verified |
| Node cordon/uncordon/drain/taints & allocatable bars (k9s, Freelens) | `F-04.4`, `F-04.6` | `IMPLEMENTED & TESTED` | 2-phase preflight drain (`DOM-04`), live `k3d` cordon/drain/uncordon verified |
| GPU/TPU & DRA ResourceSlices/ResourceClaims (`ktop`) | `F-04.7` | `IMPLEMENTED & TESTED` | First-class DRA sidebar section + GPU inventory |
| Core networking, 0-endpoint Service flags, Gateway API & Admission Webhooks (Freelens, Rancher) | `F-05.1`, `F-05.8` | `IMPLEMENTED & TESTED` | Gateway API under Network; `InspectWebhooks` flagging `failurePolicy: Fail` + 0-endpoint Services |
| Storage, PVCs, Secret inline decode/edit, TLS expiry & reverse "Used By" (k9s, Freelens, Kubevious) | `F-05.2`–`F-05.4` | `IMPLEMENTED & TESTED` | Safe PVC resize, raw/base64 Secret edit, X.509 expiry (`k3d` OpenSSL cert verified), `Used By` |
| Dynamic CRDs w/ `additionalPrinterColumns` & 8 Operator micro-views (Freelens, Headlamp) | `F-05.5`, `F-05.6` | `IMPLEMENTED & TESTED` | `k3d` custom `Widget` CRD printer columns verified; all 8 operator micro-views tested |
| Opt-in Container & mounted PVC File Browser (Freelens, OpenLens) | `F-05.7` | `IMPLEMENTED & TESTED` | Non-interactive `ls -la`/`cat` exec with path sanitization, timeout & binary-safe download |
| Slide-out Detail Drawer, YAML `managedFields` strip, Diff-on-Save + SSA, OpenAPI docs, Local Kustomize/Helm drift & Form↔YAML (OpenLens, Seabird, Skooner, Monokle, Portainer) | `F-06.1`–`F-06.4`, `F-06.7`, `F-06.9`, `F-06.10` | `IMPLEMENTED & TESTED` | Complete across `clustivo-k8s`, `clustivo-helm/src/local_drift.rs`, and `views/inspector.rs` |
| Stern multi-pod streaming logs, ANSI/JSON, include/exclude regex, raw-line copy, partial-failure banners, external trace links (Stern, k9s, `kubetui`, Kubenav) | `F-07.1`–`F-07.4` | `IMPLEMENTED & TESTED` | 20-stream rollout-watching logs, 100k/64 MiB ring buffer, external deep links (`COV-13`) |
| Embedded VT100 terminal, Pod `exec`/`attach`, local shell, ephemeral Node/debug containers (Freelens, k9s, Seabird) | `F-08.1`–`F-08.4` | `IMPLEMENTED & TESTED` | `alacritty_terminal` + `portable-pty` + `kube` WS exec; live `k3d` Pod exec verified |
| Unified Port-Forward Manager (`:pf`) + `hey`-style HTTP burst benchmark (k9s, Kubenav) | `F-09.1`–`F-09.3` | `IMPLEMENTED & TESTED` | Auto-rebind (`COV-15`), live `k3d` Service PF HTTP 200 verified, loopback-only benchmark (`SEC-11`) |
| Cluster Pulse, `kube-capacity` matrix, Metrics fallback chain, PSI/CFS, Events histogram, PromQL (k9s, `kube-capacity`, `ktop`, Radar, OpenShift) | `F-10.2`–`F-10.7` | `IMPLEMENTED & TESTED` | Prometheus API Service Proxy, PSI/CFS/OOM, Events burst histogram, `promql.toml` (`COV-16`–`COV-18`) |
| Topology DAG, Blast Radius, XRay/`kubectl-tree`, Reachability Matrix, Change Timeline, Time-Machine, Hubble/Istio & Kubeshark companion (Octant, Headlamp, Kubevious, Radar, `kubectl-tree`, Kubeshark) | `F-11.1`–`F-11.3`, `F-11.7`–`F-11.10` | `IMPLEMENTED & TESTED` | 4 layouts, Kind Bridging, `NetworkPolicy` + Cilium static evaluator, SQLite Time-Machine, traffic overlay |
| Zero-CLI Helm v3/v4 inspector, revision diff, Helm CLI, Argo CD, Flux CD, `values.schema.json` dynamic forms (Freelens, Radar, Headlamp, Cyclops) | `F-12.1`–`F-12.5` | `IMPLEMENTED & TESTED` | Live `helm 4.3.2` secret decode + diff verified on `k3d`; cyclic `$ref`-safe schema form (`DOM-02`, `COV-21`) |
| Popeye sanitizer (`0–100%`), Pod triage, RBAC-aware UI & Explorer, Trivy Operator CRDs, Custom Guardrail packs + SARIF (Popeye, Headlamp, Monokle, Rancher) | `F-13.1`–`F-13.3`, `F-13.6`, `F-13.7` | `IMPLEMENTED & TESTED` | Live `k3d` sanitizer (`80%`, `52` findings) & SARIF 2.1.0 (`59` results) verified |
| VPA/Goldilocks rightsizing recommendations & patch snippets (Goldilocks) | `F-14.1` | `IMPLEMENTED & TESTED` | Guaranteed/Burstable VPA + strategic-merge YAML patch |
| Declarative `plugins.toml`, Local/BYOK AI, Local Read-Only MCP, WASM extension API (k9s, Kubewall, Radar, Headlamp) | `F-15.1`–`F-15.4` | `IMPLEMENTED & TESTED` | `plugins.toml`, ACP/BYOK AI, hardened `127.0.0.1` MCP (`SEC-13`), WASM ABI v1 loader |
| Export bundles & headless `--snapshot` CLI (k9s, `ktop`) | `F-16.3`, `F-16.5` | `IMPLEMENTED & TESTED` | Live `k3d` `--snapshot` & `--sanitize` verified |
| *In-cluster multi-user web server mode (Headlamp web, K8s Dashboard, Skooner)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Local-first native desktop app; zero in-cluster web backend required |
| *Mobile iOS/Android client (Kubenav)* | §1 Scope | `INTENTIONALLY EXCLUDED` | Desktop-only native Rust + Rune targets (Linux, macOS, Windows) |
| *Always-on privileged in-cluster agents / controllers (Kubevious, KubeSphere, Portainer, Cyclops Module CRD, Goldilocks controller, always-on Kubeshark eBPF DaemonSet)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Agentless guarantee; read-only integration with *existing* CRDs/services + optional external `kubeshark tap` launcher only |
| *In-cluster CI/CD Jenkins pipelines & S2I/B2I (KubeSphere)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Out-of-scope platform/CI server concerns |
| *Cluster lifecycle provisioning & enterprise AD/LDAP/SAML server (Rancher)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Provisioning delegates to Terraform/CAPI/cloud CLIs |
| *Multi-runtime Docker/Swarm/Podman/Nomad manager (Portainer CE)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Kubernetes-focused IDE; local dev K8s clusters (`k3d`/`kind`/etc.) badged via `F-01.14` |
| *gRPC plugin runtime (Octant) / Node.js JS Marketplace (Freelens)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Zero Node.js/Electron bloat; replaced by declarative `plugins.toml` (`F-15.1`) + WASM ABI (`F-15.4`) |

### 2.3 `docs/research-commercial-tools.md` (Lens, Aptakube, K8Studio, JetBrains, Krust, OpenShift, Komodor, FinOps, Datadog/Grafana, Portainer/Rancher Prime, EKS/GKE/AKS)

| Research Capability / Commercial Source | `FEATURES.md` ID | Status | Verification / Exclusion Rationale |
| :--- | :---: | :---: | :--- |
| Simultaneous multi-cluster & multi-ns merged live tables (Aptakube) | `F-01.4` | `IMPLEMENTED & TESTED` | Merged virtual table w/ Cluster & Namespace chips (`COV-02`), zero node caps |
| In-app cloud SSO re-auth triggers & read-only kubeconfig (Aptakube) | `F-01.1`, `F-01.8` | `IMPLEMENTED & TESTED` | Interactive exec device-code SSO + never mutates `~/.kube/config` |
| Local dev cluster detection badges (`vCluster`, `k3d`, `kind`, etc.) (Loft, Lens LDK) | `F-01.14` | `IMPLEMENTED & TESTED` | 8 local dev distros recognized (`k3d` verified live in Stage C) |
| Command Palette (`Cmd/Ctrl+K`) (Aptakube) | `F-02.3` | `IMPLEMENTED & TESTED` | `nucleo-matcher` fuzzy ranking across clusters/ns/kinds/tabs/resources (`COV-07`) |
| Developer & Operator persona presets (OpenShift Console) | `F-02.5` | `IMPLEMENTED & TESTED` | Instant sidebar preset toggle without hiding `:command` views (`COV-08`) |
| Virtual Node Pool grouping from cloud/Karpenter labels (EKS/GKE/AKS) | `F-04.5` | `IMPLEMENTED & TESTED` | EKS/Karpenter/GKE/AKS node pool grouping + arch/zone/spot/skew badges |
| Cross-cluster / cross-namespace YAML drift diff (Aptakube, JetBrains) | `F-06.5` | `IMPLEMENTED & TESTED` | Volatile-stripped `DiffResources` (`COV-11` + live `k3d` verified) |
| Local SQLite write-audit trail w/ before/after diffs (Portainer BE) | `F-06.6` | `IMPLEMENTED & TESTED` | Persisted SQLite `audit_log`, Secret-redacted (verified live on `k3d`) |
| Live `/openapi/v3` schema sync + clickable YAML cross-refs (JetBrains) | `F-06.3`, `F-06.7` | `IMPLEMENTED & TESTED` | Cached `/openapi/v3` (+ v2 fallback) + clickable jump links |
| Bidirectional Form ↔ YAML scaffolding (Portainer BE, K8Studio) | `F-06.9` | `IMPLEMENTED & TESTED` | Synchronized structured forms for Deployment/Service/Ingress/ConfigMap (`GUI-19`) |
| Per-cluster managed `kubectl`/`helm` version compatibility (Lens Smart Terminal) | `F-08.5` | `IMPLEMENTED & TESTED` | Skew detection + per-cluster path override without silent auto-downloads (`COV-14`) |
| Auto-reconnecting port-forwards w/ friendly aliases (Krust) | `F-09.2` | `IMPLEMENTED & TESTED` | `EndpointSlice` Pod replacement rebind verified (`COV-15`) |
| Prometheus API Service Proxy, PromQL Explorer & Alerts (Lens, OpenShift) | `F-10.4`, `F-10.5`, `F-10.7` | `IMPLEMENTED & TESTED` | Auto-discovered proxy + external Mimir/Thanos + `/api/v1/alerts` + `promql.toml` (`COV-18`) |
| Triage-first home, CFS throttling %, OOMKill wall, PVC byte/inode stats, Synchronized Time-Cursor (Datadog, Grafana Cloud) | `F-10.2`, `F-10.5`, `F-10.8` | `IMPLEMENTED & TESTED` | `SetSyncedTimeCursor` across PromQL/Timeline/Logs (`COV-19`) |
| CloudMaps 5k+ scale topology, `app.kubernetes.io/part-of` rings & 1–2 hop Object Map (K8Studio, OpenShift) | `F-11.1`–`F-11.3` | `IMPLEMENTED & TESTED` | GPU `ZoomPan` canvas + >1,500 safeguard + Inspector Ego Map |
| High-Density Pod/Node Tile Heatmap (Datadog) | `F-11.6` | `IMPLEMENTED & TESTED` | Group by Node/NS/AZ/Label, color by Health/CPU/Mem/Restarts |
| Agent-free Change & Event Timeline w/ collision compacting (Komodor, K8Studio) | `F-11.8` | `IMPLEMENTED & TESTED` | ReplicaSet/ControllerRevision diffs + Helm/GitOps + Events persisted in SQLite |
| Multi-cluster GitOps Fleet sync matrix (Rancher Fleet) | `F-12.4` | `IMPLEMENTED & TESTED` | Apps × Clusters Argo CD / Flux sync matrix |
| KubeVirt VM & OLM Operator awareness (Rancher Harvester, OpenShift OperatorHub) | `F-05.6` | `IMPLEMENTED & TESTED` | Auto-activated micro-views incl. KubeVirt start/stop/restart & OLM CSVs |
| Composite Cluster Security Risk Score & Deterministic Troubleshooting Playbooks (NeuVector, Komodor) | `F-13.1`, `F-13.2` | `IMPLEMENTED & TESTED` | 0–100% score + zero-LLM Pod triage cards (`CrashLoopBackOff`, `137`, `143`, probes) |
| RBAC Manager Subject Tree (K8Studio) | `F-13.3` | `IMPLEMENTED & TESTED` | Reverse `Subjects → Bindings → Roles → Rules` + `who_can` (`DOM-28`) |
| Offline Upgrade Readiness & API-Deprecation Scanner (GKE Pre-checks) | `F-13.4` | `IMPLEMENTED & TESTED` | Bundled offline K8s deprecation matrix (`v1.30`–`v1.36+`) + skew + PDB drain blockers |
| Cloud IAM ↔ RBAC Insights (EKS IRSA/Pod Identity/`aws-auth`, GKE WIF, AKS Workload ID) | `F-13.5` | `IMPLEMENTED & TESTED` | Correlated on ServiceAccounts/RBAC + SA kubeconfig export |
| Local `trivy` CLI + Trivy Operator CRDs + SBOM (Lens Security Center) | `F-13.6`, `F-16.3` | `IMPLEMENTED & TESTED` | Local `trivy` JSON scans + Operator CRDs + release CycloneDX SBOM |
| Rightsizing, OpenCost API + static cloud pricing sheet, PDB reliability guardrails (OpenCost/Kubecost, ScaleOps/PerfectScale) | `F-14.1`–`F-14.3` | `IMPLEMENTED & TESTED` | `OpenCost` proxy + editable static price sheet + PR-ready patches + PDB checks |
| Opt-in BYOK/Ollama AI w/ human approval gate & Local Read-Only MCP (Lens Prism, Komodor, Kubeli, Krust) | `F-15.2`, `F-15.3` | `IMPLEMENTED & TESTED` | Secret-redacted, Approve/Deny diff gate, hardened `127.0.0.1` MCP |
| Sanitized Workspace Preset Bundles (local-first alt to Lens Spaces) | `F-16.4` | `IMPLEMENTED & TESTED` | Git-friendly TOML/JSON export/import excluding secrets (`XPLAT-10`) |
| OS Keychain credential hygiene (Krust) | §2 Anti-Patterns, `F-01.8`, `F-01.9` | `IMPLEMENTED & TESTED` | `keyring` `KeychainBackend` + `zeroize` / `RedactedSecret` (`SEC-16`) |
| *Mandatory cloud login (Lens ID), telemetry, license checks & node caps (Lens, Aptakube)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Forbidden: zero accounts, zero telemetry, zero node-count limits |
| *Paid air-gapped "Airtight" SKU (K8Studio)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Air-gapped offline execution is Clustivo's free baseline default |
| *Bundled k0s local K8s engine (Lens LDK) & cloud cluster provisioning (EKS/GKE/AKS/Rancher)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Out of scope; Clustivo detects & badges existing `k3d`/`kind`/`minikube` (`F-01.14`) |
| *SaaS cloud-relayed cluster sharing (Lens Teamwork/Spaces)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Replaced by zero-SaaS Git-friendly `WorkspacePresetBundle` (`F-16.4`) |
| *Autonomous unapproved cluster/pod mutations (CAST AI, ScaleOps, autonomous Komodor KAOP)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Forbidden: every write requires explicit human approval / diff preview |
| *Full Go-template IDE refactoring & code editing (JetBrains Ultimate)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Focuses on cluster ops & manifest diffing; full Git repo editing stays in user's editor |
| *Separate standalone TUI binary (`K9r` in Krust)* | §1 Scope | `INTENTIONALLY EXCLUDED` | Dual-mode k9s keyboard UX lives natively inside the single Rune desktop binary (`F-02.2`, `F-02.4`) |

### 2.4 `docs/research-skopos-ide.md` (Clean-Room Conceptual & UX Patterns Only)

> **Clean-Room Verification:** Zero code, icons, copywriting, or proprietary assets from SkoposIDE (PolyForm Shield 1.0.0) were copied; all items below are clean-room Clustivo implementations in pure Rust + Rune.

| Clean-Room Concept / Pattern | `FEATURES.md` ID | Status | Verification / Exclusion Rationale |
| :--- | :---: | :---: | :--- |
| Nested Catalog folders + `Exec plugin` / `TLS not verified` badges | `F-01.2` | `IMPLEMENTED & TESTED` | `DetectedAuthProvider`, `insecure-skip-tls-verify` warning badge |
| Fault-isolated simultaneous multi-cluster pool | `F-01.3` | `IMPLEMENTED & TESTED` | 2-cluster unreachable/live fault-isolation test (`COV-01`) |
| Guided AWS EKS / Azure AKS / GCP GKE CLI import wizards | `F-01.10` | `IMPLEMENTED & TESTED` | `clustivo-core/src/cloud_wizards.rs` isolated `<config_dir>/cloud-kubeconfigs/` |
| Exec-plugin interactive device-code SSO + `Sign-in needed` + Windows `CREATE_NO_WINDOW` | `F-01.8` | `IMPLEMENTED & TESTED` | 15-min wait, copyable code, `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1` (`XPLAT-08`) |
| Named HTTP/HTTPS/SOCKS5 & SSH Bastion/Coder tunnels + `~/.ssh/config` & VS Code host picker + `NO_PROXY` | `F-01.9` | `IMPLEMENTED & TESTED` | Managed `SshTunnelHandle` w/ stderr drain & SOCKS5 readiness (`CONC-12`, `SEC-20`) |
| 64 px collapsible icon rail, 3-pane split layout, open-tab dots, clean distro-stripped version badge | `F-02.1` | `IMPLEMENTED & TESTED` | `shell.rs` icon rail + flyouts + split pane (`COV-06`) |
| Secondary OS window tab tear-out | `F-02.6` | `DEFERRED (F-02.6)` | Explicitly deferred post-v0.1.0; M1 per-cluster SQLite state persistence IS implemented |
| Column-aware Property Filter DSL (`=`, `:`, `!:`, `>`, `<`) + non-truncating hidden-column Name chips | `F-03.2`, `F-03.3` | `IMPLEMENTED & TESTED` | Pure-Rust DSL hardened against single `&`/`|` loops & unquoted image tags (`DOM-01`, `DOM-20`) |
| Order-stable tables, 2k chunked loads, delta reconnects, sub-minute ticking Age | `F-03.1` | `IMPLEMENTED & TESTED` | `WatchManager` + `WAKE_AGE_TICK` |
| Derived Worst-Pod workload status (`CrashLoopBackOff (2) +1`) + HoverCard breakdown | `F-04.2` | `IMPLEMENTED & TESTED` | `compute_derived_pod_health` + `initContainerStatuses` (`DOM-13`) |
| Node allocatable bars (amber ≥80%, red ≥95%), kubelet disk stats, `dcgm-exporter` GPU readout | `F-04.4` | `IMPLEMENTED & TESTED` | `metrics.rs` + `views/promql.rs` live DCGM GPU util/VRAM chips |
| Safe PVC Resize dialog (`StorageClass.allowVolumeExpansion` check) | `F-05.2` | `IMPLEMENTED & TESTED` | Expandable/non-expandable/shrink validation tested in `fakekube_integration.rs` |
| First-class DRA (`ResourceClaims`, `ResourceClaimTemplates`, `DeviceClasses`, `ResourceSlices`) | `F-04.7` | `IMPLEMENTED & TESTED` | `ResourceCategory::Dra` + sidebar & node topology integration |
| Domain-grouped dynamic CRDs (`domain › api-group › Kind`) + Gateway API promoted under Network | `F-05.1`, `F-05.5` | `IMPLEMENTED & TESTED` | Aggregated discovery + multi-version indexing (`DOM-27`) |
| In-place Secret edit (raw/base64 + per-key trash/undo) + Force Finalize + Default IngressClass | `F-04.3`, `F-05.1`, `F-05.3` | `IMPLEMENTED & TESTED` | All wired through `SafetyGuard` with redacted SQLite audit |
| Contextual drawer click-outside, Minimize-to-Dock tab, collapsible remembered cards, hover-to-copy, Back links | `F-06.1`, `F-06.2` | `IMPLEMENTED & TESTED` | Verified incl. secret zeroization on close/minimize (`GUI-06`, `SEC-16`) |
| 36 built-in cluster-aware dimmed YAML templates + live `/openapi/v3` side-by-side field docs & autocomplete | `F-06.7`, `F-06.8` | `IMPLEMENTED & TESTED` | All 36 templates validated as valid K8s YAML (`COV-12`) |
| 4-layout Resource Map (`Architecture`, `Lanes`, `Grouped` w/ Argo boxes, `Force` >400 fallback), platform ns, Kind Bridging, 1/2-hop Ego Map, >1,500 guard, PNG/SVG/PDF export | `F-11.1`–`F-11.4` | `IMPLEMENTED & TESTED` | Real PNG, vector SVG, and `%PDF-1.4` PDF export verified (`COV-20`) |
| Node Topology (`Region → Zone → Node` donuts + Pod squares) | `F-11.5` | `IMPLEMENTED & TESTED` | `clustivo-analysis/src/node_topology.rs` + `views/topology.rs` |
| Zero-agent Network › Reachability Matrix (`NetworkPolicy` + Cilium L3/L4/L7) | `F-11.7` | `IMPLEMENTED & TESTED` | Hardened `ingressDeny`/port-intersection/standalone-pod semantics (`DOM-10`) + live `k3d` verified |
| Control Plane Health Strip (`/livez`/`/readyz` + `not visible` state) & partial-RBAC tiles | `F-10.1`, `F-10.2` | `IMPLEMENTED & TESTED` | HTTP 500 verbose check parsing (`DOM-14`) + partial-RBAC 403 fallback (`DOM-03`) |
| Multi-tenant Prometheus/Mimir (`X-Scope-OrgID`, path prefix, cluster label, external URL, Accessible Chart Table) | `F-10.4`, `F-10.5` | `IMPLEMENTED & TESTED` | PromQL label escaping (`SEC-17`) + Accessible Table toggle (`COV-16`) |
| Helm Secret watch + Argo CD Sync Dialog (Prune/Dry-run/Apply-only/Force/Revision) | `F-12.1`–`F-12.3` | `IMPLEMENTED & TESTED` | Per-row clicked `ObjectKey` targeting (`GUI-03`) |
| Fast RBAC discovery (1-SSAR admin + per-ns SSRR) + ServiceAccount kubeconfig export | `F-13.3`, `F-13.5` | `IMPLEMENTED & TESTED` | `resourceNames` & `pods/*` wildcard fixes (`DOM-15`); `SafetyGuard`-gated SA token mint (`SEC-07`) |
| ACP "Ask First" AI Agent panel (Claude/Codex/Gemini/OpenCode/Kiro) + inline YAML "Ask AI" diff | `F-15.2` | `IMPLEMENTED & TESTED` | Scoped `0o600` kubeconfig, stdin prompt, Secret redaction, per-agent model picker (`SEC-16`, `GUI-16`) |
| Large-cluster perf guards (16 ns cap, 20 log streams, >50k YAML debounce, hidden-window pause, ConPTY DSR/early-output, `fakekube`, CycloneDX SBOM) | `F-01.12`, `F-06.3`, `F-07.1`, `F-08.3`, `F-16.3` | `IMPLEMENTED & TESTED` | Windows ConPTY DSR reply fix (`8fbfb42`), `COV-05`, `XPLAT-11` |
| *PolyForm Shield 1.0.0 source code, icons, wording & proprietary assets* | Clean-Room Notice | `INTENTIONALLY EXCLUDED` | Strictly prohibited legally and ethically |
| *In-cluster Enterprise Web Edition (OIDC/Keycloak multi-user server)* | §2 Anti-Patterns | `INTENTIONALLY EXCLUDED` | Local-first native desktop product posture |
| *Dedicated `fakesshd` & `fakeoidc` CI mock daemon crates* | §4.1 / `ARCHITECTURE.md` §6 | `INTENTIONALLY EXCLUDED` | Covered cleanly without extra crates via `fakekube` + injectable `SshTunnelHook` + `wait_for_interactive_exec_plugin` tests |

### 2.5 `docs/research-rust-k8s-crates.md` (Rust Kubernetes Stack & Cross-OS Pitfalls)

| Research Recommendation | `FEATURES.md` / Codebase Realization | Status | Verification Notes |
| :--- | :--- | :---: | :--- |
| `kube 5.3.0` (`ws`, `rustls-tls`, `aws-lc-rs`, `socks5`, `oauth`, `oidc`) + `k8s-openapi 0.29.0` single `v1_34` binary rule | `ARCHITECTURE.md` §2.1, `Cargo.toml` | `IMPLEMENTED & TESTED` | Exact versions pinned; zero OpenSSL/`native-tls` |
| `DynamicObject` default inspector/table path + `Discovery::run_aggregated` | `F-03.1`, `F-05.5` | `IMPLEMENTED & TESTED` | Multi-version discovery + 403 fallback (`DOM-03`, `DOM-27`) |
| Pure `rustls` + `aws-lc-rs` + `rustls-pki-types` (zero deprecated `rustls-pemfile`) + `rustls-platform-verifier` | `F-01.8`, `F-17.2` | `IMPLEMENTED & TESTED` | `default_provider().install_default()` at startup; PKCS#1/PKCS#8/SEC1/CRLF tested |
| Native Helm v3/v4 Secret & ConfigMap double/single-base64 + bounded gzip (64 MiB) + JSON decoder | `F-12.1` | `IMPLEMENTED & TESTED` | Uncompressed + explicit JSON `null` handling (`DOM-23`) + live `helm 4.3.2` verified |
| `serde-saphyr 3.1.0` (zero deprecated `serde_yml`), `similar 3.2.1`, `nucleo-matcher 0.3.1`, `petgraph 0.8.3` | `F-02.3`, `F-06.3`, `F-06.4`, `F-11.1`, `F-12.1` | `IMPLEMENTED & TESTED` | Exact crates pinned; `rune-kit/syntax` handles syntax highlighting cleanly without extra `syntect` |
| Pure-Rust RFC 9535 JSONPath engine (instead of external `jsonpath-rust` crate) | `F-03.7` | `IMPLEMENTED & TESTED` | Built-in depth/result-bounded evaluator in `clustivo-analysis/src/sweep.rs` (`DOM-08`); **`FEATURES.md` updated to match!** |
| `alacritty_terminal 0.26.0` + `portable-pty 0.9.0` + `anstyle-parse 1.0.1` + `memchr` + `regex` | `F-07.2`, `F-07.3`, `F-08.1`–`F-08.3` | `IMPLEMENTED & TESTED` | ConPTY DSR/close hardening (`CONC-01`, `8fbfb42`) |
| `rusqlite 0.44.0` (`bundled`, WAL + `ReaderPool`), `toml 1.2.3`, `directories 6.0.0`, `notify 9.0.0`, `keyring 4.2.0`, `zeroize 1.9.2` | `F-01.1`, `F-01.8`, `F-06.6`, `F-18.3` | `IMPLEMENTED & TESTED` | Zero `chrono` needed (`i64` epoch ms + pure-Rust UTC/RFC3339 formatters) |
| Multi-doc dependency-ordered `apply_yaml` + `managedFields`/`Neat` stripping + 3-way conflict merge | `F-06.3`, `F-06.4`, `F-06.10` | `IMPLEMENTED & TESTED` | `v1/List` unpacking (`DOM-26`) + live `k3d` block-scalar `NeatYaml` fix |
| Windows `KUBECONFIG` `;` split, `CREATE_NO_WINDOW`, macOS login-shell `PATH`, Linux Secret Service fallback | `F-01.1`, `F-01.8`, `F-08.3` | `IMPLEMENTED & TESTED` | Verified across `XPLAT-07`, `XPLAT-08`, `XPLAT-13` |

### 2.6 `docs/research-broomie-updater.md` (Broomie Auto-Updater Blueprint)

| Blueprint Section | `FEATURES.md` ID | Status | Verification Notes |
| :--- | :---: | :---: | :--- |
| 14-origin cross-OS install-method & package-manager detection matrix | `F-17.1` | `IMPLEMENTED & TESTED` | `clustivo-platform/src/updater/origin.rs` + `origin` tests + Settings badge |
| GitHub Releases API (`Stable`/`Beta`), SemVer 2.0.0 §11.4.3, 12h ETag cache, SSRF-safe `ureq`+`rustls-platform-verifier`, `CLUSTIVO_NO_UPDATE_CHECK` | `F-17.2` | `IMPLEMENTED & TESTED` | `WAKE_UPDATE_CHECK` paused when hidden (`XPLAT-11`); IPv6 NAT64/6to4/Teredo SSRF blocked (`SEC-15`) |
| Fail-closed Ed25519 Minisign (`verify_strict`, `Ed`/`ED`, `trusted comment` binding), streaming SHA-256, safe archive extraction | `F-17.3` | `IMPLEMENTED & TESTED` | Fails closed when no pubkey compiled in (`SEC-04`); 10,000-entry & dup-binary caps (`SEC-15`) |
| Pure-Rust self-updating trampoline (`--apply-staged-update`, `--post-update-handoff`), 3-OS atomic swap & 3s crash-rollback watchdog | `F-17.4` | `IMPLEMENTED & TESTED` | TOCTOU SHA-256 re-verify, `pid <= 1` guard, AppImage target, macOS `.app` rollback (`SEC-05`), Windows handle drop (`XPLAT-03`) |
| macOS code-signing anti-downgrade (full Apple chain + `TeamIdentifier`) & local persistent cert TCC preservation | `F-17.5` | `IMPLEMENTED & TESTED` | `crates/clustivo-platform/src/updater/macos_signing.rs` (`SEC-05` chain verification) |
| Desktop Update UX, Markdown release notes, Skip Version, Cancel, queued modal & Active K8s Session Guard | `F-17.6` | `IMPLEMENTED & TESTED` | 2-step restart confirmation + `quitting_for_update` error reset |
| Day-1 release pipeline alignment (`release.yml`: `era-oss/clustivo`, `CLUSTIVO_SIGNING_POLICY` `optional`/`required`, WiX MSI, DMG, AppImage, SBOM) | `F-17.7` | `IMPLEMENTED & TESTED` | Verified by `dist plan` + `release_pipeline_contract.rs` (`XPLAT-01`, `XPLAT-05`, `COV-22`) |

### 2.7 `docs/research-broomie-error-logs.md` (Broomie Error Logging & Diagnostics Blueprint)

| Blueprint Section | `FEATURES.md` ID | Status | Verification Notes |
| :--- | :---: | :---: | :--- |
| Startup-rotating `5 MiB` `clustivo.log` (`0o600`), `SuppressBenignUpstreamLayer`, `TracingDiagnosticLayer`, 500-entry burst-collapsed ring buffer (`×N`), session IDs & 15-entry breadcrumbs | `F-18.1` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; backend actively being implemented by `errlog-backend` |
| Idempotent `Once` deadlock-free scrubbed panic hook (`error_code = "PANIC"`, reentry guards, `try_lock`) | `F-18.2` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; Blueprint §2.3 & §3.2 |
| SQLite schema v3 (`app_error_logs`, `2,000`-row cap, 60s burst collapse), `CoreEvent::Error` auto-capture, `256 KiB` crash tail merge & `diagnostics_state.json` clear watermark | `F-18.3` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; Blueprint §3.2 & §3.3 |
| Two-tier K8s-hardened secret & OS home-path redaction (`scrub_platform_secrets` + `SafetyGuard::redact_text_secrets` + `redact_diagnostic_text`) | `F-18.4` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; Blueprint §2.4, §3.3 & Part 4 |
| Dedicated `ActiveView::ErrorLogs` (`:errors`/`:errlog`), sidebar unread badge, filters, search, paginated `×N` list, `760 px` Detail Modal, 100% EN+VI parity | `F-18.5` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; Blueprint §3.4 & §3.5 |
| Sanitized Copy Bug Report / Copy All, bounded `0o600` Markdown/JSON reports (30-file cap), prefilled GitHub Issue URL (`1950`/`7500` byte budgets) & symlink-safe `OpenAppLogFile` | `F-18.6` | `IN PROGRESS (F-18)` | Added to `docs/FEATURES.md`; all 5 commands non-cluster-mutating (Read-Only compatible) |

---

## 3. Audit & Test Reports Cross-Verification (`docs/audits/*.md`)

Every one of the **9 audit & test reports** in `docs/audits/` was verified against `docs/FEATURES.md` and the current repository state:

| Audit Report | Scope & Finding Count | Reconciliation Against `docs/FEATURES.md` & Codebase |
| :--- | :--- | :--- |
| [feature-audit-round-1.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/feature-audit-round-1.md) | 106 features (22 impl, 50 partial, 34 missing); added 16 features | All 16 features (`F-01.13`–`F-16.5`) present in `FEATURES.md`; all 14 unwired UI/backend bugs closed in Round 1–2 |
| [feature-audit-round-2.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/feature-audit-round-2.md) | 114 features (75 impl, 35 partial, 4 missing); added `F-05.8` + `F-17.1`–`F-17.7` | All 4 missing (`F-05.6`, `F-05.8`, `F-06.9`, `F-17.5`) and 35 partial items closed in Round 2 + `R3-Polish` |
| [feature-audit-round-3.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/feature-audit-round-3.md) | 114 features (109 impl, 5 partial, 0 missing; 126/126 cmds, 81/81 events) | `R3-Polish` closed `F-01.7` (`SaveConfig`), `F-01.8` (re-auth + CA), `F-01.9` (proxy keychain), `F-04.4` (DCGM GPU UI), & `HelmListRepos`; `F-02.6` OS window tear-out explicitly documented as deferred in `FEATURES.md` |
| [code-review-round-1.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/code-review-round-1.md) | 24 Security findings (`SEC-01`–`SEC-24`) | Fixed & reflected in `FEATURES.md`: `F-01.7` (Read-Only blocks `NodeDebugShell`/`PodExec`/`PodAttach`/SA token/plugins; typed confirm on `ForceDelete`/`ForceFinalize` everywhere), `F-15.3` (MCP Bearer token + DNS rebinding + caps), `F-17.3`–`F-17.5` (fail-closed pubkey, TOCTOU, Apple CA chain, `trusted comment` binding, 10k archive entries) |
| [code-review-round-2.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/code-review-round-2.md) | 25 Concurrency findings (`CONC-01`–`CONC-25`) | Fixed across commits `dc0538a`, `e69e608`, `d02d164`: PTY/exec/log/watch/PF/pool/SSH/MCP/updater deadlocks, `GuiTaskManager` FIFO terminal & cancel safety, WAL `ReaderPool`, clean shutdown |
| [code-review-round-3.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/code-review-round-3.md) | 34 Domain & Panic-Safety findings (`DOM-01`–`DOM-34`) | Fixed across `b6b7806`, `cfef143`; reflected in `FEATURES.md`: `F-12.1`/`F-12.2` Helm v3/v4 compatibility (`DOM-16`, `DOM-23`), `F-03.7` pure-Rust depth/result-bounded JSONPath (`DOM-08`) |
| [code-review-round-4.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/code-review-round-4.md) | 27 GUI & i18n findings (`GUI-01`–`GUI-27`) | Fixed across `09c0368`, `8b637f2`; reflected in `FEATURES.md`: `F-02.4`/`F-03.4` shortcut updates (`Ctrl+Shift+D`, `Ctrl+Shift+Z`/`Alt+Z`), `F-07.3` GUI 5k/64 MiB log cap, `F-16.2` 508 EN+VI keys & AccessKit |
| [code-review-round-5.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/code-review-round-5.md) | 15 Cross-Platform/CI findings (`XPLAT-01`–`XPLAT-15`) + 22 Coverage items (`COV-01`–`COV-22`) | Fixed across Round 5 Tracks A/B/C & Windows/CI follow-ups (`047b867`..`67eb719`); reflected in `FEATURES.md`: `F-01.8` Windows `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1` & macOS login `PATH`, `F-11.4` PNG/SVG/PDF export, `F-17.4` Windows rollback, `F-17.7` `optional`/`required` policy & WiX MSI |
| [k3d-e2e-report.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/audits/k3d-e2e-report.md) | 16 live 2-node `k3d` v1.35.5 E2E areas + 2 live bugs fixed (`4e235f6`) | Confirmed live Helm `4.3.2` secret decode/diff (`F-12.1`), `NeatYaml` block-scalar fix (`F-06.10`), headless `--sanitize` live hydration (`F-16.5`), Pod exec, Service PF, drain, CRD printer columns, OpenSSL TLS cert expiry, Reachability, Xvfb Lavapipe GUI smoke |

---

## 4. Complete List of Gaps & Accuracy Fixes Applied to `docs/FEATURES.md`

| # | Feature / Section | Issue Found During Verification | Fix Applied in `docs/FEATURES.md` |
| :-: | :--- | :--- | :--- |
| **1** | **New Pillar `3.18` (`F-18.1`–`F-18.6`)** | Brand-new Broomie Error Logging & Diagnostics blueprint (`research-broomie-error-logs.md`) was not yet in `FEATURES.md` | Added TOC entry, Pillar `3.18` (`F-18.1`–`F-18.6`), Catalog Summary (`120` features / `18` pillars), and M1 roadmap bullet |
| **2** | **`F-02.4` & `F-03.4` (and §1, §4.1)** | Still listed `Ctrl+z` for Error Zoom and `Ctrl+k` for Force Delete; Round 4 (`GUI-04`) rebound them to prevent text-Undo and Command-Palette collisions | Updated to `Ctrl+Shift+Z` / `Alt+Z` (Error Zoom) and `Ctrl+Shift+D` (Force Delete) + modal focus suppression |
| **3** | **`F-11.4` (and §4.2)** | Listed `Map Export (PNG / PDF)` — omitted SVG export added in Round 5 (`XPLAT-12`, `COV-20`) | Updated to **`Map Export (PNG / SVG / PDF)`** (RGBA PNG, vector SVG, pure-Rust `%PDF-1.4` PDF) |
| **4** | **`F-12.1`, `F-12.2` (and TOC, §1, §4.1, §4.2)** | Listed `Helm v3` only; codebase & Stage C `k3d` E2E support both **Helm v3 and Helm v4** (`helm v4.3.2`, uncompressed payloads, `level=WARN` slog, `--rollback-on-failure`, v4 skew checks) | Updated heading, `F-12.1`, `F-12.2`, and roadmap to **Helm v3/v4** with accurate v4 details and Secret redaction |
| **5** | **`F-02.6` (and §4.2)** | Did not indicate that secondary OS window tab tear-out is deferred while M1 SQLite workspace state persistence is implemented | Explicitly annotated M1 state persistence (`kv_state`) as implemented & tested and M2 OS window tear-out as **deferred post-v0.1.0** |
| **6** | **`F-03.7`** | Cited external crate `jsonpath-rust`, which is NOT in `Cargo.toml` (Clustivo built a pure-Rust zero-dep evaluator in `clustivo-analysis/src/sweep.rs`) | Updated to pure-Rust depth- and result-bounded RFC 9535 JSONPath engine (`clustivo-analysis`, zero external crate) |
| **7** | **`F-05.7`** | Said `via exec (ls/tar)`; real implementation uses non-interactive `exec` (`ls -la` / bounded `cat`) with path sanitization, timeout & binary-safe base64 download | Updated to match real `ls -la` / bounded `cat` implementation and `ExecPods` RBAC enforcement |
| **8** | **`F-01.7`** | Omitted auto-detected Production Read-Only defaults, Read-Only blocking of `PodExec`/`PodAttach`/`NodeDebugShell`/`ExportServiceAccountKubeconfig`/plugins, and universal confirmation on `ForceDelete`/`ForceFinalize` (`SEC-01`, `SEC-07`) | Updated `F-01.7` to reflect exact `SafetyGuard` semantics and `--read-only` CLI flag |
| **9** | **`F-01.8`** | Omitted Windows `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1` (`XPLAT-08`) and macOS login-shell `PATH` startup hydration (`XPLAT-07`) | Added both cross-platform startup guarantees |
| **10** | **`F-07.3`** | Stated single `100k` lines cap without distinguishing `LogEngine` (100k lines / 64 MiB) vs GUI viewport ring buffer (5k lines / 64 MiB, `GUI-09`) | Clarified both `LogEngine` and GUI viewport bounds |
| **11** | **`F-15.3`** | Omitted Round 1/5 MCP server hardening (`SEC-13`, `XPLAT-06`): per-session OS-CSPRNG Bearer token, `Host`/`Origin` DNS-rebinding rejection, 64-conn cap, 10 s timeout, 512 KiB `413` cap, kind allowlists | Updated `F-15.3` with full security controls |
| **12** | **`F-15.4`** | Implied full WASM execution host; actual scope per `/grill-me` is lightweight capability-scoped manifest & ABI v1 validator/loader (`clustivo-core/src/wasm_abi.rs`) | Updated `F-15.4` to accurately describe the ABI v1 validator/loader and note full sandboxed runtime execution is deferred post-v0.1.0 |
| **13** | **`F-16.2`** | Did not state the shipped bilingual locale coverage (`EN` + `VI`, 508 keys, 1-click toolbar switcher) | Updated `F-16.2` with exact EN+VI bilingual catalog details |
| **14** | **`F-17.3`, `F-17.4`, `F-17.5`** | Omitted Round 1/5 updater hardening (`SEC-04`, `SEC-05`, `SEC-15`, `XPLAT-03`): fail-closed missing pubkey, `trusted comment` binding, 10k-entry & dup-binary caps, TOCTOU SHA-256 re-verify, `pid <= 1` guard, AppImage target, Windows handle drop before rollback, full Apple Developer ID CA chain | Updated `F-17.3`–`F-17.5` to reflect every verified security control |
| **15** | **`F-17.7` (and §4.1)** | Did not document `CLUSTIVO_SIGNING_POLICY` (`optional` default / `required` fail-closed mode), `era-oss/clustivo` (`GPL-3.0-only`), WiX `.msi` (`wix/main.wxs`), isolated macOS DMG root, or `dev.clustivo.app.svg` AppImage icon | Updated `F-17.7` to match `.github/workflows/release.yml` 100% |

---

## 5. Final Verdict & Remaining Implementation / Ops Flags

1. **Extra Missing Code Features Outside `F-18`:** **NONE (`0` new code gaps discovered).** Every worthwhile local-first feature across all 7 research documents is already tracked in [docs/FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md), implemented across the 9-crate workspace, and verified by automated unit/integration/`fakekube`/GUI/layout tests and Stage C live 2-node `k3d` E2E.
2. **Active Work In Progress:** **`F-18.1`–`F-18.6` (Application Error Logging & Diagnostics)** — newly added to `docs/FEATURES.md` and currently being implemented in parallel.
3. **Explicitly Deferred Post-v0.1.0 Enhancements (No Blocker):**
   - `F-02.6`: Secondary OS window tab tear-out (M1 per-cluster SQLite workspace persistence is complete & tested).
   - `F-15.4`: Full sandboxed WASM execution runtime (manifest + ABI v1 validator/loader is complete & tested).
4. **Release-Ops Note (Not a Code Defect):**
   - `F-17.3` / `F-17.7`: `DEFAULT_RELEASE_MINISIGN_PUBKEY` in `crates/clustivo-platform/src/updater/crypto.rs` is intentionally `None` and `CLUSTIVO_SIGNING_POLICY` in `.github/workflows/release.yml` defaults to `optional` until canonical release signing secrets (`MINISIGN_SECRET_KEY`, `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`, Apple/Windows certs) are provisioned and `CLUSTIVO_SIGNING_POLICY=required` is enabled.

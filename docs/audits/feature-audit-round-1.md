# Clustivo — Feature Completeness Audit (Round 1 of 3)

> **Auditor:** Principal Architect (`@architect`)
> **Audit Date:** December 2026
> **Baseline Audited:** `docs/FEATURES.md` (updated in Round 1) vs. ALL 9 crates under `crates/` (`clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`, `clustivo-core`, `clustivo-i18n`, `clustivo-gui`)
> **Audit Posture:** Brutally honest, evidence-backed (`file:symbol`), evaluating full end-to-end usability across M1, M2, and M3 (a feature whose Layer 1 engine exists without `CoreCommand` or GUI wiring is marked **`PARTIAL`**, never `IMPLEMENTED`).

---

## 1. Executive Scorecard

### 1.1 Research → Spec Closure (`docs/FEATURES.md` Round 1 Additions)

Re-auditing all 5 Phase 1 research reports (`research-oss-tools.md`, `research-commercial-tools.md`, `research-skopos-ide.md`, `research-rust-k8s-crates.md`, `tech-stack-reference.md`) identified **16 valuable local-first features** missing or under-specified in `docs/FEATURES.md` (plus 5 targeted enrichments to existing items `F-01.8`, `F-02.1`, `F-06.9`, `F-11.1`/`F-11.2`, `F-15.2`). All **16** have been cleanly added to [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md):

| Added ID | Feature | Source Inspiration | Target Milestone |
| :--- | :--- | :--- | :---: |
| `F-01.13` | Application Projects (Cross-Namespace / Multi-Cluster Grouping, zero CRDs) | Headlamp, KubeSphere | M2 |
| `F-01.14` | Local Dev Cluster Detection Badges (`k3d`, `kind`, `minikube`, `OrbStack`, `Colima`, `vCluster`) | Lens LDK, Loft | M2 |
| `F-02.7` | System Tray Quick-Switcher Overlay (`OverlayHandle`) & macOS Dock Reopen | Broomie / Rune | M2 |
| `F-03.7` | Ad-Hoc RFC 9535 JSONPath Query & Export Bar (`jsonpath-rust`) | Rust K8s Ecosystem | M3 |
| `F-05.7` | Opt-In Container & Mounted PVC File Browser (via `exec`) | Freelens, OpenLens | M3 |
| `F-06.10` | Multi-Document Dependency-Ordered Apply & Quick-Save YAML (`Ctrl+s`) | `research-rust-k8s-crates`, k9s | M2 |
| `F-07.4` | External Tracing & Log Platform Deep Links (Jaeger, Grafana/Loki, Kibana, Datadog) | Kubenav | M3 |
| `F-10.6` | Live Events Viewer (`:ev`) & Event Burst Histogram | Radar, OpenShift, Freelens | M2 |
| `F-10.7` | Interactive PromQL Metrics Explorer & Saved Snippets (`promql.toml`) + PSI Metrics | OpenShift, Datadog, `ktop` | M2 |
| `F-10.8` | Synchronized Time-Cursor Correlation (Metrics ↔ Timeline ↔ Logs) | Grafana Cloud | M3 |
| `F-11.9` | Local SQLite Config Snapshot Time-Machine (Point-in-Time Cluster Diff) | Kubevious, Radar | M3 |
| `F-11.10` | Live Traffic Flow Overlay (Hubble / Istio) & Kubeshark Companion Launcher | Radar, KubeSphere, Kubeshark | M3 |
| `F-13.7` | Custom Policy / Guardrail Rule Packs & SARIF Export | Kubevious, Monokle | M3 |
| `F-14.3` | PDB & Single-Replica Reliability Guardrails on Rightsizing & Drains | Komodor, ScaleOps, PerfectScale | M2 |
| `F-16.4` | Sanitized Workspace Preset Bundles (Git-Friendly Team Sharing Without SaaS) | Lens Spaces local-first alt | M2 |
| `F-16.5` | Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`) | `ktop`, k9s, Krust | M3 |

### 1.2 Overall Spec → Code Implementation Scorecard (106 Features Total)

| Status | Count | % of Total (106) | Meaning |
| :--- | :---: | :---: | :--- |
| **`IMPLEMENTED`** | **22** | **20.8%** | End-to-end functional across backend engines, `CoreCommand`/`CoreEvent`, and Rune GUI |
| **`PARTIAL`** | **50** | **47.2%** | Solid backend or partial UI exists, but missing `CoreCommand` plumbing, interactive UI controls, or secondary sub-capabilities |
| **`MISSING`** | **34** | **32.1%** | Not yet implemented in backend or GUI (mostly M2/M3 capabilities + a few M1 polish gaps) |
| **Total** | **106** | **100.0%** | Complete catalog `F-01.1` through `F-16.5` |

### 1.3 Domain Breakdown

| Domain | Total | Implemented | Partial | Missing | Biggest Finding |
| :--- | :---: | :---: | :---: | :---: | :--- |
| 3.1 Catalog, Multi-Cluster, Cloud & Network Profiles | 14 | 3 | 7 | 4 | No Catalog view, `KubeconfigWatcher` & `SshTunnelHandle` never spawned in `RealCoreBackend`/`ClusterPool` |
| 3.2 Dual Navigation Shell & Hotkeys | 7 | 2 | 3 | 2 | No 64px Icon Rail, no multi-tab `TabStrip`/Split panes, no `OverlayHandle` tray / `on_reopen` |
| 3.3 Virtualized Tables & Property Filter DSL | 7 | 3 | 2 | 2 | Core Table + DSL + Hidden Chips strong; missing `:all` sweep, auto-suggest popover, Custom Label cols |
| 3.4 Workloads, Worst-Pod & Node Intelligence | 7 | 2 | 5 | 0 | Cordon/Drain exist in backend only (no `CoreCommand`/UI); missing table `HoverCard` & kubelet disk/GPU |
| 3.5 Networking, Storage, Secrets & Dynamic CRDs | 7 | 0 | 5 | 2 | `additionalPrinterColumns` populated in `extra_columns` but NOT rendered in `views/table.rs`; Secret edit backend unwired |
| 3.6 Inspector, YAML/Diff, SSA, OpenAPI & Templates | 10 | 1 | 6 | 3 | `DiffResources` & SQLite Audit exist in backend but unwired in UI; OpenAPI v3 & 36 templates missing |
| 3.7 Multi-Pod Stern Streaming Logs | 4 | 0 | 3 | 1 | `LogEngine` rich, but no live pod-rollout re-attach, no real file export/raw-copy, no JSON inspector |
| 3.8 Embedded Terminal, Exec & Node Debug | 5 | 0 | 4 | 1 | Pod Exec hardcodes `container: "app"` & `/bin/sh`; terminal lacks raw `on_key_capture` TTY forwarding |
| 3.9 Resilient Port-Forward Manager | 3 | 1 | 1 | 1 | `Open` & `Copy` buttons only emit a toast (neither copies to clipboard nor opens browser!) |
| 3.10 Control Plane, Pulse, Metrics & Capacity | 8 | 2 | 3 | 3 | Pulse + Control Plane great; missing external Prom/Mimir client, PromQL explorer, PSI/CFS/OOM wall, Alerts |
| 3.11 Resource Map, Node Topo, Heatmap, Reachability & Timeline | 10 | 3 | 3 | 4 | `build_change_timeline` not wired over `CoreCommand`; Inspector missing Ego Map tab; Heatmap & Map Export missing |
| 3.12 Native Helm v3, Helm CLI & GitOps | 5 | 1 | 3 | 1 | `views/helm.rs` Rollback calls `DiffHelmRevisions` and Reconcile calls `RefreshActiveView` (unwired!) |
| 3.13 Sanitizer, Triage, Security, Upgrade & RBAC | 7 | 2 | 1 | 4 | `RbacEffectiveSummary` not gating GUI buttons; Upgrade Deprecation, Cloud IAM & Trivy Security Center missing |
| 3.14 Local-First FinOps & Rightsizing | 3 | 0 | 3 | 0 | `compute_rightsizing_recommendations` exists in `clustivo-analysis`; needs VPA, OpenCost, PR patch UI |
| 3.15 Extensibility, Plugins, AI & MCP | 4 | 0 | 0 | 4 | Entire M2/M3 domain (`plugins.toml`, ACP/BYOK AI, Local MCP, WASM) unstarted |
| 3.16 Accessibility, Themes, i18n, Export & SBOM | 5 | 2 | 1 | 2 | 4 Themes + EN/VI + AccessKit solid; in-app file export dialogs, Workspace Presets & CLI snapshot missing |

---

## 2. Critical "Backend Exists, UI/Command Unwired" Gaps (High-ROI Wins)

Before building net-new M2/M3 modules, **14 already-built capabilities** are sitting in Layer 1 / Layer 2 crates with broken or missing wiring into `CoreCommand` or `clustivo-gui`:

1. **Helm Rollback & GitOps Reconcile buttons are placeholders (`crates/clustivo-gui/src/views/helm.rs:344-366`)**: Clicking `Rollback (SafetyGuard)` dispatches `GuiAction::DiffHelmRevisions`, and `Reconcile` dispatches `GuiAction::RefreshActiveView` — even though `RealCoreBackend` already has `helm_rollback`, `helm_upgrade`, `helm_uninstall`, `build_gitops_reconcile_patch`, and `build_flux_suspend_patch` (`crates/clustivo-core/src/real.rs:297-465`)!
2. **Port-Forward `Open` & `Copy` buttons are no-op toasts (`crates/clustivo-gui/src/views/port_forward.rs:163-179`, `host.rs:765-771`)**: Neither opens the OS browser nor writes to the system clipboard.
3. **Log Export (`host.rs:554-559`) is a no-op toast**: `clustivo-terminal/src/logs.rs:LogEngine::export` already implements full & raw-line export, but `GuiAction::ExportLogs` never calls it or writes a file.
4. **Pod Exec hardcodes `container: "app"` and `["/bin/sh"]` (`crates/clustivo-gui/src/host.rs:576-578`)**: Fails on any real Pod whose container isn't named `"app"` or lacks `/bin/sh`; `attach_pod` & `attach_ephemeral_container` exist in `clustivo-k8s/src/exec.rs` but are unreachable from GUI.
5. **Node Cordon / Uncordon / PDB-Aware Drain (`clustivo-k8s/src/mutations.rs:212-360`, `real.rs:189-260`)**: Fully implemented & `fakekube`-tested, but missing `CoreCommand` variants and GUI controls/Drain dialog.
6. **In-Place Secret Editing (`clustivo-k8s/src/mutations.rs:413-436`, `real.rs:265-295`)**: Backend `patch_secret_data` exists with redacted audit logging, but `views/inspector.rs:render_secrets` is strictly read-only reveal.
7. **Change Timeline live wiring (`clustivo-analysis/src/timeline.rs`, `real.rs:412-419`, `views/timeline.rs`)**: Both engine and view exist, but there is NO `CoreCommand::BuildChangeTimeline` / `CoreEvent::TimelineReady` — live clusters always see an empty timeline!
8. **CRD `additionalPrinterColumns` dropped by table UI (`clustivo-k8s/src/projection.rs:94-101`, `views/table.rs`)**: `project_dynamic_object` evaluates CRD printer columns into `record.extra_columns`, yet `views/table.rs` ignores `extra_columns` completely!
9. **RBAC-Aware UI Gating unused (`clustivo-k8s/src/rbac.rs`, `CoreEvent::RbacPermissionsUpdated`)**: `RbacEffectiveSummary` reaches `GuiState`, yet `views/table.rs` and `views/inspector.rs` only check `read_only`, never `can_exec_pods`/`can_port_forward`/`can_read_secrets`/`can_mutate_workloads`.
10. **Live Kubeconfig Watcher never started (`clustivo-k8s/src/kubeconfig.rs:211`)**: `KubeconfigCatalog::start_watcher` is dead code; `RealCoreBackend` never spawns it.
11. **SSH Bastion Tunnel process never spawned (`clustivo-k8s/src/network.rs:59`, `pool.rs:226`)**: `SshTunnelSpec::spawn()` exists, but `ClusterPool::connect_with_profile` discards `ResolvedNetworkEndpoint` instead of managing `SshTunnelHandle` on `ClusterSession`.
12. **SQLite Write-Audit History never loaded into GUI (`clustivo-platform/src/store.rs:190`, `shell.rs:820`)**: `RealCoreBackend` writes audit rows to SQLite, but Bottom Dock `Audit` tab only shows transient in-memory entries.
13. **Cross-Resource Drift Diff unreachable (`CoreCommand::DiffResources`, `real.rs`)**: Fully implemented in backend with volatile field stripping, zero GUI button/picker to select two resources to diff.
14. **`TogglePreviousNamespace` doesn't refresh watch (`host.rs:235-237`)**: Flips local `namespace_scope` without re-issuing `CoreCommand::WatchResourceKind`.

---

## 3. Complete Feature-by-Feature Audit Matrix (`F-01.1` – `F-16.5`)

### 3.1 Cluster Catalog, Multi-Cluster, Cloud Wizards & Network Profiles

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-01.1` | M1 | **PARTIAL** | `clustivo-k8s/src/kubeconfig.rs:KubeconfigCatalog`, `start_watcher`; `clustivo-platform/src/process.rs:split_kubeconfig_env` | `RealCoreBackend` does not spawn `KubeconfigWatcher` on boot to auto-push `CatalogUpdated` on file edit |
| `F-01.2` | M1 | **PARTIAL** | `clustivo-types/src/config.rs:ClusterUserSettings`; `clustivo-k8s/src/kubeconfig.rs:DetectedAuthProvider` | No dedicated Cluster Catalog UI view (`ActiveView::Catalog`) with nested folders, `Exec plugin` / `TLS not verified` badges |
| `F-01.3` | M1 | **IMPLEMENTED** | `clustivo-k8s/src/pool.rs:ClusterPool`, `ClusterSession`; `clustivo-core/src/real.rs` | Complete fault-isolated concurrent sessions w/ per-cluster `CancellationToken` |
| `F-01.4` | M1 | **IMPLEMENTED** | `clustivo-gui/src/state.rs:toggle_multi_cluster_local`, `filtered_resources`; `views/table.rs` `cluster` column; `shell.rs:248` | Complete Shift-click multi-cluster merge & live sorted virtual table |
| `F-01.5` | M1 | **PARTIAL** | `clustivo-gui/src/shell.rs:render_hotbar` | Missing Hotbar right-click context menu (Connect/Disconnect/RO/Settings/Unpin) & split-pane Shift-click |
| `F-01.6` | M1 | **PARTIAL** | `clustivo-gui/src/state.rs:toggle_previous_namespace`, `execute_k9s_command`; `shell.rs:header-namespace-btn` | `TogglePreviousNamespace` (`host.rs:235`) doesn't dispatch `WatchResourceKind`; toolbar cycles linearly instead of searchable combobox |
| `F-01.7` | M1 | **IMPLEMENTED** | `clustivo-core/src/safety.rs:SafetyGuard`; `shell.rs:prod-accent-strip`; `views/palette.rs:mount_confirm_modal`; `views/settings.rs` | Complete global/per-cluster RO locks & Prod typed-name confirmation modal |
| `F-01.8` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/kubeconfig.rs:detect_auth_provider`, `probe_exec_plugin`; `error.rs:SignInRequired` | Missing interactive device-code URL/code parser (15m wait), header/catalog `Sign-in needed` banner quoting stderr, per-cluster CA override / `rustls-platform-verifier`, encrypted client-key prompt |
| `F-01.9` | M2 | **PARTIAL** | `clustivo-types/src/config.rs:NetworkProfile`; `clustivo-k8s/src/network.rs:resolve_network_endpoint`, `SshTunnelSpec::spawn`, `matches_no_proxy` | `ClusterPool` never spawns/manages `SshTunnelHandle`; missing `~/.ssh/config` + VS Code Remote-SSH / Coder host picker; missing Network Profiles editor in `views/settings.rs` |
| `F-01.10` | M3 | **MISSING** | — | No AWS EKS / Azure AKS / GCP GKE guided CLI discovery & import wizards |
| `F-01.11` | M2 | **MISSING** | — | No Multi-Cluster Fleet Overview health cards dashboard |
| `F-01.12` | M1 | **PARTIAL** | `clustivo-types/src/config.rs:AppConfig.api_qps`; `watch.rs:MAX_CONCURRENT_NAMESPACE_LISTS`; `host.rs:on_visibility` | QPS/burst Tower rate-limiter not applied to `kube::Client`; missing async `on_quit_cleanup` watchdog |
| `F-01.13` | M2 | **MISSING** | — | No Application Projects logical grouping across namespaces/clusters |
| `F-01.14` | M2 | **MISSING** | — | No local dev cluster (`k3d`/`kind`/`minikube`/`OrbStack`/`Colima`/`vCluster`) detector & badges |

### 3.2 Dual Navigation Shell: GUI + k9s `:command` / Hotkeys + Command Palette

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-02.1` | M1 | **PARTIAL** | `clustivo-gui/src/shell.rs:render_shell` (`SplitView`, `Toolbar`, Sidebar, Inspector, Bottom Dock) | Missing 64 px collapsed icon rail w/ keyboard flyouts, multi-tab `TabStrip` + 3-pane `SplitPane`/`DockLayout`, open-tab dot indicators, distro-stripped version badge |
| `F-02.2` | M1 | **IMPLEMENTED** | `clustivo-types/src/config.rs:AppConfig.aliases`; `state.rs:execute_k9s_command`; `views/palette.rs:PaletteMode::K9sCommand` | Complete `:command` mode & custom alias table |
| `F-02.3` | M1 | **IMPLEMENTED** | `clustivo-gui/src/views/palette.rs:mount_command_palette`; `state.rs:palette_items`; `host.rs` `mod+k`/`mod+p` | Complete fuzzy Command Palette with keycaps & badges |
| `F-02.4` | M1 | **PARTIAL** | `clustivo-gui/src/host.rs:handle_key_capture`; `views/palette.rs:mount_shortcuts_modal` | Missing user-remappable `keymaps.toml` persistence & `ShortcutRecorder` UI in Settings |
| `F-02.5` | M2 | **MISSING** | — | No Developer vs Operator sidebar persona preset toggle |
| `F-02.6` | M1/M2 | **PARTIAL** | `clustivo-gui/src/state.rs:ClusterRuntimeState` | Missing per-cluster persisted tabs/filters in SQLite `kv_state` & multi-window tab tear-out |
| `F-02.7` | M2 | **MISSING** | — | No `OverlayHandle` system tray quick-switcher, minimize-to-tray, or `App::on_reopen` macOS Dock handler |

### 3.3 Virtualized 100k+ Row Tables & Property Filter DSL

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-03.1` | M1 | **IMPLEMENTED** | `clustivo-k8s/src/watch.rs:INITIAL_CHUNK_SIZE`, `run_reflector_loop`; `clustivo-gui/src/views/table.rs` (`rune_kit::Table`); `WAKE_AGE_TICK` | Complete virtualized informer table w/ 2k chunks, delta reconnect, ticking Age |
| `F-03.2` | M1 | **PARTIAL** | `clustivo-types/src/filter.rs:ColumnFilterExpr` (full lexer/parser/eval); `views/table.rs` filter bar | Missing live column/distinct-value auto-suggestion `Popover` & removable tokenized filter chips |
| `F-03.3` | M1 | **IMPLEMENTED** | `clustivo-types/src/filter.rs:evaluate`; `clustivo-gui/src/views/table.rs:395-417` | Complete hidden-column match chips beside Name with `+N` overflow |
| `F-03.4` | M1 | **IMPLEMENTED** | `host.rs` `ctrl+z`; `shell.rs:header-error-zoom-btn`; `views/table.rs:table-error-zoom-btn` | Complete Error Zoom toggle |
| `F-03.5` | M1/M2 | **PARTIAL** | `views/table.rs` (`Table::on_sort`, column resize) | Missing double-click column auto-fit width persistence & Custom Label Columns promotion |
| `F-03.6` | M1 | **MISSING** | — | No `:all` (`ketall`) exhaustive cross-kind sweep with exclude chips & time-window filter |
| `F-03.7` | M3 | **MISSING** | — | No user-facing RFC 9535 JSONPath query bar (`jsonpath-rust`) & CSV/JSON export |

### 3.4 Workloads, Derived Worst-Pod Health & Node Intelligence

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-04.1` | M1 | **IMPLEMENTED** | `clustivo-types/src/identity.rs:ResourceKindRef`; `clustivo-k8s/src/discovery.rs`, `projection.rs`; `shell.rs` | Complete core workload & cluster resource discovery/listing |
| `F-04.2` | M1 | **PARTIAL** | `clustivo-k8s/src/projection.rs:compute_derived_pod_health`; `clustivo-analysis/src/triage.rs:derive_workload_status`; `real.rs:491`; `views/inspector.rs:350` | Missing inline `HoverCard` breakdown directly on Workload status pills in `views/table.rs` |
| `F-04.3` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:scale_workload`, `rollout_restart`, `delete_resource`, `force_finalize`; `views/inspector.rs:render_actions` | Missing M2 mutations: Rollout Pause/Resume/Rollback, CronJob Trigger/Suspend, Job Suspend, Pod Evict, UI Attach |
| `F-04.4` | M1/M2 | **PARTIAL** | `clustivo-analysis/src/node_topology.rs`; `views/topology.rs` Node Topology donuts | Missing inline allocatable CPU/Mem bars (amber ≥80%, red ≥95%) & condition hover card in Nodes table, kubelet `nodes/proxy/stats/summary` disk polling, and `dcgm-exporter` GPU query |
| `F-04.5` | M1 | **IMPLEMENTED** | `clustivo-analysis/src/node_topology.rs:detect_node_pool`; `capacity.rs`; `views/capacity.rs` + `views/topology.rs` | Complete EKS/Karpenter/GKE/AKS virtual Node Pool grouping |
| `F-04.6` | M2 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:cordon_node`, `uncordon_node`, `drain_node`; `clustivo-core/src/real.rs:189-260` | Not exposed via `CoreCommand`; missing Node Cordon/Uncordon/Drain dialog & Taint/Label editor in GUI |
| `F-04.7` | M1/M2 | **PARTIAL** | `clustivo-types/src/identity.rs:ResourceCategory::Dra`; `shell.rs` DRA section; `node_topology.rs:extract_pod_gpu_request` | Missing dedicated `ResourceSlice`/`ResourceClaim`/`DeviceClass` column projections & device attribute inspector |

### 3.5 Core, Networking, Storage, Config/Secrets, RBAC & Dynamic CRDs

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-05.1` | M1 | **PARTIAL** | `clustivo-k8s/src/discovery.rs`, `projection.rs`; `clustivo-analysis/src/topology.rs` Gateway API edges | Missing explicit 0-ready-endpoints Service warning pill in table & "Set Default IngressClass" action |
| `F-05.2` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/projection.rs`; `clustivo-core/src/real_helpers.rs:compute_used_by_refs` | Missing Safe PVC Resize dialog (`StorageClass.allowVolumeExpansion` check) & `resize_pvc` mutation |
| `F-05.3` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:reveal_secret`, `patch_secret_data`; `views/inspector.rs:render_secrets` | `patch_secret_data` not in `CoreCommand`; missing in-place raw/base64 editor, per-key trash+undo, and clipboard auto-clear timer |
| `F-05.4` | M1/M2 | **PARTIAL** | `clustivo-core/src/real_helpers.rs:compute_used_by_refs`; `clustivo-analysis/src/helpers.rs:parse_x509_not_after_ms` | Missing dedicated TLS Cert Expiry badge/inspector card (subject/issuer/SAN/expiry days) inside Secret drawer & `cert-manager` CRDs |
| `F-05.5` | M1 | **PARTIAL** | `clustivo-k8s/src/discovery.rs:fetch_crd_printer_columns`; `projection.rs:94-101` | `views/table.rs` does NOT render `record.extra_columns`; sidebar lists CRDs flat rather than collapsible `domain › api-group › Kind` tree |
| `F-05.6` | M3 | **MISSING** | — | No auto-activated micro-views for cert-manager, KEDA, Karpenter, CNPG, ESO, KubeVirt, OLM, Prometheus Operator |
| `F-05.7` | M3 | **MISSING** | — | No opt-in container / mounted PVC file browser via `exec` |

### 3.6 Inspector Drawer, Minimize-to-Dock, Live YAML/Diff, SSA, OpenAPI v3 Docs & Templates

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-06.1` | M1 | **PARTIAL** | `clustivo-gui/src/views/inspector.rs:render` (Back stack, Used-By links, 6 tabs) | Missing click-outside close, collapsible remembered cards, hover-to-copy button on every field/chip, clickable Owner/Node/SA/ConfigMap links |
| `F-06.2` | M1 | **IMPLEMENTED** | `views/inspector.rs:render_minimized_dock_tab`; `shell.rs:dock-min-drawer-*`; `host.rs` minimize/restore | Complete Minimize-to-Dock & restore workflow |
| `F-06.3` | M1 | **PARTIAL** | `views/inspector.rs:render_yaml` (`CodeView`/`CodeEditor`, `managedFields` toggle) | Missing YAML `FindBar`, debounced >50k-char validation, clickable cross-resource jump links |
| `F-06.4` | M1 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:apply_yaml` (SSA + dry-run); `views/inspector.rs:render_diff` (`DiffView`) | Missing 3-way conflict merge dialog when concurrent `resourceVersion` conflict occurs |
| `F-06.5` | M1 | **PARTIAL** | `CoreCommand::DiffResources`; `real.rs` + `mock.rs` (`strip_volatile_yaml_fields`) | Missing GUI trigger/resource picker to compare any two live objects across namespaces/clusters |
| `F-06.6` | M2 | **PARTIAL** | `clustivo-platform/src/store.rs:record_audit`, `list_audit_entries`; `safety.rs:record_mutation_audit`; `shell.rs:render_audit_dock` | Bottom Dock Audit tab only reads transient in-memory `gui.audit_log`, never loads persisted SQLite audit log or before/after diff viewer |
| `F-06.7` | M3 | **MISSING** | — | No `/openapi/v3` (or v2) fetcher/cache, side-by-side field docs, hover hints, or YAML autocomplete |
| `F-06.8` | M3 | **MISSING** | — | No 36 built-in YAML templates (6 groups, cluster-aware dimming) or Dock `+` launcher |
| `F-06.9` | M3 | **MISSING** | — | No bidirectional Form ↔ YAML editor or local folder / Kustomize / `helm template` drift diff |
| `F-06.10` | M2 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:apply_yaml` parses multi-doc YAML | Does not dependency-sort manifests (Namespaces/CRDs → Config/RBAC → Workloads); missing `Ctrl+s` native Save YAML dialog |

### 3.7 Multi-Pod Stern-Style Streaming Logs

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-07.1` | M1 | **PARTIAL** | `clustivo-k8s/src/logs.rs:stream_logs` (20-stream cap, notices); `views/logs.rs` | Does not watch for newly spawned rollout Pods to auto-attach/detach dynamically; no cross-cluster log fan-in |
| `F-07.2` | M1 | **PARTIAL** | `clustivo-terminal/src/logs.rs:color_index_for_pod`, `parse_ansi_spans`, `looks_like_json`, `detect_severity`; `views/logs.rs` | Missing click-to-inspect pretty-printed JSON log side drawer |
| `F-07.3` | M1 | **PARTIAL** | `clustivo-terminal/src/logs.rs:LogEngine` (ring buffer, include/exclude, `LogExportFormat::RawLinesOnly`); `views/logs.rs` | Missing GUI Exclude-regex input, relative `since` picker, real Copy Raw Lines Only clipboard button, and native file save dialog in `ExportLogs` (`host.rs:554`) |
| `F-07.4` | M3 | **MISSING** | — | No configurable external tracing/log deep links (Jaeger, Grafana/Loki, Kibana, Datadog) |

### 3.8 Embedded Terminal, Pod Exec & Node Debug Shell

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-08.1` | M1 | **PARTIAL** | `clustivo-terminal/src/emulator.rs` (`alacritty_terminal` 0.26, `encode_key`, `encode_bracketed_paste`, selection); `views/terminal.rs` | `views/terminal.rs` uses a bottom command `TextInput` instead of direct `on_key_capture` TTY forwarding (arrows/Tab/`vim`/`htop`), drag-selection copy, bracketed paste, and dynamic viewport resize |
| `F-08.2` | M1 | **PARTIAL** | `clustivo-k8s/src/exec.rs:exec_pod`, `attach_pod`; `clustivo-core/src/real.rs` | `host.rs:576` hardcodes `container: "app"` and `["/bin/sh"]`; missing container switcher, `bash`→`sh`→`ash` auto-detect, and UI `attach` trigger |
| `F-08.3` | M1 | **PARTIAL** | `clustivo-terminal/src/pty.rs:LocalPtyTransport`, `set_ephemeral_kubeconfig`; `clustivo-platform/src/process.rs:resolve_login_shell_path` | `RealCoreBackend` doesn't write an isolated temp kubeconfig per local shell session, doesn't inject hydrated macOS login `PATH`, and lacks per-cluster custom/keychain env vars |
| `F-08.4` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/exec.rs:create_node_debug_pod`, `delete_node_debug_pod`, `attach_ephemeral_container`; `views/terminal.rs` | Node debug pod works; `attach_ephemeral_container` (`kubectl debug` for distroless pods) is not exposed in `CoreCommand` or GUI |
| `F-08.5` | M2 | **MISSING** | — | No per-cluster `kubectl`/`helm` version skew detector or binary path override |

### 3.9 Resilient Port-Forward Manager

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-09.1` | M1 | **PARTIAL** | `views/port_forward.rs`; `clustivo-platform/src/store.rs:save_port_forward`/`list_port_forwards` | `Open` & `Copy` buttons (`host.rs:765`) only show a toast (no OS browser launch, no clipboard write); saved port-forwards in SQLite not restored on startup |
| `F-09.2` | M1 | **IMPLEMENTED** | `clustivo-k8s/src/portforward.rs:PortForwardManager`, `resolve_target_pod` (`EndpointSlice` rebind & stats) | Complete resilient Pod & Service port-forwarder with auto-rebind |
| `F-09.3` | M3 | **MISSING** | — | No built-in `hey`-style HTTP latency/RPS burst benchmark (`Ctrl+b`) |

### 3.10 Control Plane Health Strip, Cluster Pulse, Metrics & Capacity Matrix

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-10.1` | M1 | **IMPLEMENTED** | `clustivo-k8s/src/control_plane.rs:ControlPlaneProber`; `views/pulse.rs:control-plane-health-strip` | Complete `/livez`, `/readyz`, component status with honest `Not visible` |
| `F-10.2` | M1 | **IMPLEMENTED** | `views/pulse.rs` (KPI cards, dual `LineChart`, degraded workloads, events, sanitizer ring, independent partial-RBAC rendering) | Complete triage-first Pulse dashboard |
| `F-10.3` | M1 | **PARTIAL** | `clustivo-analysis/src/capacity.rs:compute_capacity_matrix`; `views/capacity.rs` | Missing collapsible tree-row expand/collapse and CSV/JSON export action |
| `F-10.4` | M1/M2 | **PARTIAL** | `clustivo-k8s/src/metrics.rs:MetricsClient` (`metrics.k8s.io`, Prometheus API Service Proxy, `X-Scope-OrgID`) | Missing external Prometheus/Mimir/Thanos URL client (Basic/Bearer/mTLS via keychain + `rustls-platform-verifier`), `cluster` label injection, and Prometheus config UI in Settings |
| `F-10.5` | M2 | **MISSING** | — | No CPU CFS throttling %, PSI contention, OOMKill memory wall, kubelet `nodes/proxy/stats/summary` PVC/disk stats, Prometheus `/api/v1/alerts`, LRU 16-object history cache, or Accessible Chart Table toggle |
| `F-10.6` | M2 | **PARTIAL** | `state.rs` `:ev` routing; `views/inspector.rs:render_events` | Missing dedicated Warnings-only quick toggle & Event Burst Histogram visualization |
| `F-10.7` | M2 | **MISSING** | — | No Interactive PromQL Metrics Explorer view or saved `promql.toml` snippets |
| `F-10.8` | M3 | **MISSING** | — | No Synchronized Time-Cursor correlation across Metrics, Timeline, and Logs |

### 3.11 4-Layout Resource Map, Node Topology, Pod Heatmap, Reachability & Change Timeline

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-11.1` | M1 | **IMPLEMENTED** | `clustivo-analysis/src/topology.rs:build_topology`; `views/topology.rs` (`ZoomPan`, 4 layouts, >400 Force fallback, edges, group boxes) | Complete 4-layout GPU topology map |
| `F-11.2` | M1 | **PARTIAL** | `topology.rs:compute_blast_radius`, `MAX_TOPOLOGY_NODES`, Kind Bridging; `views/topology.rs` | Missing hover path dimming, double-click/`Enter` open node in new tab, and circular pod-readiness ring + inline quick scale stepper on Grouped boxes |
| `F-11.3` | M1 | **PARTIAL** | `clustivo-analysis/src/xray.rs:build_xray_tree`; `views/xray.rs`; `views/topology.rs` 1/2-hop controls | Missing embedded 1/2-hop Object Ego Map tab inside `views/inspector.rs` |
| `F-11.4` | M2 | **MISSING** | — | No Whole-Map / Viewport PNG or PDF export |
| `F-11.5` | M2 | **IMPLEMENTED** | `clustivo-analysis/src/node_topology.rs:build_node_topology`; `views/topology.rs` Node Topology mode | Complete `Region → Zone → Node` donuts + Pod health squares |
| `F-11.6` | M2 | **MISSING** | — | No High-Density Pod/Node Tile Heatmap view (group by Node/NS/AZ/Label, color by Status/CPU/Mem/Restarts) |
| `F-11.7` | M2 | **IMPLEMENTED** | `clustivo-analysis/src/reachability.rs:compute_reachability`; `views/reachability.rs` | Complete zero-agent NetworkPolicy + Cilium L3/L4/L7 Source×Dest matrix + policy drawer |
| `F-11.8` | M2 | **PARTIAL** | `clustivo-analysis/src/timeline.rs:build_change_timeline`; `real.rs:412`; `views/timeline.rs` | Missing `CoreCommand::BuildChangeTimeline` / `CoreEvent::TimelineReady` live wiring and SQLite event history retention beyond K8s 1h TTL |
| `F-11.9` | M3 | **MISSING** | — | No Local SQLite Config Snapshot Time-Machine (point-in-time cluster diff) |
| `F-11.10` | M3 | **MISSING** | — | No Cilium Hubble / Istio live traffic edge overlay or Kubeshark companion launcher |

### 3.12 Native Helm v3 Inspection, Helm CLI & GitOps (Argo CD / Flux)

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-12.1` | M1 | **IMPLEMENTED** | `clustivo-helm/src/decoder.rs` (64 MiB cap, Secret + ConfigMap), `diff.rs`; `real.rs`; `views/helm.rs` (`DiffView`) | Complete zero-CLI Helm v3 inspector & revision diff |
| `F-12.2` | M2 | **PARTIAL** | `clustivo-helm/src/cli.rs:HelmCli`; `real.rs:helm_upgrade`, `helm_rollback`, `helm_uninstall` | Not exposed via `CoreCommand`; `views/helm.rs:344` Rollback button calls `DiffHelmRevisions`; missing Repo Browser, safe Markdown README viewer, Install/Upgrade dry-run UI |
| `F-12.3` | M2 | **PARTIAL** | `clustivo-helm/src/gitops.rs:parse_argocd_application`, `argocd_refresh_patch`; `views/helm.rs` | Missing `ApplicationSet`/`AppProject` parsing, `CoreCommand` Sync/Refresh wiring, and Argo Sync Dialog (Prune/Dry-run/Apply-only/Force/Revision) |
| `F-12.4` | M2 | **PARTIAL** | `clustivo-helm/src/gitops.rs:parse_flux_*`, `flux_reconcile_patch`, `flux_suspend_patch` | Not wired via `CoreCommand`/GUI; missing GitOps pipeline topology map & multi-cluster Fleet sync matrix |
| `F-12.5` | M3 | **MISSING** | — | No dynamic Helm install/upgrade form generation from `values.schema.json` |

### 3.13 Agentless Cluster Sanitizer, Pod Triage, Security/Trivy, Upgrade Pre-Checks & RBAC

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-13.1` | M1 | **IMPLEMENTED** | `clustivo-analysis/src/sanitizer.rs` (`CLV-101..CLV-555`, 0–100% score); `store.rs` suppressions; `views/sanitizer.rs` | Complete agentless Popeye sanitizer engine + UI |
| `F-13.2` | M1 | **IMPLEMENTED** | `clustivo-analysis/src/triage.rs:triage_pod_with_events`; `real.rs`; `views/inspector.rs:inspector-triage-card` | Complete deterministic Pod triage cards |
| `F-13.3` | M1 | **PARTIAL** | `clustivo-k8s/src/rbac.rs:RbacEvaluator`; `clustivo-analysis/src/rbac.rs:build_rbac_subject_tree`, `who_can`; `views/rbac.rs` | `RbacEffectiveSummary` does NOT yet disable/tooltip forbidden Exec/PF/Secret/Delete controls in `views/table.rs` & `views/inspector.rs` |
| `F-13.4` | M2 | **MISSING** | — | No Offline Upgrade Readiness & K8s API-Deprecation Scanner (`v1.30–v1.36+` matrix, kubelet skew, PDB drain blockers) |
| `F-13.5` | M3 | **MISSING** | — | No Cloud IAM ↔ RBAC insights (IRSA/Pod Identity/`aws-auth`/GKE WIF/AKS Workload ID) or SA Kubeconfig export |
| `F-13.6` | M3 | **MISSING** | — | No Security Center (local `trivy` CLI scanner + Trivy Operator CRDs `VulnerabilityReport`/`ConfigAuditReport`/`RbacAssessmentReport`/`SbomReport`) |
| `F-13.7` | M3 | **MISSING** | — | No Custom Policy / Guardrail rule packs or SARIF export |

### 3.14 Local-First FinOps & Rightsizing Estimator

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-14.1` | M2/M3 | **PARTIAL** | `clustivo-analysis/src/capacity.rs:compute_rightsizing_recommendations`; `views/capacity.rs` | Missing `VerticalPodAutoscaler` CRD parsing, `CoreEvent` plumbing for recommendations, and PR-ready YAML strategic-merge patch export |
| `F-14.2` | M3 | **PARTIAL** | `clustivo-analysis/src/capacity.rs:LocalPricingConfig` | Missing editable cloud pricing sheet in Settings & optional OpenCost `/allocation` API Service Proxy client |
| `F-14.3` | M2 | **PARTIAL** | `clustivo-k8s/src/mutations.rs:drain_node` (429 PDB tracking) | Missing PDB & single-replica reliability risk badges in Drain preview dialog & Rightsizing cards |

### 3.15 Extensibility, Declarative Plugins, "Ask First" AI Agent Panel & Read-Only MCP

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-15.1` | M2 | **MISSING** | — | No declarative `plugins.toml` action plugin loader/executor (`$CONTEXT`/`$NAMESPACE`/`$NAME`/`$KIND`) |
| `F-15.2` | M3 | **MISSING** | — | No ACP & BYOK/Ollama "Ask First" AI Agent Panel (auto-discovered CLIs, scoped kubeconfig, Secret redaction, Approve/Deny diff gate, inline YAML "Ask AI") |
| `F-15.3` | M3 | **MISSING** | — | No opt-in Local Read-Only MCP Server (`127.0.0.1`, allowlists, Secret redaction) |
| `F-15.4` | M3 | **MISSING** | — | No sandboxed WASM extension API |

### 3.16 Accessibility, Themes, i18n, Export & Supply-Chain

| ID | Milestone | Status | Exact Code Evidence (`file:symbol`) | Specific Missing Capability / Gap |
| :--- | :---: | :---: | :--- | :--- |
| `F-16.1` | M1 | **IMPLEMENTED** | `clustivo-gui/src/theme.rs:ClustivoTheme` (Adaptive, StudioLight, HighContrast AAA, K9sDense, `'tnum' 1`, font scale, reduced motion) | Complete theming system |
| `F-16.2` | M1 | **IMPLEMENTED** | `clustivo-i18n/src/tables.rs` (100% EN/VI parity); `rune/accessibility`; `tests/visual_layout_audit.rs` | Complete localization & OS accessibility foundation |
| `F-16.3` | M1/M3 | **PARTIAL** | `.github/workflows/release.yml` (`cargo-sbom` CycloneDX) | Missing real native Save-File export dialogs in GUI for YAML, logs, capacity CSV/JSON, and sanitizer JSON reports |
| `F-16.4` | M2 | **MISSING** | — | No Sanitized Workspace Preset Bundle export/import (TOML/JSON stripping secrets) |
| `F-16.5` | M3 | **MISSING** | — | No headless CLI automation flags (`--snapshot`, `--sanitize`, `--diff`) outputting JSON/JSONL |

---

## 4. Crate-by-Crate Gap Summary

| Crate | Current Health | Top Gaps to Close in Round 1 |
| :--- | :---: | :--- |
| `clustivo-types` | Strong L0 | Add `CoreCommand`/`CoreEvent` variants for Node Cordon/Drain, Rollout Pause/Resume/Rollback, CronJob Trigger/Suspend, PVC Resize, Secret Patch, Timeline, Node Topology, SQLite Audit Load, Helm CLI/Repo/Rollback, Argo Sync/Flux Reconcile, PromQL/Alerts/Kubelet stats, Upgrade Readiness, OpenAPI v3, Trivy/Security, Plugins, Workspace Presets, AI/MCP config |
| `clustivo-platform` | Strong L0.5 | SQLite schema v2 (`timeline_events`, `config_snapshots`, `app_projects`); `~/.ssh/config` + VS Code host parser; cross-OS clipboard (`arboard`) + browser-open helpers; `plugins.toml` & `promql.toml` & `keymaps.toml` loaders |
| `clustivo-k8s` | Strong L1 | Manage `SshTunnelHandle` lifecycle in `ClusterPool`; live rollout-watching multi-pod logs; mutations (`rollout_pause/resume/rollback`, `trigger/suspend_cronjob`, `evict_pod`, `resize_pvc`, `set_default_ingress_class`, node taint/label, multi-doc dependency sort); kubelet `stats/summary`, external Prom/Mimir + `/api/v1/alerts`; `/openapi/v3` fetcher; exec device-code parser; SA TokenRequest kubeconfig export; QPS/burst limiter |
| `clustivo-helm` | Strong L1 | Argo `ApplicationSet`/`AppProject` + Sync patch builder (Prune/Dry-run/Force/Revision); Helm `values.schema.json` parser & local `helm template` preview; multi-cluster Fleet GitOps matrix |
| `clustivo-analysis` | Strong L1 | Offline K8s API-Deprecation & Upgrade Readiness scanner (`v1.30–v1.36+`); structured X.509 TLS Cert Inspector; Cloud IAM ↔ RBAC analyzer (IRSA/WIF/AKS); VPA CRD parser + PR-ready rightsizing YAML patch + PDB/single-replica guardrails; Local Dev Cluster detector; Custom Policy packs + SARIF export |
| `clustivo-terminal` | Strong L1 | Ephemeral isolated temp kubeconfig generator w/ auto-cleanup; macOS login `PATH` + per-cluster env var injection; LogEngine JSON pretty-printer helper |
| `clustivo-core` | Strong L2 | Spawn live `KubeconfigWatcher`; wire ALL new `CoreCommand`s across `RealCoreBackend` + `MockCoreBackend`; load/save persisted port-forwards & SQLite audit/timeline history; add clean Layer 2 modules (preserving 9-crate DAG!) for Declarative Plugins, Trivy CLI + Operator CRDs, Cloud Import Wizards (EKS/AKS/GKE), Sanitized Workspace Presets, Opt-In ACP/BYOK AI "Ask First" engine, and Local Read-Only MCP (`127.0.0.1`) |
| `clustivo-i18n` | Strong L2.5 | Add EN/VI keys (100% parity) for all new M2/M3 views, dialogs, and actions |
| `clustivo-gui` | Good M1 Shell | Close ALL 14 unwired UI/backend bugs first (real clipboard/browser/file-save, real Helm Rollback & GitOps Reconcile, real Pod container picker + raw TTY key forwarding, RBAC button gating, CRD `additionalPrinterColumns`, Workload `HoverCard`, Node allocatable bars, `TogglePreviousNamespace` re-watch, SQLite Audit load, Timeline live wire); then add Catalog view, Fleet view, 64px Icon Rail, `TabStrip`/Split panes, In-Place Secret Edit, Cordon/Drain & PVC Resize dialogs, PromQL Explorer + Alerts, Pod Heatmap, Upgrade Readiness, OpenAPI Docs + 36 Templates, Security/Trivy, Network Profiles, AI/MCP panel, and CLI `--snapshot`/`--sanitize` |

---

## 5. Actionable Round 1 Parallel Implementation Plan

> **Architecture Constraint:** Preserve the strict **9-crate acyclic DAG** (`AGENTS.md`). Do NOT add a 10th crate; new Layer 2 capabilities (Plugins, Trivy runner, Cloud Wizards, AI/MCP host) belong as modular submodules inside `crates/clustivo-core/src/`.

### Execution Wave Structure (Zero File Overlap)

```mermaid
flowchart LR
    W1["Wave 1 — Track R1-0 (neon)\nclustivo-types + clustivo-platform + clustivo-i18n"]

    W2A["Wave 2 — Track R1-A (neon)\ncrates/clustivo-k8s"]
    W2B["Wave 2 — Track R1-B (neon)\ncrates/clustivo-analysis"]
    W2C["Wave 2 — Track R1-C (helium)\ncrates/clustivo-helm + crates/clustivo-terminal"]

    W3["Wave 3 — Track R1-D (neon)\ncrates/clustivo-core"]

    W4A["Wave 4 — Track R1-E1 (neon)\nclustivo-gui: shell, host, state, table, inspector, terminal, logs, port_forward, catalog, fleet"]
    W4B["Wave 4 — Track R1-E2 (helium)\nclustivo-gui: helm, pulse, topology, heatmap, promql, upgrade, security, settings, ai_panel, preview/audits"]

    W1 --> W2A
    W1 --> W2B
    W1 --> W2C
    W2A --> W3
    W2B --> W3
    W2C --> W3
    W3 --> W4A
    W4A --> W4B
```

### Detailed Parallel Tracks & Model Assignment (`neon` vs `helium`)

| Track | Model | Exclusively Owned Paths | Core Scope & Closure Targets |
| :--- | :---: | :--- | :--- |
| **R1-0: Contracts, Platform & i18n** | **`neon`** | `crates/clustivo-types/**`, `crates/clustivo-platform/**`, `crates/clustivo-i18n/**` | Extend `CoreCommand`/`CoreEvent` & DTOs for all M1/M2/M3 gaps (Cordon/Drain, Rollout/CronJob/PVC/SecretEdit, Timeline, NodeTopo, AuditHistory, Helm CLI/Repo, GitOps Sync/Reconcile, PromQL/Alerts/Kubelet, UpgradeReadiness, TlsCerts, CloudIam, OpenApiDocs, Templates, Trivy/Security, Plugins, WorkspacePresets, CloudWizards, Ai/Mcp); SQLite v2 migrations (`timeline_events`, `config_snapshots`, `app_projects`); `~/.ssh/config` + VS Code host discovery parser; OS clipboard/browser helpers; `plugins.toml`/`promql.toml`/`keymaps.toml` persistence; 100% EN/VI i18n keys. |
| **R1-A: K8s Engine Deepening** | **`neon`** | `crates/clustivo-k8s/**` | Managed `SshTunnelHandle` lifecycle in `ClusterPool`/`ClusterSession`; live rollout-watching multi-pod logs (`logs.rs`); mutations (`rollout_pause`/`resume`/`rollback`, `trigger_cronjob`, `suspend_cronjob`, `evict_pod`, `resize_pvc` w/ StorageClass check, `set_default_ingress_class`, node taint/label, multi-doc dependency-ordered `apply_yaml`); kubelet `nodes/proxy/stats/summary` (disk + PVC); external Prometheus/Mimir URL client (`rustls-platform-verifier`, Basic/Bearer/mTLS, `cluster` label injection) + `/api/v1/alerts`; `/openapi/v3` schema fetcher & cache; exec device-code SSO parser; SA `TokenRequest` kubeconfig export; client-side QPS/burst limiter; expanded `fakekube` integration tests. |
| **R1-B: Analysis & Intelligence Engines** | **`neon`** | `crates/clustivo-analysis/**` | Pure-Rust Offline Upgrade Readiness & API-Deprecation Scanner (`v1.30–v1.36+`, kubelet skew, PDB drain blockers); structured X.509 TLS Cert Inspector; Cloud IAM ↔ RBAC analyzer (IRSA/Pod Identity/`aws-auth`/GKE WIF/AKS Workload ID); VPA CRD parser + PR-ready YAML strategic-merge rightsizing patch generator + PDB/single-replica reliability guardrails; Local Dev Cluster detector; Custom Policy/Guardrail pack evaluator w/ SARIF export; `:all` exhaustive sweep helper; comprehensive unit tests. |
| **R1-C: Helm/GitOps & Terminal/Logs Polish** | **`helium`** | `crates/clustivo-helm/**`, `crates/clustivo-terminal/**` | `clustivo-helm`: Argo `ApplicationSet`/`AppProject` + Sync patch builder (Prune/Dry-run/Apply-only/Force/Revision); Helm `values.schema.json` extractor & local `helm template` dry-run preview; multi-cluster Fleet GitOps matrix. `clustivo-terminal`: automatic ephemeral temp kubeconfig creation/cleanup in `LocalPtyTransport` + macOS login-shell `PATH` + custom env vars; `LogEngine` JSON pretty-printer & explicit Include/Exclude regex API; unit tests. |
| **R1-D: Core Orchestrator, Plugins, Security & AI/MCP** | **`neon`** | `crates/clustivo-core/**` | Spawn live `KubeconfigWatcher` on startup; wire ALL new `CoreCommand`s in BOTH `RealCoreBackend` & `MockCoreBackend`; persist & reload SQLite port-forwards, audit log, timeline events & config snapshots; implement clean Layer 2 submodules: `plugins.rs` (`plugins.toml`), `security.rs` (local `trivy` CLI + Trivy Operator CRDs + SBOM), `cloud_wizards.rs` (EKS/AKS/GKE local CLI discovery), `presets.rs` (sanitized workspace bundle export/import), `ai_acp.rs` (ACP + BYOK/Ollama "Ask First" agent w/ scoped kubeconfig, Secret redaction, Approve/Deny diff gate), `mcp.rs` (opt-in `127.0.0.1` read-only MCP server), `opencost.rs` (OpenCost proxy); update `SafetyGuard` & `real_backend_e2e.rs`. |
| **R1-E1: GUI Critical Wiring, Shell & Core Views** | **`neon`** | `crates/clustivo-gui/src/{main,lib,host,state,shell,widgets,theme}.rs`, `views/{mod,table,inspector,logs,terminal,port_forward,palette,catalog,fleet}.rs` | Close all 14 unwired M1/M2 UI bugs: real OS clipboard/browser/native file-save (`PortForward` Open/Copy, hover-to-copy, `Ctrl+s` YAML, raw Log/Capacity export), Pod container picker + `bash`/`sh`/`ash` detect + raw `on_key_capture` TTY terminal & resize, `RbacEffectiveSummary` button gating + tooltips, CRD `additionalPrinterColumns` columns in `table.rs`, Workload `HoverCard` + Node allocatable bars, `:all` sweep, Cross-Resource Diff picker, Filter DSL autocomplete popover, `TogglePreviousNamespace` re-watch, SQLite Audit Log load; add Cluster Catalog view, Fleet Overview, 64 px collapsed icon rail + CRD domain tree + `TabStrip`/Split panes, Persona presets, `App::on_reopen` & `OverlayHandle` tray, Inspector Ego Map tab + In-Place Secret Edit + TLS Cert card + Cordon/Drain & PVC Resize & Rollout dialogs + OpenAPI v3 side-by-side docs + 36 YAML templates launcher; CLI `--snapshot`/`--sanitize`/`--diff` flags. |
| **R1-E2: GUI Rich M2/M3 Operational Views & Visual Audits** | **`helium`** | `crates/clustivo-gui/src/views/{helm,pulse,topology,capacity,sanitizer,rbac,reachability,timeline,settings,promql,heatmap,upgrade,security,ai_panel}.rs`, `preview.rs`, `tests/visual_layout_audit.rs` | Fix Helm Rollback & GitOps Reconcile wiring + add Helm Repo browser (Markdown README), Install/Upgrade dry-run diff, Argo Sync Dialog & GitOps Fleet Matrix; add Interactive PromQL Explorer + Alerts + PSI/CFS/OOM wall + Accessible Chart Table View; Live Events (`:ev`) burst histogram; High-Density Pod/Node Tile Heatmap; Map PNG/PDF export & hover dimming; Upgrade Readiness Scanner view; Security/Trivy Center; Network Profiles + SSH Host Picker + Cloud Wizards + Pricing Sheet + Keymap Recorder + Workspace Presets in Settings; Opt-In "Ask First" AI Agent Panel & Local MCP toggle; expand `preview.rs` & sharded `visual_layout_audit.rs` + fresh `CpuPainter` PNG verification! |

### Target Post-Round-1 Exit Criteria

After completing Waves 1–4 and verifying via `scripts/verify.sh` + `scripts/gui_smoke.sh`:
- **0** broken/placeholder UI buttons (Helm Rollback, GitOps Reconcile, Port-Forward Open/Copy, Log Export, Pod Exec container picker all live & tested).
- **100%** of M1 features (`IMPLEMENTED`, zero `PARTIAL` or `MISSING`).
- **≥90%** of M2 features (`IMPLEMENTED` end-to-end).
- Core M3 foundations (OpenAPI v3 docs, 36 templates, Security/Trivy, Cloud Wizards, FinOps Rightsizing patches, ACP/BYOK AI "Ask First" panel, Local Read-Only MCP, CLI `--snapshot`/`--sanitize`) operational and ready for Round 2 deep polish & edge-case hardening.

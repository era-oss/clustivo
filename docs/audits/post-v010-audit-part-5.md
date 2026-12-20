# Post-`v0.1.0` Feature Re-Audit & Upgrade Review — Part 5 (Pillar 21: `F-23.1`–`F-23.10`)

- **Audited Commit:** `d225182`
- **Scope:** Pillar 21 (`docs/spec-f23-expansion.md`) — ALL 10 Opt-In Expansion Features (`F-23.1` through `F-23.10`) across all 9 workspace crates (`clustivo-types`, `clustivo-platform`, `clustivo-analysis`, `clustivo-k8s`, `clustivo-helm`, `clustivo-terminal`, `clustivo-core`, `clustivo-i18n`, `clustivo-gui`).
- **Methodology:** Read-only end-to-end source trace from CLI flags / UI controls (`views/*.rs`, `shell.rs`, `cli.rs`, `main.rs`) through `GuiAction` (`host.rs`, `state.rs`) → `CoreCommand` (`command.rs`, `daemon/client.rs`, `daemon/server.rs`) → `RealCoreBackend` & `MockCoreBackend` (`real.rs`, `real_ops.rs`, `mock.rs`, `mock_ops.rs`) → Layer 0.5/1/2 engines → `CoreEvent` → `GuiState` → rendered Rune views / HTTP responses. Zero speculation; every defect cites exact `file:line` verified in `d225182`.

---

## 1. Executive Summary Table

| ID | Feature | End-to-End Verdict | Crit | High | Med | Low | Total Bugs | Upgrades | Primary Finding |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `F-23.1` | Encrypted Team/Org Sync & Shared Spaces (`:sync`) | **Partial** (Crypto/Transport solid; GUI state & Git bootstrap bugs) | 0 | 2 | 2 | 0 | 4 | 3 | Missing `ConfigLoaded` wipes Keychain refs on toggle; Git push fails on new remote branch |
| `F-23.2` | Self-Hosted Multi-Tenant Web Mode (`--web-server`) | **Partial** (Strong HTTP/TLS hardening; Desktop token & SSE gaps) | 0 | 2 | 2 | 0 | 4 | 3 | Desktop Settings hides auto-generated Bearer token; SSE logs hardcode `follow: false` |
| `F-23.3` | eBPF / Cilium Hubble Relay & L7 Flow Inspector (`:hubble`) | **Partial** (Clean bridge/parser; stale flow slice & inflated RPS) | 0 | 1 | 2 | 0 | 3 | 3 | UI renders oldest 200 flows (`.take(200)`) instead of newest; RPS reports cumulative count |
| `F-23.4` | Autonomous Optimization & GitOps PR Generator (`:gitops-pr`) | **Broken E2E (Forge PR)** / Partial (Local) | 1 | 2 | 1 | 0 | 4 | 3 | `gh`/`glab` invoked without `git push`; invalid quoted PDB `minAvailable: "1"`; rigid UI |
| `F-23.5` | Local K8s Lifecycle & Cluster API (`:local-clusters`) | **Partial** (Safe isolation & CAPI parser; Prod `vcluster` deadlock) | 0 | 1 | 1 | 0 | 2 | 3 | `vcluster` Create/Start/Stop pass `confirmation_name: None`; `k3d` Create never auto-imports |
| `F-23.6` | Staging Traffic Intercept & Isolation (`:intercept`) | **Broken E2E (MirrorD GUI)** / Partial (CLI Spec) | 1 | 0 | 1 | 1 | 3 | 3 | GUI omits `local_command`, failing 100% of `MirrorD` `exec` launches; early modal close |
| `F-23.7` | In-Cluster CI/CD Pipelines & IDP Cards (`:pipelines`) | **Mostly Working** (Solid parser & strict HTTPS; container log gap) | 0 | 1 | 1 | 0 | 2 | 2 | 1-click Step Logs drops `step.container_name`; duplicate button keys across runs |
| `F-23.8` | Live Runtime Security Streams (Falco/Tetragon) (`:runtime-sec`) | **Partial** (Hardened webhook & Attack Path boost; standalone push gap) | 0 | 2 | 1 | 0 | 3 | 3 | Webhook push dead in standalone GUI; auto-generated Bearer token hidden; no chunked HTTP |
| `F-23.9` | Multi-Cluster Fleet & Federation (`:federation`) | **Mostly Working** (Clean read-only hub; status accuracy polish) | 0 | 0 | 1 | 0 | 1 | 2 | Karmada `PropagationPolicy` fake 100% ready; Fleet `k8s_version` shows `"Active"` |
| `F-23.10` | Helm/Kustomize Template Preview & WASM Registry | **Partial** (Strong security boundaries; offline drop & config clobber) | 0 | 2 | 1 | 0 | 3 | 2 | Offline preview dropped when `active_cluster == None`; WASM toggle clobbered on `SaveSettings` |
| **Total** | **Pillar 21 (`F-23.1`–`F-23.10`)** | **2 Broken E2E · 6 Partial · 2 Mostly Working** | **2** | **13** | **13** | **1** | **29** | **27** | **Zero architectural/layering violations; defects concentrated in GUI state sync & CLI ergonomics** |

**Architectural & Security Posture Check (`AGENTS.md`):**
- **9-Crate Acyclic DAG:** Fully preserved. `clustivo-analysis` remains 100% pure in-memory; `clustivo-types` has zero `tokio`/`kube`/`rusqlite`/`rune`; `clustivo-core` has zero `rune`/`clustivo-i18n`; `clustivo-i18n` contains 122 F-23 entries across EN/VI (`crates/clustivo-i18n/src/tables.rs`).
- **Zero New External Crates & Local-First:** Verified — pure-Rust ChaCha20+HMAC-SHA256+PBKDF2+HKDF+SigV4 (`sync_crypto.rs`), pure-Rust `rustls::ServerConnection` (`web_server.rs`), zero CDN `<45 KiB` web bundle (`web_assets.rs`), zero telemetry, and full `MockCoreBackend` + `DaemonCoreBackend` command parity (`mock_ops.rs:3759-5070`, `daemon/client.rs:237-345`).
- **Cross-Platform Process Discipline:** All external CLIs (`git`, `gh`, `glab`, `hubble`, `k3d`, `kind`, `minikube`, `vcluster`, `MirrorD`, `telepresence`, `kubectl-sniff`, `helm`, `kustomize`, `kubectl`) spawn via `command_no_window` with explicit argv vectors and `--` option guards.

---

## 2. Per-Feature Deep End-to-End Trace (`F-23.1`–`F-23.10`)

### 2.1 `F-23.1` — Encrypted Team/Org Sync & Shared Spaces (`:sync`)

- **End-to-End Trace:**
  1. **Entry & UI:** Command palette `:sync` / `:spaces` (`crates/clustivo-gui/src/state.rs:4330-4333`) or Sidebar `ActiveView::TeamSync` (`crates/clustivo-gui/src/shell.rs:1910, 1946`) renders `crates/clustivo-gui/src/views/team_sync.rs:1-709` and auto-dispatches `CoreCommand::ListTeamSyncSpaces` (`crates/clustivo-gui/src/host.rs:7287-7293`).
  2. **Actions → Commands:** Save Config (`views/team_sync.rs:365-384`), Preview Diff (`386-397`), Pull (`399-413`), Push (`415-429`), `allow_import_plugins` Switch (`448-464`), and Conflict Resolution buttons (`500-544`) emit `GuiAction::ConfigureTeamSync`, `ListTeamSyncSpaces`, `PreviewTeamSyncDiff`, `PullTeamSyncSpace`, `PushTeamSyncSpace`, `ResolveTeamSyncConflict`. `host.rs:6542-6613` immediately zeroizes and clears `team_sync_passphrase_edit` and `team_sync_backend_secret_edit` (`host.rs:6550-6555`) before dispatching to `TaskSlot::TeamSync` (`SpawnPolicy::ReplacePrevious`).
  3. **Core & Platform:** `crates/clustivo-core/src/real_ops.rs:4125-4260` routes to `crates/clustivo-core/src/team_sync.rs` (and `mock_ops.rs:3759-4109` for demo mode). `store_team_sync_secrets` (`team_sync.rs:51-129`) persists secrets strictly in `KeychainBackend` (`CLUSTIVO_KEYCHAIN_SERVICE`). `build_sanitized_team_payload` (`team_sync.rs:176-206`) exports presets + sanitized `cluster_workspaces` and fails closed on `contains_forbidden_secret_fields` (`team_sync.rs:210-218`). PBKDF2-HMAC-SHA256 (600,000 iterations, floor 100k, ceiling 2M) + HKDF-SHA256 + RFC 8439 ChaCha20 + EtM HMAC-SHA256 runs off the async runtime via `tokio::task::spawn_blocking` (`team_sync.rs:709-725`, `crates/clustivo-platform/src/sync_crypto.rs:251-409`). Transports cover Local (`0o600`, canonical containment, symlink refusal, 8 MiB cap), Git (`command_no_window` + `--` + intermediate symlink walk `DR-23`), WebDAV, and S3 SigV4 (`ureq` + `rustls` + `max_redirects(0)`, refusing non-loopback `http://` unless opted in, `crates/clustivo-platform/src/sync_transport.rs:84-936`). `pull_team_sync_space` double-gates `SEC-06` via `allow_import_plugins && config.team_sync.allow_import_plugins` (`team_sync.rs:856`).
  4. **Events → View:** `CoreEvent::TeamSyncStatusUpdated` and `TeamSyncSpacesListed` update `gui.team_sync_status` / `gui.team_sync_spaces` (`state.rs:6230-6244`) and show a toast.
- **Verdict:** **Partial** — Cryptography, Keychain storage, secret sanitization, `spawn_blocking` offload, `SEC-06` plugin gating, and passphrase zeroization are production-grade, but `ConfigLoaded` state synchronization, Git first-push bootstrapping, and UI backend/diff fidelity have concrete defects.
- **Bugs Found:** `BUG-P5-01` (High), `BUG-P5-02` (High), `BUG-P5-03` (Medium), `BUG-P5-04` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **Emit `CoreEvent::ConfigLoaded` on all config-mutating sync handlers & pre-populate UI backend fields:** Sync `gui.config` immediately after Configure/Pull/Push/Resolve and add dedicated UI fields for S3 `region` / `object_prefix`, Git `remote_name` / `subdir`, and `allow_insecure_http` (plus backend connectivity "Test Connection" button).
  2. **True Three-Way Structural Merge & Section Diff Viewer:** Replace `serialize_preset_bundle_for_import` JSON→TOML round-trip (`team_sync.rs:758-827`) with direct `WorkspacePresetBundle` merging across all sections (`aliases`, `promql_snippets`, `external_links`, `cluster_workspaces`, `policy_packs`, `app_projects`) and render itemized diffs in `views/team_sync.rs`.
  3. **Passphrase Rotation & Multi-Space Listing for S3/WebDAV/Git:** Support S3 `ListObjectsV2` / WebDAV `PROPFIND` / Git directory enumeration in `list_team_sync_spaces` plus a guided re-key workflow that re-seals envelopes under a new passphrase with revision bump.

---

### 2.2 `F-23.2` — Self-Hosted Multi-Tenant Web Mode (`clustivo --web-server`)

- **End-to-End Trace:**
  1. **Entry & CLI/UI:** Headless & GUI binary entry in `crates/clustivo-gui/src/main.rs:261, 343-351, 594` (works cleanly with `--no-default-features`) calls `run_web_server_foreground` (`crates/clustivo-gui/src/cli.rs:896-951`), parsing `--web-server`, `--bind`, `--allow-remote`, `--web-auth-token-env`, `--web-oidc-*`, `--web-trusted-proxy-cidr`, `--web-public-host`, `--web-tls-cert`/`--web-tls-key`, `--web-read-only`, `--web-allow-mutations` (`cli.rs:257-305`). Desktop Settings exposes a Start/Stop card (`crates/clustivo-gui/src/views/settings.rs:589-782`) dispatching `GuiAction::StartWebServer`/`StopWebServer`/`GetWebServerStatus` (`host.rs:6614-6639`, stripping `auth_token` from `gui.config.web_server` per `DR-10`).
  2. **Core & HTTP/TLS Engine:** `real_ops.rs:4261-4289` drives `WebConsoleServer` (`crates/clustivo-core/src/web_server.rs:497-835`) backed by `Arc<dyn CoreBackend>` (and `mock_ops.rs:4111-4191`). `validate_web_server_config` (`web_server.rs:365-456`) fails closed on non-loopback binds without `allow_remote`, weak tokens (`<24` chars), or missing OIDC `trusted_proxy_cidrs`. Native TLS 1.2/1.3 runs via `RustlsServerStream` (`web_server.rs:241-351`, symlink-checked PEM loading). Every connection enforces `Semaphore(128)`, `15s` I/O timeout, `32 KiB` header / `1 MiB` body caps, DNS-rebinding `Host` allowlist (`403`), exact `(scheme, host, port)` `Origin` + `Sec-Fetch-Site` checks (`403`), CSRF guard (`X-Clustivo-CSRF: 1` or Bearer), constant-time Bearer / CIDR-gated OIDC auth, and strict CSP/security headers (`web_server.rs:942-1510`).
  3. **Routes & Embedded UI:** Serves `<45 KiB` zero-CDN assets (`INDEX_HTML`, `APP_CSS`, `APP_JS` in `crates/clustivo-core/src/web_assets.rs:1-453`), plus `/api/v1/health`, `/api/v1/clusters`, `/api/v1/error-logs`, `/api/v1/clusters/{id}/resources/{kind}`, `/api/v1/clusters/{id}/yaml/{kind}/{ns}/{name}` (unconditional Secret redaction), `/api/v1/clusters/{id}/pulse`, `/api/v1/clusters/{id}/logs/{ns}/{pod}` (SSE), and `POST /api/v1/clusters/{id}/actions/{restart|scale}` (read-only gated).
- **Verdict:** **Partial** — Hardened HTTP/TLS/auth/CSP/redaction foundations and `--no-default-features` headless parity are rock-solid, but Desktop Settings token lockout, non-following SSE logs, missing CLI tenant-scoping flags, and unimplemented OIDC token passthrough block production multi-tenant deployment.
- **Bugs Found:** `BUG-P5-05` (High), `BUG-P5-06` (High), `BUG-P5-07` (Medium), `BUG-P5-08` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **True Streaming SSE Logs + Query Controls & Formatted UI:** Honor `?follow=true&container=...&tail=200&previous=false` in `handle_sse_pod_logs`, send SSE heartbeats (`: keepalive\n\n`) so reverse proxies do not drop idle connections, and parse JSON frames in `app.js` with container selector + auto-scroll toggle.
  2. **Per-Tenant CLI/Config Scoping & Real OIDC Impersonation:** Add `--web-allowed-clusters` / `--web-allowed-namespaces` CLI flags (merging with `config.toml`), map OIDC groups to cluster/namespace RBAC policies, and wire `oidc_token_header` into per-request Kubernetes bearer/impersonation headers so web users cannot exceed their own cluster RBAC.
  3. **Complete Desktop Settings Card & Web UI Operational Polish:** Surface an in-memory copyable one-time session token (never persisted to `config.toml` or logs), bind/TLS/tenant inputs in Settings, and add guarded Restart/Scale action modals (with Production name confirmation) in `web_assets.rs` when `WRITABLE`.

---

### 2.3 `F-23.3` — eBPF / Cilium Hubble Relay & L7 Flow Inspector (`:hubble`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:hubble` / `:flows` (`state.rs:4344-4355`) or Topology tab button (`crates/clustivo-gui/src/views/topology.rs:53-75`) activates `gui.topology_hubble_tab = true` and renders `render_hubble_l7_inspector` (`views/topology.rs:1138-1409`).
  2. **Actions → Commands:** Refresh (`FetchHubbleL7Flows`), Start Stream (`StartHubbleFlowStream`), Stop Stream (`StopHubbleFlowStream`), and L7 Overlay toggle (`ToggleTopologyTrafficOverlay`) dispatch through `host.rs:6641-6677` on `TaskSlot::HubbleFlows` (`SpawnPolicy::ReplacePrevious`, with explicit slot cancellation on stop at `host.rs:7732-7734`).
  3. **Core, K8s & Analysis:**
     - **Prometheus Fallback (`FetchHubbleL7Flows`):** `real_ops.rs:4292-4328` queries external or discovered in-cluster Prometheus via `query_hubble_l7_metrics` (`crates/clustivo-k8s/src/metrics.rs:1150-1318`).
     - **Live CLI Bridge (`StartHubbleFlowStream`):** `real_ops.rs:4331-4396` manages generation-keyed `CancellationToken`s in `hubble_bridges()` and spawns `HubbleBridgeHandle` (`crates/clustivo-core/src/hubble_bridge.rs:43-348`) running `hubble observe --output json --follow` via `command_no_window`, strict argv validation (`build_hubble_observe_args:102-146`), cancel-safe bounded line reading (`MAX_HUBBLE_LINE_BYTES = 1 MiB`), 5,000-flow `VecDeque` ring, 200 ms batching, and clean kill/reap on cancel.
     - **Pure Analysis:** `crates/clustivo-analysis/src/hubble_flows.rs:21-439` parses nested/flat Hubble JSON, aggregates `(src, dst, protocol)` sorted-quantile `p50`/`p95`/`p99` + error rates, and produces `TrafficEdgeMetric` overlays consumed by `views/topology.rs:518-524`.
  4. **Events → View:** `CoreEvent::HubbleFlowBatchReady` updates `cs.hubble_flows` and `cs.traffic_edges` (`state.rs:6248-6255`).
- **Verdict:** **Partial** — CLI validation, bounded line reading, clean cancellation/reaping, and L7 quantile parser are well-engineered, but displaying the oldest 200 flows instead of newest 200 breaks live streaming UX, and `requests_per_sec` reports raw flow counts.
- **Bugs Found:** `BUG-P5-09` (High), `BUG-P5-10` (Medium), `BUG-P5-11` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **Interactive Hubble Filter Bar & Relay Address Config:** Expose `verdict` pills (`All` / `Forwarded` / `Dropped` / `Audit`), `protocol` pills (`HTTP` / `gRPC` / `DNS` / `TCP`), `pod` search, and `relay_server` (`127.0.0.1:4245` + 1-click port-forward to `kube-system/hubble-relay:4245`) in `views/topology.rs`.
  2. **True Windowed RPS & DNS/Drop Telemetry Cards:** Compute `requests_per_sec` from the actual timestamp span `(max_ts - min_ts)` of the ring buffer (falling back to capture elapsed time), and surface `dns_queries_rps`, `dns_error_responses_rps`, and `drops_by_reason` in `HubbleFlowBatch`.
  3. **Click-to-Inspect Flow Detail & Policy Drop Correlation:** Clicking a `DROPPED` flow row jumps directly to the source/dest Pod Inspector or triggers `ComputeReachability` (`F-11.9`) to highlight the blocking `NetworkPolicy`.

---

### 2.4 `F-23.4` — Autonomous Optimization & Diff-Gated GitOps PR Generator (`:gitops-pr`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:gitops-pr` / `:optimize` (`state.rs:4318-4324`) or Sidebar renders `crates/clustivo-gui/src/views/gitops_pr.rs:1-334` and auto-dispatches `CoreCommand::BuildOptimizationPlan` (`host.rs:7613-7618`).
  2. **Actions → Commands:** Generate Plan (`BuildOptimizationPlan`, `TaskSlot::OptimizationPlan`) and Dry-Run Preview / Create PR (`CreateGitOpsPr`, `TaskSlot::GitOpsPr`, `SpawnPolicy::AlwaysRun`) route via `host.rs:6679-6698`.
  3. **Core & Analysis:** `real_ops.rs:4417-4528` runs `compute_optimization_plan` on `spawn_blocking`, invoking `build_optimization_plan` (`crates/clustivo-analysis/src/optimizer.rs:23-625`) to unify Rightsizing, PDB guardrails, Orphan cleanup (respecting `suppressed_by_annotation`), Sanitizer, PolicyReports, and Attack Paths with deterministic minimal unified diffs. `execute_gitops_pr` (`crates/clustivo-core/src/gitops_pr.rs:177-293`) enforces protected branch refusal (`validate_gitops_branch_name:44-72`), NTFS `.git.` / `:` / `~` / trailing-dot / symlink / canonical repo containment (`validate_repo_and_relative_file:77-132`, `validate_relative_manifest_path:478-529`), atomic writes, `--` guarded `git checkout -B` / `add` / `commit`, optional `gh`/`glab`, and redacted SQLite `audit_log` (`action = "gitops_pr_create"`).
  4. **Events → View:** `CoreEvent::OptimizationPlanReady` and `GitOpsPrCompleted` update `cs.optimization_plan` and `cs.last_gitops_pr` (`state.rs:6256-6268`).
- **Verdict:** **Broken E2E (Forge PR)** / **Partial (Local)** — Path traversal / NTFS `.git.` hardening and dry-run previews are strong, but unpushed branches break real `gh`/`glab` PR creation, single-replica PDBs emit invalid Kubernetes YAML (`minAvailable: "1"`), and the UI lacks forge/proposal selection and dry-run command display.
- **Bugs Found:** `BUG-P5-12` (Critical), `BUG-P5-13` (High), `BUG-P5-14` (High), `BUG-P5-15` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **Push-Before-PR + Forge/Branch/Proposal Selector UI:** Add explicit opt-in `git push -u <remote> HEAD:<branch>` before `gh`/`glab`, expose `GitLocalOnly` / `GitHub (gh)` / `GitLab (glab)` selector, `base_branch` input, `draft` switch, per-proposal checkboxes, and render `command_preview`, `touched_files`, and clickable `pr_url`.
  2. **Rule-Specific Real Manifest Patching (Not Placeholders):** Load existing repo manifest files when present in `repo_path` (or real live workload spec from `ClusterSnapshot`), generate rule-accurate strategic-merge/Kustomize patches per Sanitizer/PolicyReport rule, and emit valid `maxUnavailable: 0` / replica scaling advice instead of invalid `minAvailable: "1"`.
  3. **Wire `PolicyReportSummary` & GitOps Repo Auto-Discovery:** Pass live `PolicyReportSummary` into `orchestrate_optimization_plan` and auto-suggest repo path / base branch from Argo CD `Application` / Flux `GitRepository` annotations in the cluster snapshot.

---

### 2.5 `F-23.5` — Local K8s Lifecycle & Cluster API (`:local-clusters`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:local-clusters` / `:capi` (`state.rs:4334-4343`) or Sidebar renders `crates/clustivo-gui/src/views/local_clusters.rs:1-506`, triggering `ProbeLocalClusterProviders` (`host.rs:7303-7309`) and `InspectClusterApi`.
  2. **Actions → Commands:** Provider action buttons (`Create`, `Start`, `Stop`, `ImportKubeconfig`, `Reset`, `Delete`) dispatch `GuiAction::RunLocalClusterAction` (`host.rs:6700-6719`).
  3. **Core, Safety & K8s:**
     - **SafetyGate:** `CoreCommand::is_cluster_mutation()` (`command.rs:836-839`) and `SafetyGuard` (`safety.rs:163-168, 190, 602-605`) classify non-import `vcluster` actions as live cluster mutations subject to read-only locks, Production typed confirmation, and SQLite audit logging (`real_ops.rs:4589-4598`).
     - **Scoped Kubeconfig Isolation:** `handle_run_local_cluster_action` (`real_ops.rs:4546-4623`) binds `vcluster` to an ephemeral scoped host kubeconfig (`DR-02`), while `k3d`/`kind`/`minikube` isolate `KUBECONFIG` to `<config_dir>/kubeconfigs/<provider>-<name>.yaml` (`0o600` atomic write, never mutating `~/.kube/config`, `crates/clustivo-core/src/local_clusters.rs:101-460`) and register imported paths in `config.kubeconfig_paths`.
     - **CAPI Read-Only Inventory:** `fetch_capi_resources` (`crates/clustivo-k8s/src/discovery.rs:684-755`) gracefully fetches `cluster.x-k8s.io/*` & `controlplane.cluster.x-k8s.io/*` CRDs (`403`/`404` tolerant), parsed by `inspect_cluster_api` (`crates/clustivo-analysis/src/capi.rs:20-312`).
  4. **Events → View:** `LocalClusterProvidersReady`, `LocalClusterActionCompleted`, `ClusterApiReady` hydrate `gui.local_cluster_providers`, `gui.last_local_cluster_result`, and `cs.capi_inventory` (`state.rs:6269-6289`).
- **Verdict:** **Partial** — Isolated kubeconfig handling, RFC 1123 validation, CAPI read-only inspection, and `vcluster` SafetyGuard integration are solid, but Production `vcluster` actions are deadlocked by missing `confirmation_name` wiring, and `k3d`/`kind` UX has rough edges.
- **Bugs Found:** `BUG-P5-16` (High), `BUG-P5-17` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **Complete Wizard Controls & Auto-Import for `k3d`/`vcluster`:** Add worker count stepper (`0..=8`), Kubernetes version/image input, `kind` multi-node temp config generation when `workers > 0`, disable unsupported Start/Stop on `kind`, and run `k3d kubeconfig get` / `vcluster connect --print` automatically after `Create`/`Reset`.
  2. **Clickable Existing Cluster Chips & Streaming Action Output:** Make detected `existing_clusters` chips clickable to select the target cluster name, and stream live CLI progress output (instead of waiting silently up to 180s) into an expandable log drawer.
  3. **CAPI Workload Kubeconfig One-Click Import & Machine Drill-Down:** Offer a read-only "Inspect Machine / Cluster YAML" button on CAPI rows and surface `Machine.status.failureMessage` inline with error badges.

---

### 2.6 `F-23.6` — Staging Traffic Intercept & Queue/Header Isolation (`:intercept`)

- **End-to-End Trace:**
  1. **Entry & UI:** Resource Inspector button (`crates/clustivo-gui/src/views/inspector.rs:764, 3935`) or command palette `:intercept` (`state.rs:4358-4366`) opens the Traffic Intercept modal (`crates/clustivo-gui/src/shell.rs:3460-3788`) and probes CLIs via `ProbeTrafficInterceptTools` (`host.rs:6725-6735`).
  2. **Actions → Commands:** Tool/mode selectors, Preview (`PreviewTrafficIntercept`), and Launch (`LaunchTrafficIntercept`) build `TrafficInterceptSpec` via `build_traffic_intercept_spec` (`host.rs:7628-7661`).
  3. **Core, Safety & Terminal:**
     - **SafetyGuard:** `command.rs:825` marks `LaunchTrafficIntercept` as `is_cluster_mutation = true`; `safety.rs:158-161, 179, 598-601` enforces read-only locks AND requires typed `confirmation_name == target.name` on **both** Production clusters AND any `--steal` mode everywhere!
     - **Spec Validation & RAII Temp Config:** `crates/clustivo-core/src/traffic_intercept.rs:40-440` validates target/namespace/container, header/path/queue filters, env-var names, safe PCAP basenames, and strict BPF allowlist `[A-Za-z0-9 ._:/()=!-]`, emits mandatory `--steal` warning, and writes `0o600` JSON configs under `<temp_dir>/intercept/`. `handle_launch_traffic_intercept` (`real_ops.rs:4671-4778`) holds `TempInterceptCfgGuard` (RAII `Drop` cleanup) across `run_local_pty_session`, records SQLite `audit_log` (`traffic_intercept_launch`), and isolates scoped ephemeral kubeconfig into the PTY.
  4. **Events → View:** `TrafficInterceptToolsReady`, `TrafficInterceptPreviewReady`, `MutationCompleted`, and PTY `TerminalSnapshot` events hydrate the modal and bottom Terminal dock.
- **Verdict:** **Broken E2E (MirrorD GUI)** / **Partial (CLI Spec)** — Backend validation, BPF allowlist, `SafetyGuard` `--steal`/Prod gating, and RAII `0o600` temp config cleanup are exemplary, but omitting `local_command` in the GUI modal causes 100% of MirrorD launches to fail immediately on execution.
- **Bugs Found:** `BUG-P5-18` (Critical), `BUG-P5-19` (Medium), `BUG-P5-20` (Low).
- **Top 3 Production-Grade Upgrades:**
  1. **Expose Full Intercept Parameters in Modal:** Add `TextInput` fields for `Local Command` (required for MirrorD, e.g. `cargo run` / `npm run dev`), `Container`, `Queue Split (type:queue:key=val)` supporting both `SQS` and `Kafka`, `Exclude Env Vars`, and `PCAP Output Filename` (for `kubectl-sniff`), conditionally showing only fields relevant to the chosen tool.
  2. **Pre-Launch Client-Side Validation & Keep Modal Open on Guard Rejection:** Validate required target, `local_command` (MirrorD), and typed confirmation (Prod or `--steal`) inline in the modal before closing it or opening the Terminal dock; auto-disable Launch when the selected CLI binary is `missing`.
  3. **Active Intercept Session Indicator & One-Click Teardown:** Display an active-intercept status badge in the top bar / Inspector with a one-click Stop button (calling `CloseTerminal` / `telepresence leave`) so operators never leave stray staging intercepts running.

---

### 2.7 `F-23.7` — In-Cluster CI/CD Pipelines & IDP Cards (`:pipelines`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:pipelines` / `:tekton` / `:workflows` (`state.rs:4300-4307`) or Sidebar renders `crates/clustivo-gui/src/views/pipelines.rs:1-419` and dispatches `InspectPipelines`.
  2. **Core, K8s & Analysis:** `real_ops.rs:4781-4816` calls `fetch_pipeline_resources` (`crates/clustivo-k8s/src/discovery.rs:811-885`), gracefully probing Tekton `tekton.dev/v1` (with `v1beta1` fallback) `Pipeline`/`PipelineRun`/`TaskRun` and Argo `argoproj.io/v1alpha1` `Workflow`/`CronWorkflow` (`403`/`404` tolerant), merges into snapshot, and runs `inspect_pipelines` + `extract_workload_idp_cards` (`crates/clustivo-analysis/src/pipelines.rs:18-790`) on `spawn_blocking`. Strictly `https://`-only IDP URLs are validated at three layers (`pipelines.rs:241-277`, `real_ops.rs:4806-4810`, `views/pipelines.rs:144`).
  3. **Events → View:** `CoreEvent::PipelinesReady` hydrates `cs.pipelines`; clicking "Step Logs" dispatches `GuiAction::StartLogsForKey`, and clicking "Open Link" dispatches `GuiAction::OpenExternalUrl`.
- **Verdict:** **Mostly Working** — Tekton `v1`/`v1beta1` stitching, Argo DAG node parsing, graceful CRD detection, and defense-in-depth `https://`-only IDP validation are clean and reliable; the main functional gap is multi-container step log targeting.
- **Bugs Found:** `BUG-P5-21` (High), `BUG-P5-22` (Medium).
- **Top 2 Production-Grade Upgrades:**
  1. **Container-Exact Step Logs & Inline Step Failure Diagnostics:** Extend `GuiAction::StartLogsForKey` with `container: Option<String>` (wiring `step.container_name` directly to `LogTarget::Pod { name, container }`) and render termination reason/message on non-zero exit steps.
  2. **Visual DAG Dependency Chips, `CronWorkflow` Schedule Section & Run Filtering:** Resolve `runAfter` dependencies from referenced `Pipeline` CRDs (not only inline `pipelineSpec`), render `depends_on` badges + Argo `CronWorkflow` next-run schedules, and add Engine (`All`/`Tekton`/`Argo`) + Phase (`All`/`Running`/`Failed`) filter pills.

---

### 2.8 `F-23.8` — Live Runtime Security Streams (Falco/Tetragon) (`:runtime-sec`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:runtime-sec` / `:falco` / `:tetragon` (`state.rs:4309-4316`) or Sidebar renders `crates/clustivo-gui/src/views/runtime_security.rs:1-425`. Cross-view integrations surface active alerts in Resource Inspector (`crates/clustivo-gui/src/views/inspector.rs:554-620`) and Topology `DevSecAttackSurface` overlay (`crates/clustivo-gui/src/views/topology.rs:537-540`), while `analyze_attack_paths_with_runtime` (`crates/clustivo-analysis/src/attack_paths.rs:521-546, 1120`) adds `AttackPathRiskTag::ActiveRuntimeAlert` (+25 Crit/High, +10 Med, +5 Low).
  2. **Actions → Commands:** Refresh (`InspectRuntimeSecurity`), Start/Stop Pod Log Stream (`StartRuntimeSecurityStream`/`StopRuntimeSecurityStream`, `TaskSlot::RuntimeSecurityStream`), and Start/Stop Loopback Falco Webhook (`StartFalcoWebhookReceiver`/`StopFalcoWebhookReceiver`, zeroizing token input at `host.rs:6871-6872`).
  3. **Core, K8s & Analysis:** `real_ops.rs:4819-5092` discovers `TracingPolicy`/`TracingPolicyNamespaced` CRDs (`discovery.rs:930-1055`) and Falco/Tetragon pods (`find_runtime_security_pods`), streams pod logs through `parse_falco_event_json` / `parse_tetragon_event_json` (`crates/clustivo-analysis/src/runtime_security.rs:101-603`) into bounded `RuntimeAlertRing` (`2,000` alerts × `64` clusters max, secret-redacted + 60s dedup, `crates/clustivo-core/src/runtime_sec.rs:97-190`). `FalcoWebhookReceiver` (`runtime_sec.rs:277-965`) strictly binds `127.0.0.1`, enforces `Host` loopback allowlist, constant-time Bearer auth (`>=16` chars or 256-bit OS-CSPRNG), `256 KiB` cap (`413`), `32`-conn semaphore (`503`), and `5s` timeout (`408`).
  4. **Events → View:** `RuntimeSecurityReady`, `RuntimeSecurityAlertsBatch`, `FalcoWebhookStatusUpdated` update `cs.runtime_security` and `gui.falco_webhook_state` (`state.rs:6311-6333`), with daemon pubsub forwarding at `state.rs:7073-7075`.
- **Verdict:** **Partial** — Hardened loopback webhook limits, Tetragon CRD parsing, secret scrubbing, and Attack Path `ActiveRuntimeAlert` score boosting are strong, but standalone GUI webhook event delivery is unwired, auto-generated webhook tokens are hidden, and chunked HTTP payloads fail.
- **Bugs Found:** `BUG-P5-23` (High), `BUG-P5-24` (High), `BUG-P5-25` (Medium).
- **Top 3 Production-Grade Upgrades:**
  1. **Unified Event Channel for Standalone & Daemon Webhook Push + Copyable Token/Port UI:** Pass a live GUI `CoreEvent` sink (or register `event_observer` in standalone `main.rs`) + active `cluster_id` into `handle_start_falco_webhook_receiver`, expose a port input + copyable auto-generated Bearer token + sample `falcosidekick` curl/Helm snippet in `views/runtime_security.rs`.
  2. **Alert Triage Controls & One-Click Workload Pivot:** Add severity (`Critical`/`High`/`Medium`/`Low`), source (`Falco`/`Tetragon`), and text filters, a "Clear Alerts" button, and 1-click "Inspect Pod" / "Open Pod Logs" buttons on each alert card.
  3. **Full HTTP/1.1 Chunked Decoding & Automatic Attack Path Refresh:** Support `Transfer-Encoding: chunked` in `FalcoWebhookReceiver` and trigger throttled `AnalyzeAttackPaths` recomputation when Critical/High runtime alerts arrive so DevSec overlays update live.

---

### 2.9 `F-23.9` — Multi-Cluster Fleet & Federation (`:federation`)

- **End-to-End Trace:**
  1. **Entry & UI:** `:federation` / `:karmada` / `:ocm` / `:rancher-fleet` (`state.rs:4318-4325`), Sidebar, or Fleet Overview's federation strip (`crates/clustivo-gui/src/views/fleet.rs:168-221`) opens `crates/clustivo-gui/src/views/federation.rs:1-311` and dispatches `InspectFederation` (`host.rs:6887-6898, 7620-7625`).
  2. **Core, K8s & Analysis:** `real_ops.rs:5094-5112` calls `fetch_federation_resources` (`crates/clustivo-k8s/src/discovery.rs:1124-1280`) across Karmada (`cluster/policy/work.karmada.io`), OCM (`cluster/work.open-cluster-management.io`), and Rancher Fleet (`fleet.cattle.io`) CRDs (`403`/`404` tolerant), then runs `inspect_federation` (`crates/clustivo-analysis/src/federation.rs:22-485`), stripping `user:pass@` credentials from `GitRepo` URLs (`strip_url_credentials:437-449`).
  3. **Events → View:** `CoreEvent::FederationReady` updates `cs.federation` (`state.rs:6334-6338`), feeding both `:federation` and the Fleet strip (`views/fleet.rs:79-86`).
- **Verdict:** **Mostly Working** — Clean read-only multi-controller CRD discovery, well-structured member/binding cards, and URL userinfo scrubbing; needs accuracy fixes for Karmada policy readiness, Rancher Fleet version display, and Fleet auto-refresh.
- **Bugs Found:** `BUG-P5-26` (Medium).
- **Top 2 Production-Grade Upgrades:**
  1. **Cross-Link Member Clusters to Local Catalog Contexts & Inspector Drill-Down:** Match `FederatedMemberCluster.member_name` against Clustivo's `cluster_catalog` to provide a 1-click "Switch Context" button, and make binding rows clickable to open their live CRD YAML in the Inspector.
  2. **Accurate Policy→Binding Status Rollup & Fleet Auto-Hydration:** Correlate Karmada `PropagationPolicy` rows with their child `ResourceBinding` `aggregatedStatus` instead of assuming 100% ready, and invoke `InspectFederation` during `GuiAction::RefreshFleet` on hubs where federation CRDs were discovered.

---

### 2.10 `F-23.10` — Helm/Kustomize Template Preview & WASM Extension Registry (`:templates-preview`, `:wasm`)

- **End-to-End Trace:**
  1. **Template Preview (`:templates-preview`):** `crates/clustivo-gui/src/views/templates_preview.rs:1-468` collects local path, separate values-file input (`DR-21`, Windows drive-letter safe), and `--set` overrides, dispatching `GuiAction::RenderTemplatePreview` → `CoreCommand::RenderTemplatePreview` (`host.rs:6900-6905`) → `real_ops.rs:5114-5215` → `render_template_preview` (`crates/clustivo-helm/src/template_preview.rs:521-656`) using `helm template` / `kustomize build` / `kubectl kustomize` with canonical values-file containment (`resolve_contained_values_file:113-171`), `--set` key regex, `--` option guards, and unconditional `SafetyGuard::redact_yaml_secrets` (`real_ops.rs:5155-5165`). Static linting runs `lint_helm_template_sources` / `lint_kustomization_yaml` / `lint_rendered_manifests` (`crates/clustivo-analysis/src/template_lint.rs:20-403`).
  2. **WASM Extension Registry (`:wasm`):** `:wasm` / `:extensions` (`state.rs:4374-4379`) opens Settings → Ecosystem (`crates/clustivo-gui/src/views/settings.rs:2585-2856`), dispatching `ListWasmExtensions`, `InstallWasmExtension`, `SetWasmExtensionEnabled`, `RemoveWasmExtension`, `DispatchWasmExtensionReadOnly` (`host.rs:6906-6940`) → `real_ops.rs:5217-5295` → `crates/clustivo-core/src/wasm_abi.rs` & `wasm_registry.rs`. Enforces `\0asm` v1 magic, ascending section IDs, 16 MiB cap, FIPS 180-4 SHA-256, user-pinned Ed25519 `.minisig` verification (`DR-30`, distinguishing trusted vs self-signed keys), zip-slip-safe archive extraction, atomic swap with rollback, read-only capability allowlist, and `64 KiB` in / `256 KiB` out Secret-redacted ABI v1 host dispatch.
- **Verdict:** **Partial** — Security boundaries (values containment, Secret redaction, Ed25519 trust pinning, zip-slip defense, bounded ABI v1 dispatch) are top-notch, but offline preview drops results when no cluster is active, WASM config persistence lacks `ConfigLoaded`, and drift cards lack actual diffs.
- **Bugs Found:** `BUG-P5-27` (High), `BUG-P5-28` (High), `BUG-P5-29` (Medium).
- **Top 2 Production-Grade Upgrades:**
  1. **Unified Drift Diff Viewer & Multi-Line Template Inputs:** Render `render_minimal_unified_diff` (with `language("diff")`) in `render_drift_entry_card` for `Drifted`/`LocalOnly`/`ClusterOnly`, add `release_name` + multi-entry values/set chip inputs, and store `template_preview` directly on `GuiState` for true offline use.
  2. **Interactive WASM Extension Workbench & Publisher Key Pinning UI:** Add SHA-256 pin input, capability dropdown + live resource/JSON input picker for ABI v1 dispatch, a "Trusted Publisher Keys (`trusted-extension-keys/*.pub`)" management section in Settings, and automatic wiring of enabled `custom_column` / `sanitizer_rule` extensions into Table & Sanitizer views.

---

## 3. Detailed Bug Catalogue (29 Verified Bugs on `d225182`)

### `BUG-P5-01` [High] — `F-23.1`: Missing `CoreEvent::ConfigLoaded` after Team Sync operations wipes Keychain refs and sync revision
- **Location:** `crates/clustivo-core/src/real_ops.rs:4125-4260`; `crates/clustivo-gui/src/views/team_sync.rs:157-170, 448-464`; `crates/clustivo-gui/src/host.rs:6542-6565`.
- **Root Cause:** `handle_configure_team_sync` populates `sync_cfg.keychain_passphrase_ref` (and WebDAV/S3 Keychain refs) via `store_team_sync_secrets` (`real_ops.rs:4136-4146`) and saves `app_cfg` to disk, and `handle_pull_team_sync_space`/`handle_push_team_sync_space`/`handle_resolve_team_sync_conflict` update `last_synced_revision`, `last_synced_sha256`, aliases, and workspaces — yet NONE of these four handlers emit `CoreEvent::ConfigLoaded(updated_cfg)`. Consequently `gui.config.team_sync` stays stale (`keychain_passphrase_ref: None`, `last_synced_revision: 0`).
- **Repro Scenario:** Open `:sync`, enter local dir + space ID + passphrase, click **Save Config** (passphrase stored in Keychain, `team_sync_passphrase_edit` cleared). Now toggle **Allow import plugins** (or click Save Config again). `views/team_sync.rs:167-170` clones stale `gui.config.team_sync` (`keychain_passphrase_ref: None`) and sends `ConfigureTeamSync { passphrase: None }`, overwriting `config.toml` with `keychain_passphrase_ref = None`. Subsequent Pull/Push fails with `ErrorKind::Auth: team sync passphrase is not configured in OS Keychain`.
- **Concrete Fix:** Emit `CoreEvent::ConfigLoaded(updated_cfg)` in all four handlers (`handle_configure_team_sync`, `handle_pull_team_sync_space`, `handle_push_team_sync_space`, `handle_resolve_team_sync_conflict`), and in `handle_configure_team_sync` preserve existing backend/passphrase Keychain refs and `last_synced_*` cursors when incoming fields are `None` and the space/backend kind did not change.

### `BUG-P5-02` [High] — `F-23.1`: Git sync cannot push revision 1 to a new/empty remote branch and ignores target branch checkout
- **Location:** `crates/clustivo-core/src/team_sync.rs:924-926`; `crates/clustivo-platform/src/sync_transport.rs:351-376`.
- **Root Cause:** `push_team_sync_space_with_iterations` calls `fetch_remote_envelope` before pushing revision 1. For `GitRepo`, `git_sync_pull_and_read` unconditionally executes `git fetch -- <remote> <branch>` and `git pull --ff-only -- <remote> <branch>`. When the sync branch does not yet exist on the remote (initial setup), `git fetch` exits `128`, aborting the push before revision 1 can ever be written. Furthermore, `git pull --ff-only` pulls into whatever local branch is currently checked out rather than verifying/checking out `<branch>`.
- **Repro Scenario:** Initialize a fresh bare remote + local clone, configure Git sync with `branch = "clustivo-sync"`, and click **Push**. `git fetch -- origin clustivo-sync` fails with exit `128` (`couldn't find remote ref clustivo-sync`).
- **Concrete Fix:** Probe remote ref existence via `git ls-remote --heads -- <remote> <branch>`; if absent, treat remote envelope as `Ok(None)` so initial push succeeds. Before pulling/committing, ensure the local worktree is checked out on `<branch>` (or use an isolated worktree / `git checkout -B <branch>`).

### `BUG-P5-03` [Medium] — `F-23.1`: Team Sync UI never renders `changed_sections` in Preview Diff / Conflict status
- **Location:** `crates/clustivo-gui/src/views/team_sync.rs:475-565`.
- **Root Cause:** `TeamSyncStatusReport.changed_sections` is populated by `preview_team_sync_diff`, `pull_team_sync_space`, and `push_team_sync_space` (`team_sync.rs:694, 854, 938`), but `views/team_sync.rs` only renders `status.action`, `status.space_id`, `status.revision`, and `status.message`.
- **Repro Scenario:** Modify local aliases and click **Preview Diff** against a remote space. The status card prints `"Previewed diff against remote revision 1."` with zero list of changed sections.
- **Concrete Fix:** Render `status.changed_sections` as a wrapping `chip_pill` row (or `"No local/remote differences"` badge when empty) inside `team-sync-status-card`.

### `BUG-P5-04` [Medium] — `F-23.1`: S3/Git backend parameters hardcoded in UI & non-local `list_team_sync_spaces` only probes active space
- **Location:** `crates/clustivo-gui/src/views/team_sync.rs:208-286`; `crates/clustivo-core/src/team_sync.rs:648-677`.
- **Root Cause:** Backend selector pills in `views/team_sync.rs` hardcode S3 `region: "us-east-1"`, `object_prefix: ""`, Git `remote_name: "origin"`, `subdir: ""`, and `allow_insecure_http: false` with no UI controls; clicking a backend pill overwrites `keychain_secret_ref`/`keychain_access_key_ref` with `None`. In `team_sync.rs:648-677`, `list_team_sync_spaces` only probes `sync_cfg.space_id` for Git/WebDAV/S3 (and runs `git fetch`+`pull` just to list).
- **Repro Scenario:** Configure MinIO or `eu-west-1` S3 from the `:sync` UI; region is stuck at `us-east-1` and SigV4 fails with `AuthorizationHeaderMalformed`.
- **Concrete Fix:** Pre-populate inputs from `gui.config.team_sync` on view open, render backend-specific fields (S3 region/prefix, Git remote/subdir, HTTP loopback/opt-in switch), and enumerate `.clvsync.json` files in `target_dir` for `GitRepo`.

### `BUG-P5-05` [High] — `F-23.2`: Starting Web Server from Desktop Settings hides the auto-generated Bearer token, locking out the user
- **Location:** `crates/clustivo-gui/src/views/settings.rs:589-782`; `crates/clustivo-core/src/web_server.rs:640-650`; `crates/clustivo-core/src/real_ops.rs:4261-4271`.
- **Root Cause:** Clicking **Start Web Server** in Settings sends `WebServerConfig` with `auth_token: None` (Settings has no auth token input). `WebConsoleServer::start` auto-generates a 256-bit Bearer token in `self.auth_token`, which `run_web_server_foreground` prints to `stderr` (`cli.rs:941-944`), but `handle_start_web_server` only emits `WebServerState` (which omits the token).
- **Repro Scenario:** Launch desktop Clustivo, open Settings → General → Web Server, click **Start Web Server**, navigate to `http://127.0.0.1:8787`. The browser prompts for a Bearer token that does not exist anywhere in the UI or logs.
- **Concrete Fix:** Add a non-persisted, ephemeral `CoreEvent` or in-memory `WebServerState` reveal/copy action (`Copy Session Token`) gated to loopback desktop sessions, plus Settings inputs for `bind_address`, optional Bearer token (stored in Keychain or ephemeral memory only, never `config.toml`), and TLS cert/key paths.

### `BUG-P5-06` [High] — `F-23.2`: Web Console SSE Pod Logs hardcode `follow: false` and dump raw JSON frames
- **Location:** `crates/clustivo-core/src/web_server.rs:2185-2199`; `crates/clustivo-core/src/web_assets.rs:355-357`.
- **Root Cause:** `handle_sse_pod_logs` constructs `LogStreamSpec` with `follow: false` and ignores query parameters (`follow`, `container`, `tail`, `previous`), so K8s immediately terminates the stream after returning 200 historical lines. In `web_assets.rs:356`, `app.js` appends `frame.slice(5).trim()` verbatim without `JSON.parse`, displaying raw JSON envelopes instead of formatted log text.
- **Repro Scenario:** Open Web Console → **Live Pod Logs (SSE)**, click **Start SSE** on a running Pod. Logs dump as raw JSON lines and immediately report `"Stream ended"` without following new output.
- **Concrete Fix:** Default `follow` to `true` (configurable via `?follow=false`, `?container=<name>`, `?tail=<n>`, `?previous=true`), emit periodic SSE comments (`: ping\n\n`) while idle, and parse each `data:` JSON frame in `app.js` to render `[timestamp] [container] text`.

### `BUG-P5-07` [Medium] — `F-23.2`: Missing CLI tenant-scoping flags (`allowed_clusters`/`allowed_namespaces`) and unused `oidc_token_header`
- **Location:** `crates/clustivo-gui/src/cli.rs:121-136, 257-305, 812-863`; `crates/clustivo-core/src/web_server.rs:1100-1155, 1244`.
- **Root Cause:** `CliArgs` has no `--web-allowed-clusters` or `--web-allowed-namespaces` flags, and `build_web_server_config_with_env` builds from `WebServerConfig::default()` without inheriting `config.toml` restrictions. Meanwhile `--web-oidc-token-header` is accepted and checked for duplicate headers (`web_server.rs:1244`), but `evaluate_auth` and `route_api_json` never read or forward it.
- **Repro Scenario:** Run `clustivo --web-server --allow-remote --web-oidc-header X-Forwarded-User --web-oidc-token-header X-Forwarded-Access-Token ...`. All clusters and namespaces are exposed to every authenticated user under the host kubeconfig's RBAC.
- **Concrete Fix:** Add repeatable `--web-allowed-cluster` and `--web-allowed-namespace` CLI flags (with `config.toml` fallback), and either wire `oidc_token_header` into per-request K8s client impersonation/bearer auth or reject `--web-oidc-token-header` until implemented.

### `BUG-P5-08` [Medium] — `F-23.2`: Web Pulse leaks unfiltered cluster-wide `sanitizer_score`; no Production confirmation or UI controls for mutations
- **Location:** `crates/clustivo-core/src/web_server.rs:1994-2026, 2081-2120`; `crates/clustivo-core/src/web_assets.rs:47-84`.
- **Root Cause:** In `GET /api/v1/clusters/{id}/pulse`, `sanitizer.findings` is filtered by `allowed_namespaces` (`web_server.rs:2007-2013`), but `sanitizer_score` (`2024`) still outputs the raw cluster-wide score. In `POST /api/v1/clusters/{id}/actions/{action}`, Production clusters require no `confirm_name` payload check, and `web_assets.rs` renders a `WRITABLE` badge without any Restart/Scale UI buttons.
- **Repro Scenario:** Configure `allowed_namespaces = ["team-a"]` where `team-a` has 0 findings and `kube-system`/`team-b` has critical findings; `/pulse` returns `sanitizer_findings_count: 0` with a degraded cluster-wide `sanitizer_score`.
- **Concrete Fix:** Recompute `sanitizer_score` from the namespace-filtered `findings` slice, require `confirm_name == name` when `SafetyGuard::is_effective_production(&cid, &app_cfg)` is true, and render guarded Restart/Scale actions in `web_assets.rs` when `!effective_read_only`.

### `BUG-P5-09` [High] — `F-23.3`: Hubble L7 Inspector renders the oldest 200 flows instead of the newest 200
- **Location:** `crates/clustivo-gui/src/views/topology.rs:1332`; `crates/clustivo-core/src/hubble_bridge.rs:261-265`.
- **Root Cause:** `spawn_hubble_flow_bridge` pushes incoming flows onto the back of `ring: VecDeque<HubbleFlowRecord>` (capped at 5,000), so index `0` is the oldest flow and `len - 1` is the newest. `views/topology.rs:1332` iterates `batch.flows.iter().take(200)`, freezing the UI on the first 200 historical flows once >200 records are captured.
- **Repro Scenario:** Start Hubble stream on a busy cluster; after 200 flows arrive, new live HTTP/DNS/gRPC requests never appear in the flow list until 5,000 flows accumulate.
- **Concrete Fix:** Change `batch.flows.iter().take(200)` to `batch.flows.iter().rev().take(200)` so the newest 200 flows always render at the top, and place the latency pill inside the flow header row rather than on a separate line (`views/topology.rs:1363`).

### `BUG-P5-10` [Medium] — `F-23.3`: Hubble Topology L7 edges report raw cumulative flow count as `requests_per_sec`
- **Location:** `crates/clustivo-analysis/src/hubble_flows.rs:236`.
- **Root Cause:** `hubble_summaries_to_traffic_edges` assigns `requests_per_sec: s.total_flows as f64` without dividing by the capture time window.
- **Repro Scenario:** Capture 300 flows over 5 minutes (1.0 RPS) via `hubble observe` and enable Topology L7 Overlay. The edge badge displays `300 rps` instead of `1.0 rps`.
- **Concrete Fix:** Pass the observed timestamp span `(max_ts_ms - min_ts_ms).max(1000) as f64 / 1000.0` into `hubble_summaries_to_traffic_edges` (or compute per-edge rate inside `aggregate_hubble_l7_summaries`) so `requests_per_sec` reflects true RPS.

### `BUG-P5-11` [Medium] — `F-23.3`: Hubble Prometheus fallback swallows errors & drops DNS/drop metrics; UI lacks filter controls
- **Location:** `crates/clustivo-core/src/real_ops.rs:4310-4326`; `crates/clustivo-gui/src/views/topology.rs:1150-1225`.
- **Root Cause:** `handle_fetch_hubble_l7_flows` converts Prometheus failures via `.ok()`, emitting an empty `HubbleFlowBatch` with no diagnostic hint, and discards `snap.dns_queries_rps`, `snap.dns_error_responses_rps`, and `snap.drops_by_reason`. Meanwhile `views/topology.rs` exposes no inputs for `verdict`, `protocol`, `pod`, or `relay_server`, even though `HubbleStreamFilter` and `hubble_bridge.rs` support all four.
- **Repro Scenario:** Click **Refresh** on a cluster without Hubble metrics or try filtering only `DROPPED` HTTP flows on a custom Relay port `127.0.0.1:4245` from the UI — impossible without filter controls and no error explanation appears.
- **Concrete Fix:** Surface Prometheus query errors as a non-fatal status/warning toast, include DNS/drop counters on `HubbleFlowBatch`, and add Verdict, Protocol, Pod, and Relay Server controls to `hubble-l7-toolbar`.

### `BUG-P5-12` [Critical] — `F-23.4`: `execute_gitops_pr` runs `gh pr create` / `glab mr create` without pushing the local branch first
- **Location:** `crates/clustivo-core/src/gitops_pr.rs:191-260`.
- **Root Cause:** `execute_gitops_pr` runs `git checkout -B <branch>`, writes files, stages, commits, and immediately spawns `gh pr create --draft --base <base> --head <branch> ...` (or `glab mr create ...`) with `Stdio::null()`. Neither `git push` nor interactive prompt confirmation occurs, so remote forges reject the PR/MR because `<branch>` does not exist on the remote.
- **Repro Scenario:** Generate an optimization plan in `:gitops-pr`, enter a real GitHub-backed local repo and feature branch `clustivo/opt-1`, and click **Create PR**. `git commit` succeeds locally, then `gh pr create` fails with `head sha can't be blank` / `must first push the current branch to a remote`.
- **Concrete Fix:** When `req.forge_cli != GitForgeCliKind::GitLocalOnly`, validate the remote name (`origin` or configurable) and run `git push --set-upstream -- <remote> HEAD:<branch>` (included transparently in `command_preview`) before invoking `gh`/`glab`.

### `BUG-P5-13` [High] — `F-23.4`: Single-replica PDB proposal emits invalid quoted YAML `minAvailable: "1"` that breaks K8s API and drains
- **Location:** `crates/clustivo-analysis/src/optimizer.rs:148-157`.
- **Root Cause:** `build_optimization_plan` formats `minAvailable: "{min_available}"` with literal double quotes for both `"50%"` and `"1"`. Kubernetes `policy/v1` `IntOrString` rejects string `"1"` (`must be either an integer or percentage`), failing `kubectl apply` / Argo CD sync. Even unquoted as integer `1`, a PDB with `minAvailable: 1` on a 1-replica workload sets `disruptionsAllowed = 0` and permanently blocks node drains.
- **Repro Scenario:** Run `:gitops-pr` on any cluster with a single-replica Deployment without a PDB, commit the generated `pdb-*.yaml`, and apply to Kubernetes. API server rejects it with `Invalid value: "1": a valid percent string must be a numeric string followed by an ending '%'`.
- **Concrete Fix:** Emit integer `minAvailable: 1` unquoted ONLY when `replicas >= 2` (or `"50%"` quoted); for single-replica workloads, propose scaling to `replicas: 2` alongside `minAvailable: 1` (or `maxUnavailable: 1`) instead of a drain-blocking 1-replica PDB.

### `BUG-P5-14` [High] — `F-23.4`: GitOps PR UI hardcodes `gh` + `base_branch: "main"` + all proposals, and hides `command_preview` / `pr_url`
- **Location:** `crates/clustivo-gui/src/views/gitops_pr.rs:97-123, 212-233`.
- **Root Cause:** `views/gitops_pr.rs` hardcodes `forge_cli: GitForgeCliKind::GitHubGh` for **Create PR**, `base_branch: "main"`, and `proposal_ids` = every proposal in the plan, giving GitLab (`glab`) and local-branch-only (`GitLocalOnly`) users no way to execute without `gh`. Moreover, the result banner (`views/gitops_pr.rs:212-233`) omits `last_pr.command_preview`, `last_pr.touched_files`, and `last_pr.pr_url`, and `is_protected_branch` (`views/gitops_pr.rs:36-39`) diverges from backend `validate_gitops_branch_name` (`gitops_pr.rs:44-72`).
- **Repro Scenario:** Click **Dry-Run Preview** in `:gitops-pr`: the exact `git`/`gh` commands in `command_preview` and list of `touched_files` are never shown. Click **Create PR** on a GitLab repo: fails trying to invoke `gh`.
- **Concrete Fix:** Add Forge selector (`Local Git Only` / `GitHub (gh)` / `GitLab (glab)`), `Base Branch` input, `Draft` switch, per-proposal selection checkboxes, and render `touched_files`, `command_preview` (in `CodeView`), and clickable `OpenExternalUrl(pr_url)` in the result card.

### `BUG-P5-15` [Medium] — `F-23.4`: `compute_optimization_plan` drops `PolicyReports`, leaves stale savings after namespace filtering, and emits mismatched/generic diffs
- **Location:** `crates/clustivo-core/src/real_ops.rs:4491-4505`; `crates/clustivo-analysis/src/optimizer.rs:64-83, 344-354`.
- **Root Cause:** `real_ops.rs:4495` always passes `None` for `policy_reports`; after `plan.proposals.retain(...)` filters by namespace (`4501-4504`), `total_estimated_monthly_savings_usd`, `pr_title`, and `pr_body_markdown` are NOT recomputed. In `optimizer.rs:64-83`, rightsizing `before_yaml` is a synthetic `kind: Pod` (`container: app`) diffed against `kind: Deployment`, and `optimizer.rs:344-354` generates identical `automountServiceAccountToken: false` + `runAsNonRoot: true` YAML for every Sanitizer rule regardless of `rule_id`.
- **Repro Scenario:** Select a single namespace in `:gitops-pr`; the proposal list filters to 1 proposal, while the PR title and savings banner still display cluster-wide totals.
- **Concrete Fix:** Pass `ns_owned` into `build_optimization_plan` (or recompute totals/title/markdown after filtering), wire cached/fetched `PolicyReportSummary`, and generate rule-specific patches keyed on `finding.rule_id` and true workload owner kind/container name.

### `BUG-P5-16` [High] — `F-23.5`: `vcluster` Create/Start/Stop always pass `confirmation_name: None`, deadlocking Production host clusters
- **Location:** `crates/clustivo-gui/src/views/local_clusters.rs:321-326`; `crates/clustivo-core/src/safety.rs:190, 602-605`.
- **Root Cause:** `SafetyGuard` classifies `MutationAction::LocalVClusterAction` (covering `Create`, `Start`, `Stop`, `Reset`, `Delete`) as `is_high_risk_in(is_production = true)`, requiring `spec.confirmation_name == Some(spec.cluster_name)`. However, `views/local_clusters.rs:321-323` only passes `confirm_opt` to `Reset` and `Delete`, hardcoding `None` for `Create`, `Start`, and `Stop`.
- **Repro Scenario:** Connect to a Production cluster (unlocked / not read-only), open `:local-clusters`, type the exact vcluster name into the confirmation box, and click **Create** on `vcluster`. `SafetyGuard` rejects it with `ConfirmationRequired`.
- **Concrete Fix:** Pass `confirm_opt.clone()` (when `is_vcluster && active_cluster_is_production`) to `Create`, `Start`, and `Stop` specs and clearly indicate when typed confirmation is required for Production `vcluster` actions.

### `BUG-P5-17` [Medium] — `F-23.5`: `k3d` Create never auto-imports kubeconfig; `kind` ignores `workers` & enables Start/Stop; `vcluster` probe reads ambient kubeconfig
- **Location:** `crates/clustivo-core/src/local_clusters.rs:134-179, 394-404, 648-650`; `crates/clustivo-gui/src/views/local_clusters.rs:344-365`.
- **Root Cause:** `k3d cluster create` passes `--kubeconfig-update-default=false` so `kubeconfig_path` is never written and stdout is progress text, leaving `imported_kubeconfig_path = None`. `kind create cluster` ignores `spec.workers` (no `--config` YAML generated), and `views/local_clusters.rs` keeps `Start`/`Stop` buttons enabled for `kind` even though `local_clusters.rs:175-179` always returns `Unsupported`. `probe_single_provider` (`local_clusters.rs:648`) runs `vcluster list` with `isolated_kubeconfig = None`, reading ambient `~/.kube/config`.
- **Repro Scenario:** Click **Create** on `k3d` in `:local-clusters`; cluster is created in Docker but does not appear in Clustivo's catalog until manually clicking **Import Kubeconfig**. Click **Start** on `kind`; returns `Unsupported` error toast.
- **Concrete Fix:** Follow successful `k3d` Create/Reset with `k3d kubeconfig get <name>` into `kubeconfig_path` (`0o600`), hide/disable `Start`/`Stop` for `kind`, generate a temporary `kind` `Cluster` config when `workers > 0`, and pass the active cluster's scoped kubeconfig into `vcluster` probing.

### `BUG-P5-18` [Critical] — `F-23.6`: Traffic Intercept modal omits `local_command`, causing 100% of GUI `MirrorD` launches to fail
- **Location:** `crates/clustivo-gui/src/host.rs:7655-7659`; `crates/clustivo-gui/src/shell.rs:3640-3651`; `crates/clustivo-core/src/traffic_intercept.rs:256-259`.
- **Root Cause:** `build_traffic_intercept_spec` hardcodes `local_command: Vec::new()`, `queue_split_filters: BTreeMap::new()`, `exclude_env_vars: Vec::new()`, and `pcap_output_filename: None`. The modal renders only static label text for queue splitting (`shell.rs:3642-3649`) and has no `Local Command` input. Consequently `preview_traffic_intercept` produces `<MirrorD> exec --config-file <path>` with no trailing `-- <binary>`, which `MirrorD` `exec` immediately rejects with a missing `<BINARY>` argument error.
- **Repro Scenario:** Open Pod/Deployment Inspector → **Intercept Traffic**, select **MirrorD**, click **Launch**. The Terminal dock opens and immediately exits with `MirrorD` `exec` CLI usage error (`the following required arguments were not provided: <BINARY>`).
- **Concrete Fix:** Add `TextInput` widgets in `shell.rs` (backed by `GuiWidgets` / `TrafficInterceptModalState`) for `Local Command`, `Container`, `Queue Split`, `Exclude Env Vars`, and `PCAP Output`, tokenize `local_command` cleanly (rejecting empty command for MirrorD before launch), and wire them in `build_traffic_intercept_spec`.

### `BUG-P5-19` [Medium] — `F-23.6`: Modal closes and opens dead terminal before `SafetyGuard` confirmation; `:intercept` opens targetless modal
- **Location:** `crates/clustivo-gui/src/host.rs:6772-6795`; `crates/clustivo-gui/src/state.rs:4358-4366`.
- **Root Cause:** `GuiAction::LaunchTrafficIntercept` sets `gui.traffic_intercept_modal.open = false` and opens the Terminal dock unconditionally before backend `SafetyGuard` checks `confirmation_name` (mandatory for `--steal` and Production). If rejected, the user sees an empty dead terminal tab while the modal is closed. Separately, running `:intercept` with no selected resource opens the modal with `target: None`, where Preview and Launch silently do nothing.
- **Repro Scenario:** Open Traffic Intercept modal, select **Steal**, leave confirmation blank, click **Launch**. Modal closes, Terminal dock opens with `"intercept <name>"` and stays blank while an error toast fires.
- **Concrete Fix:** Check required typed confirmation (`mode == Steal || is_production`) before closing the modal/opening the Terminal dock (displaying an inline error inside the modal), and show an explicit warning toast instead of opening `:intercept` when no workload/pod is selected.

### `BUG-P5-20` [Low] — `F-23.6`: `build_mirror_d_config_json` hardcodes `"queue_type": "SQS"` for all queue-split filters
- **Location:** `crates/clustivo-core/src/traffic_intercept.rs:188-193`.
- **Root Cause:** Every `queue_split_filters` entry emits `"queue_type": "SQS"`, making Kafka queue-splitting impossible despite spec and UI copy mentioning `SQS / Kafka`.
- **Repro Scenario:** Configure a Kafka topic queue split in `TrafficInterceptSpec`; generated MirrorD JSON declares `"queue_type": "SQS"`.
- **Concrete Fix:** Support explicit queue-type prefix or structured `QueueSplitRule { queue_type: SQS | Kafka, queue_id, message_filter }` in `TrafficInterceptSpec`.

### `BUG-P5-21` [High] — `F-23.7`: 1-click "Step Logs" button discards `step.container_name`, mixing logs on multi-step Tekton Pods
- **Location:** `crates/clustivo-gui/src/views/pipelines.rs:384-404`; `crates/clustivo-gui/src/host.rs:1642-1645`.
- **Root Cause:** `PipelineStepSpan` parses `step.container_name` (`pipelines.rs:512-515`), but `render_step_row` dispatches `GuiAction::StartLogsForKey { key: pod_key, previous: false }`, which hardcodes `LogTarget::Pod { name, container: None }`. Tekton executes all steps of a `TaskRun` as separate containers (`step-*`) inside a single Pod, so clicking a specific step streams all containers instead of that step.
- **Repro Scenario:** Open `:pipelines` on a Tekton `PipelineRun` with 3 steps (`git-clone`, `build`, `test`) and click **Step Logs** on `test`. The log viewer streams interleaved output from all containers in the Pod.
- **Concrete Fix:** Add `container: Option<String>` to `GuiAction::StartLogsForKey` (or add `GuiAction::StartContainerLogs`), pass `step.container_name.clone()` from `views/pipelines.rs:394`, and wire it into `LogTarget::Pod { name, container }`.

### `BUG-P5-22` [Medium] — `F-23.7`: Duplicate Rune button keys across pipeline runs; Argo v2 pod naming & unused `CronWorkflow`/`depends_on`
- **Location:** `crates/clustivo-gui/src/views/pipelines.rs:341-345, 403`; `crates/clustivo-analysis/src/pipelines.rs:66-68, 621`.
- **Root Cause:** `render_step_row` keys every step log button as `format!("pipeline-step-logs-btn-{step_idx}")` without `run_idx`, causing key collisions when multiple `PipelineRun` cards render in the same list. In `pipelines.rs:621`, `pod_name = (node_type == "Pod").then(|| node_id.clone())` fails on Argo Workflows v3.3+ `podNameVersion: v2` where pod names include the template name/hash differently from `node_id`. `CronWorkflow` schedules (`66-68`) and `step.depends_on` (`views/pipelines.rs:348-419`) are never rendered.
- **Repro Scenario:** Render ≥2 `PipelineRun` cards in `:pipelines`; step buttons share identical keys (`pipeline-step-logs-btn-0`). On Argo v3.4 with `podNameVersion: v2`, clicking Step Logs requests a non-existent pod name (`404`).
- **Concrete Fix:** Namespace the key as `format!("pipeline-run-{run_idx}-step-logs-btn-{step_idx}")`, resolve Argo v2 pod names from `node.podName` / `podSpec` metadata when present, and render `depends_on` chips + a `CronWorkflow` section.

### `BUG-P5-23` [High] — `F-23.8`: Live Falco webhook alerts never push in standalone GUI; wrong default cluster & un-deduped batch merge
- **Location:** `crates/clustivo-core/src/real_ops.rs:5035-5075`; `crates/clustivo-gui/src/state.rs:6317-6328`.
- **Root Cause:** `handle_start_falco_webhook_receiver` forwards live webhook alerts solely through `self.event_observer_arc()`, which is ONLY registered by `DaemonServer` (`crates/clustivo-core/src/daemon/server.rs:219, 295`) and is `None` in standalone desktop GUI mode. Additionally, `default_cid` (`real_ops.rs:5040-5044`) selects the first catalog cluster instead of the user's active cluster, and `CoreEvent::RuntimeSecurityAlertsBatch` (`state.rs:6317-6328`) appends alerts without deduplicating, sorting by severity, or incrementing `falco_webhook_state.received_events`.
- **Repro Scenario:** Run `clustivo --no-daemon`, open `:runtime-sec`, start the loopback webhook, and `POST` a valid Falco JSON alert with the Bearer token. The receiver returns `200 OK`, but the GUI stays empty until the user manually clicks **Refresh**.
- **Concrete Fix:** Register an event observer in standalone `main.rs` forwarding background push events to the GUI channel (or pass a persistent `mpsc::Sender<CoreEvent>`), pass `active_cluster` in `StartFalcoWebhookReceiver`, and merge/dedup batches in `state.rs` while incrementing `received_events`.

### `BUG-P5-24` [High] — `F-23.8`: Auto-generated Falco webhook Bearer token is hidden from UI; streaming flag sticks `true` when 0 agent pods exist
- **Location:** `crates/clustivo-gui/src/views/runtime_security.rs:88-169`; `crates/clustivo-core/src/runtime_sec.rs:381`; `crates/clustivo-core/src/real_ops.rs:4878-4889`; `crates/clustivo-gui/src/host.rs:6845`.
- **Root Cause:** Starting the webhook receiver without typing a token auto-generates a 256-bit Bearer token (`runtime_sec.rs:381`) that is never exposed in `FalcoWebhookReceiverState` or copyable in the UI (and port `8765` is hardcoded with no port input). Separately, clicking **Start Stream** sets `gui.runtime_security_streaming = true` (`host.rs:6845`); when `find_runtime_security_pods` returns empty (`real_ops.rs:4878-4889`), the handler exits `Ok(())` immediately without notifying the GUI, leaving the button stuck on **Stop Stream**.
- **Repro Scenario:** Click **Start Webhook** with empty token box: UI says `"Bearer Token: Active"`, leaving the user unable to authenticate Falcosidekick. Click **Start Stream** on a cluster without Falco/Tetragon pods: button stays stuck on red **Stop Stream**.
- **Concrete Fix:** Expose an ephemeral copy-only token action + configurable port input in `views/runtime_security.rs`, and emit a status/warning event resetting `runtime_security_streaming = false` when no Falco/Tetragon pods are discovered.

### `BUG-P5-25` [Medium] — `F-23.8`: Loopback Falco webhook receiver does not support `Transfer-Encoding: chunked`
- **Location:** `crates/clustivo-core/src/runtime_sec.rs:733-744`.
- **Root Cause:** `inspect_webhook_http_buffer` only returns `Complete` when `Content-Length` is present; requests using HTTP/1.1 `Transfer-Encoding: chunked` (used by Go `net/http` clients such as Falcosidekick when body size isn't pre-buffered) remain `Incomplete` until EOF or the `5s` timeout (`408 Request Timeout`), and raw chunk-size framing breaks `serde_json::from_str`.
- **Repro Scenario:** Send a chunked HTTP/1.1 `POST` with valid Falco JSON to `http://127.0.0.1:8765/`. Request times out (`408`) or fails with `400 Bad Request`.
- **Concrete Fix:** Detect `Transfer-Encoding: chunked`, incrementally decode hex chunk sizes with the same `256 KiB` total decoded cap, and return `Complete` upon the terminating `0\r\n\r\n` chunk.

### `BUG-P5-26` [Medium] — `F-23.9`: Karmada policy false-positive readiness, Fleet `k8s_version` shows `"Active"`, query-token URL leak, and Fleet strip polish
- **Location:** `crates/clustivo-analysis/src/federation.rs:195-199, 334-342, 437-449`; `crates/clustivo-gui/src/views/fleet.rs:170-178`; `crates/clustivo-gui/src/host.rs:3802-3830`.
- **Root Cause:** Four linked inaccuracies in `F-23.9`: (1) `parse_karmada_binding` sets `ready_clusters = desired_clusters` unconditionally for `PropagationPolicy`/`ClusterPropagationPolicy`, showing green `100%` even when unscheduled/unhealthy; (2) `parse_fleet_member` puts `status.display.state` (e.g. `"Active"`) into `k8s_version`; (3) `strip_url_credentials` only strips `user:pass@` userinfo, leaving query-string tokens (`?private_token=...`) intact; (4) `views/fleet.rs:170-178` renders raw Rust Debug names (`OpenClusterManagement · RancherFleet`) and `RefreshFleet` never calls `InspectFederation`.
- **Repro Scenario:** Inspect a Karmada `PropagationPolicy` targeting offline member clusters (shows `Healthy`), or a Rancher Fleet cluster (version pill shows `"Active"`), or click **Refresh** in Fleet Overview (federation strip stays `"No federation controllers scanned yet"`).
- **Concrete Fix:** Correlate Karmada policies with `ResourceBinding` statuses (or mark policy rows as `Pending`/policy-only without fake `ready_clusters`), put Fleet `status.display.state` in `summary` rather than `k8s_version`, strip query strings in `strip_url_credentials`, use `tr()` labels in `views/fleet.rs`, and trigger `InspectFederation` in `RefreshFleet` for hubs with federation CRDs.

### `BUG-P5-27` [High] — `F-23.10`: Offline `:templates-preview` silently discards `TemplatePreviewReady` when no cluster is active
- **Location:** `crates/clustivo-gui/src/state.rs:6339-6344`; `crates/clustivo-gui/src/views/templates_preview.rs:184-187`.
- **Root Cause:** `CoreEvent::TemplatePreviewReady` stores the report inside `self.clusters.entry(cid).template_preview` ONLY `if let Some(cid) = self.active_cluster.clone()`, and `views/templates_preview.rs` reads strictly from `gui.active_cluster_state()`. When a user opens `:templates-preview` offline without connecting to a cluster (`active_cluster == None`), the backend succeeds and emits `TemplatePreviewReady`, but `GuiState` drops it on the floor.
- **Repro Scenario:** Launch Clustivo with no connected cluster, run `:templates-preview`, enter `./charts/app`, and click **Render Preview**. The view stays stuck on the empty state forever.
- **Concrete Fix:** Store `pub last_template_preview: Option<TemplatePreviewReport>` directly on `GuiState` (in addition to optional per-cluster caching when `diff_against_live == true`) and render from `gui.last_template_preview` as fallback.

### `BUG-P5-28` [High] — `F-23.10`: Missing `ConfigLoaded` after WASM install/enable/remove wipes `enabled_wasm_extensions` on next `SaveSettings`
- **Location:** `crates/clustivo-core/src/real_ops.rs:5217-5276`; `crates/clustivo-gui/src/views/settings.rs:2645-2650, 2767-2787`.
- **Root Cause:** `handle_install_wasm_extension`, `handle_set_wasm_extension_enabled`, and `handle_remove_wasm_extension` update `cfg.enabled_wasm_extensions` and save `config.toml`, but ONLY emit `CoreEvent::WasmExtensionsListed`, never `CoreEvent::ConfigLoaded(cfg)`. Therefore `gui.config.enabled_wasm_extensions` remains stale; toggling any unrelated setting in Settings triggers `GuiAction::SaveSettings`, overwriting `config.toml` and wiping all enabled WASM extensions! Additionally, `views/settings.rs:2647-2648` hardcodes `expected_sha256: None` and `enable_after_install: true` (auto-enabling unverified installs), and the ABI v1 Dispatch button (`2775-2782`) hardcodes `input_json: "{}"` and only invokes `capabilities.first()`.
- **Repro Scenario:** In Settings → Ecosystem, enable a WASM extension, then toggle any setting (e.g. Dark/Light theme or Read-Only). Restart Clustivo — the extension is silently disabled in `config.toml`.
- **Concrete Fix:** Emit `CoreEvent::ConfigLoaded(cfg)` from all three WASM config-mutating handlers in `real_ops.rs`, default `enable_after_install: false` in Settings with an optional `Expected SHA-256` input, and add capability + JSON/resource payload selectors for ABI v1 dispatch.

### `BUG-P5-29` [Medium] — `F-23.10`: Live Drift cards render raw `live_yaml` instead of a unified diff; `TPL-001` false positives on multi-line Helm comments
- **Location:** `crates/clustivo-gui/src/views/templates_preview.rs:416-427`; `crates/clustivo-analysis/src/template_lint.rs:34-48`.
- **Root Cause:** `render_drift_entry_card` renders `CodeView::new(live_yaml).language("yaml")` rather than a unified diff between `entry.local_yaml` and `entry.live_yaml` (and renders nothing for `LocalOnly` manifests). In `template_lint.rs:34-48`, `TPL-001` counts `{{` vs `}}` per individual line without tracking multi-line comments (`{{/* ... \n ... */}}`) or multi-line actions, producing false-positive `Error` diagnostics on standard `_helpers.tpl` files.
- **Repro Scenario:** Run **Diff Against Live** on a drifted chart — user only sees raw live YAML with no `-`/`+` diff lines. Render any standard `helm create` chart — `_helpers.tpl` triggers false `TPL-001` delimiter errors on its license/doc comment header.
- **Concrete Fix:** Compute and render `render_minimal_unified_diff(&format!("{}/{}.yaml", ns, entry.name), live, &entry.local_yaml)` with `.language("diff")` in `render_drift_entry_card`, and update `TPL-001` to track open/close delimiter depth across lines (reporting unclosed blocks at EOF or negative depth on stray `}}`).

---

## 4. Top 10 Highest-ROI Feature Upgrades for `F-23.1`–`F-23.10`

Ranked by production user impact versus implementation effort (`S` = <1 day, `M` = 1–3 days, `L` = 3–5 days):

| Rank | Feature | Upgrade | Effort | Impact | Why High-ROI |
| :---: | :---: | :--- | :---: | :---: | :--- |
| **1** | `F-23.1` + `F-23.10` | **Emit `CoreEvent::ConfigLoaded` on all backend config-mutating expansion handlers** (`team_sync`, `wasm_registry`, `local_clusters`) | `S` | **Critical** | Instantly fixes two severe data-clobber bugs (`BUG-P5-01`, `BUG-P5-28`) where `SaveSettings` or toggles wipe Keychain refs and enabled WASM extensions. |
| **2** | `F-23.6` | **Complete Traffic Intercept Modal (`local_command`, `container`, Kafka/SQS queue split, pre-launch SafetyGuard validation)** | `S` | **Critical** | Unblocks 100% of GUI `MirrorD` launches (`BUG-P5-18`) and prevents dead terminal tabs on missing confirmation (`BUG-P5-19`). |
| **3** | `F-23.4` | **Push-before-PR (`git push -u`), valid single-replica PDBs, Forge/Proposal UI controls & dry-run command/PR URL display** | `M` | **Critical** | Makes `:gitops-pr` work end-to-end against real GitHub & GitLab repos (`BUG-P5-12`, `BUG-P5-13`, `BUG-P5-14`). |
| **4** | `F-23.2` + `F-23.8` | **Copyable Ephemeral Session/Webhook Token UX + Standalone GUI Webhook Push Delivery** | `S` | **High** | Eliminates the desktop lockout in both Web Server (`BUG-P5-05`) and Falco Webhook (`BUG-P5-23`, `BUG-P5-24`) with zero secret persistence. |
| **5** | `F-23.2` | **True Streaming SSE Pod Logs (`follow: true`, query params, heartbeats, parsed UI) + CLI Tenant Flags (`--web-allowed-*`)** | `M` | **High** | Turns the embedded Web Console from a static snapshot viewer into a genuine multi-tenant live operations console (`BUG-P5-06`, `BUG-P5-07`). |
| **6** | `F-23.3` | **Hubble Reverse-Chronological Live Feed, Windowed RPS Calculation & Interactive Verdict/Protocol/Relay Filter Bar** | `S` | **High** | Fixes frozen flow list (`BUG-P5-09`) and inflated Topology RPS badges (`BUG-P5-10`) while exposing existing backend filter capabilities (`BUG-P5-11`). |
| **7** | `F-23.10` | **True Offline Template Preview State, Unified Live Drift Diff Rendering & Multi-Line-Safe `TPL-001` Linter** | `S` | **High** | Fixes offline drop (`BUG-P5-27`), delivers real `-`/`+` live drift diffs, and eliminates `_helpers.tpl` false positives (`BUG-P5-29`). |
| **8** | `F-23.7` | **Container-Exact 1-Click Pipeline Step Logs & Deduplicated Run/Step Keys + DAG `depends_on` Chips** | `S` | **High** | Makes Tekton multi-step debugging genuinely 1-click (`BUG-P5-21`, `BUG-P5-22`). |
| **9** | `F-23.5` | **Production `vcluster` Confirmation Wiring + `k3d` Auto-Import + Worker/Version Wizard Inputs** | `M` | **High** | Resolves Production `vcluster` deadlock (`BUG-P5-16`) and brings `k3d`/`kind` creation to true 1-click local cluster onboarding (`BUG-P5-17`). |
| **10** | `F-23.1` + `F-23.4` | **True 3-Way Team Sync Structural Merge + Rule-Specific Real Repo Patching in Optimization Planner** | `L` | **High** | Upgrades Team Sync from alias-only merge to full multi-engineer workspace sync and makes GitOps PRs directly mergeable without manual YAML rewriting (`BUG-P5-02`, `BUG-P5-15`). |

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.3] - 2026-12-28

Patch release delivering comprehensive CPU, RAM, disk/SQLite, subprocess, network, concurrency, and correctness improvements across all 9 crates, plus transient admission webhook retries and per-entry diagnostic version attribution.

### Changed

- **CPU & Algorithmic Optimizations (`clustivo-types`, `clustivo-analysis`, `clustivo-gui`)**:
  - Added bounded thread-local regex caches (`is_regex_match_bounded`, `validate_bounded_regex`), `ColumnFilterExpr::compile() -> CompiledColumnFilter`, zero-clone regex lookup, and zero-allocation image/label scanning.
  - Added `LabelSelectorIndex` inverted indexing in `topology`, `xray`, `attack_paths`, and `rbac`, precomputed `NodeCapacitySummary` in `scheduling`, namespace-indexed PDB checks in `sanitizer` (`CLV-113`), pre-parsed label selectors and borrowed kind counts in `sweep`, and in-place sorting in `capacity`.
  - Switched `filtered_resources`, `palette_items`, and `VtGridSnapshot` to `Arc`, keyed `FilteredResourcesCacheKey` off active cluster revisions instead of global `state_revision`, memoized `table`/`heatmap`/`timeline` views, switched `pulse` to `select_nth_unstable_by` (with `limit` in cache key), and restricted `what_if` to its 5 target kinds.
- **Memory, Leaks & Buffer Bounds (`clustivo-core`, `clustivo-k8s`, `clustivo-terminal`, `clustivo-gui`)**:
  - Fixed orphaned `LogEngine` ring buffers across overwritten streams, secondary clusters, and terminated pods; added global soft caps (`64` streams / `256 MiB`) and non-cloning `filter()` / bounded-heap `recent_lines()`; capped `EventState::pty_writes` at `64`.
  - Stripped `last-applied-configuration` from non-Secret list projections and omitted raw `ConfigMap` `data`/`binaryData` payloads (keeping `dataKeys`); avoided full `DynamicObject` cloning during CRD printer-column evaluation; flushed initial watch lists incrementally.
  - Capped `helm_cache` (`10` rev/release, `500`/cluster), `security_cache` (`50`/cluster), `ReplayStore` (`8` cases), `TearOutSnapshot` queue (`4`), `ai_messages` (`4 MiB` total), OpenAPI `v2`/`v3` raw doc caches (TTL + byte budget + incremental trimming), and evicted unwatched non-core kinds on `UnwatchResourceKind`.
  - Enforced cumulative gzip/body budgets, `all_spans` bounds, `H2BufferedAccount` (`8 MiB/conn`, `32 MiB/global`), and RFC 7541 `4096B` HPACK eviction in `otlp_receiver.rs`.
  - Added `shrink_to_fit()` on cache/buffer clears, cleaned `query_cache`/`inspector` on disconnect, switched `TerminalInputQueue` to bounded `mpsc::channel(256)` reusing one worker channel, and pruned removed catalog entries in `ClusterPool`.
- **Disk, SQLite, Subprocess & Network Efficiency (`clustivo-platform`, `clustivo-helm`, `clustivo-k8s`, `clustivo-core`)**:
  - Offloaded hot-path SQLite audit writes to `tokio::task::spawn_blocking`, added `PRAGMA temp_store = MEMORY`, `wal_autocheckpoint = 1000`, `PRAGMA optimize`, 3 composite/covering `app_error_logs` indexes, SQL pushdown for `list_app_error_logs`, `prepare_cached` retention guards, and retention helpers + 30-day `timeline_events` pruning.
  - Added process-wide `HelmCli` major-version caching, local CLI semver caching, single `helm show all` parsing for remote charts, single disk read in `PlainYamlDir` preview, single YAML parse in `auth_health`, bounded local file reads across config/TLS/cert/registry/update-cache paths, and startup sweeping of stale updater staging dirs.
  - Ran `cfs_query` and `oom_query` concurrently in `handle_fetch_kubelet_node_stats`, raised `fetch_crd_metadata` page limit to `500` with cycle guards, and used `match_any()` (`rv=0`) on `list_namespaces`.

### Fixed

- **Correctness, Security & Concurrency**:
  - Revoked Break-Glass unlock if its SQLite audit write fails, refreshed `snapshot.read_only` for all expired clusters in the auto-relock timer, merged RBAC impersonation client + spec into a single `RwLock`, guarded `ClusterPool::disconnect` with `disconnect_epoch`, dropped `ssh_tunnel` lock before `stop_sync()`, refunded `ApiRateLimiter` tokens on cancellation, re-checked shutdown in daemon `ensure_connection` + retried cancelled waiter, and surfaced non-`NotFound` Windows `.old` removal errors before updater swap.
  - Fixed UTF-8 panic in `parse_hex_rgb` on non-ASCII 6-byte inputs, fixed case-sensitive log `Substring`/`Fuzzy` search, added `namespace` (+ `container`) to `LogStreamId`, added `seen_tokens` + `MAX_SWEEP_PAGES` cycle guards to `sweep_all_resources`, and included `clustivo-daemon.log` in Web Console `ListAppErrorLogs`.
- **Admission Webhook Retries & Diagnostic Attribution (`clustivo-k8s`, `clustivo-core`)**:
  - Added bounded retry (`250ms`, `750ms`, respecting capped `retry_after_seconds` on `429`) for transient HTTP `429 | 500 | 502 | 503 | 504` responses in `list_admission_resource_strict_404` with a shared `12s` deadline and graceful degradation of optional VAP/MAP/binding APIs into warnings.
  - Emitted per-entry `App Version` and `Session` in Markdown bundle/single-entry reports whenever they differ from the current environment header, and redacted persisted `app_version` in JSON bundle exports.

## [0.4.2] - 2026-12-28

Patch release fixing Admission Webhook Audit false positives for in-process CEL policies (`ValidatingAdmissionPolicy`, `MutatingAdmissionPolicy`, `MutatingAdmissionPolicyBinding`), plus security, Helm impersonation, metrics/watch, GUI async state, i18n, and release pipeline fixes from a full four-pass codebase review.

### Fixed

- **Admission Webhook Audit for In-Process CEL Policies (`clustivo-types`, `clustivo-analysis`, `clustivo-gui`)**:
  - Separated external webhook `Fail` counts from in-process CEL policy `Fail` counts (`Webhook Fail` / `Policy Fail`) and rendered `Execution: In-process (CEL)` / `CEL (in-process)` instead of bogus `exists: false, ready endpoints: 0`.
  - Evaluated `validationActions` and `kube-system` / `kube-node-lease` exclusions per binding (handling mixed `Audit` + `Deny` bindings, unbound VAPs as `Info`, and empty `validationActions: []` as invalid/default `Deny`).
  - Exempted `core/v1 namespaces`-only rules across VAP, MAP, MAPB, and VWC/MWC from blind `namespaceSelector` exclusion warnings (explaining Namespace-object label semantics).
  - Fixed `Core/Wildcard` labeling bleed across mixed rules, explicit scope formatting, `format_binding_selectors` (`resourceRules`/`excludeResourceRules`/`matchPolicy`), `paramKind`/`paramRef` validation across VAP/MAP/MAPB, `cel_expressions_mention_system_namespaces` scanning `matchConditions`/`variables`, `excludes_namespace` AND semantics, and subresource wildcard detection.
  - Prioritized Flux `HelmRelease` / `Kustomization` ownership hints over generic Helm labels so plain Flux Kustomizations advise Kustomize overlays instead of Helm `postRenderers`.
  - Added wrapped `Namespace Selector`, `Binding Selector`, `Match Conditions`, and `Validation Actions` display across GUI cards and Markdown export.
- **Security & Safety Hardening (`clustivo-core`, `clustivo-helm`, `clustivo-platform`)**:
  - Redacted `binding_selector_summary`, `match_conditions_summary`, and `validation_actions_summary` in `.clustivo-case` bundle exports (`case_replay.rs`).
  - Applied `redact_k8s_json_for_ro_proxy` before `redact_json_secrets` on Web Console `resources` and `yaml` endpoints and rendered YAML consistently from scrubbed JSON.
  - Propagated active RBAC impersonation (`--kube-as`, `--kube-as-group`, `--kube-as-uid`) into `HelmCliScope`, escaped Helm `--set` metacharacters (`\`, `,`, `{`, `}`), and gated `HelmAddRepo`, `HelmUpdateRepos`, and remote chart refs behind `air_gapped` egress checks.
  - Fixed HTTP `Bearer`/`Basic` redaction across multiple spaces/tabs, required cluster ID/alias confirmation for multi-document `ApplyYaml`, passed Break-Glass unlock state to `execute_plugin_action`, guarded `is_kubeconfig_yaml_file` against non-regular files/FIFOs, enabled safe `.json` kubeconfig sniffing, and normalized `~/` separators on Windows.
- **Metrics, Watch & Port-Forward Reliability (`clustivo-k8s`, `clustivo-core`)**:
  - Escaped PromQL `ns_filter` values, separated metrics freshness cutoffs per `(tier, metric_suffix, source)`, scoped `hydrate_metrics_onto_snapshot` clearing to the polled namespace, and bounded retained error port-forward statuses.
  - Surfaced `NodeMetrics` errors when `PodMetrics` is empty, propagated `401 SignInNeeded` in Prometheus discovery without caching `None`, rejected non-finite Prometheus timestamps/values, and combined HTTP error ratio with dropped RPS in Hubble L7 metrics.
  - Paginated multi-namespace watch fallbacks (`limit=500`), emitted `InitSettled` on first failed initial attempt, bounded `deferred_deltas`, and shrunk single-namespace fallback buffers after initial flush.
- **GUI State, Modal Sizing & Localization (`clustivo-gui`, `clustivo-i18n`)**:
  - Removed stale `|| !self.inspector.open` repopulation guards on late Inspector events, tracked originating cluster IDs across async `CoreEvent` handlers without changing wire format, cleared stale selections on `select_cluster_local`, pruned `table_selected_keys` on `ResourceBatch(is_reset: true)`, and cleared stale kubeconfig permission banners on clean `AuthHealthReportReady`.
  - Fixed horizontal overflow of `logs-modal` and `inspector-wide-modal` at `640×600`, added narrow-pane truncation to `chip_pill`, pinned `ExternallyManaged` buttons and wrapped download progress in the Auto-Update modal, aligned remaining literal `true` Inspector collapsible defaults to `DEFAULT_INSPECTOR_SECTIONS_EXPANDED`, wrapped `settings.section.cli_overrides`, and localized webhook/table/update/inspector strings plus 6 remaining VI prose keys.
- **Release & CI Pipeline (`.github/workflows/`, `scripts/`)**:
  - Injected extracted Windows MSI `ProductCode`s into the WinGet manifest inside `scripts/backfill-release-checksums.sh`, fetched GitHub's tag tarball for Flatpak source SHA-256 (with local `git archive` fallback), and enabled `--all-targets` on `windows-typecheck`.

## [0.4.1] - 2026-12-28

Patch release fixing live `PodMetrics` `timestamp: null` deserialization, scoping local kubeconfig `0600` checks to YAML kubeconfigs with combined `chmod 600` commands, unifying table auto-flex & Inspector section expansion across all resource kinds, and keeping the Auto-Update modal's `Download` button pinned without scrolling.

### Changed

- **Uniform Auto-Expand Policy (`clustivo-gui`, `AGENTS.md`)**: Introduced `components::{DEFAULT_INSPECTOR_SECTIONS_EXPANDED, auto_flex_col, compact_fixed_col}`, migrated all resource table content columns (`Node`, `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `Service`, `Event`, `extra:*`, `label:*`, `jsonpath_val`, `namespace`, `kind`, `cluster`, `status`) to proportional `.flex(...)`, defaulted all 9 Inspector collapsible sections to expanded across every resource kind, and added contract test `resource_table_columns_enforce_auto_flex_across_all_kinds`.
- **Multi-File Kubeconfig `chmod 600` Remediation (`clustivo-types`, `clustivo-i18n`, `clustivo-gui`)**: Added `format_chmod_600_command_many` (preserving POSIX quoting and `--` flag guards) plus `kubeconfig_perms.banner_many` / `kubeconfig_perms.copy_chmod_all` EN/VI keys (`3,007 → 3,009` `MsgKey`s). The warning banner, `Auth Health`, and `Settings › General` now display and copy one combined `chmod 600` command covering all overly permissive kubeconfig files while preserving the original singular message for a single file.

### Fixed

- **`PodMetrics` Failing Entire Cluster on `"timestamp": null` (`clustivo-k8s`)**: Replaced strict `Api<PodMetrics>` / `Api<NodeMetrics>` deserialization in `poll_metrics_server` with `Api<DynamicObject>` (preserving canonical `ApiResource::erase::<NodeMetrics/PodMetrics>()` metadata) and tolerant `push_node_metrics_item` / `push_pod_metrics_item` parsers so a single pod returning `"timestamp": null, "window": "0s", "containers": []` is skipped cleanly instead of dropping metrics for all pods and dumping raw JSON into logs.
- **Kubeconfig Permission Check Scanning `.DS_Store` & Non-YAML Files (`clustivo-platform`)**: Added `is_kubeconfig_yaml_file` (with quoted-key and UTF-8 sniff-boundary handling) so auto-discovery inside `~/.kube/` skips macOS `.DS_Store`, dotfiles, binary files, non-YAML extensions, and non-`Config` Kubernetes manifests.
- **Auto-Update Modal Hiding `Download` Button Below the Fold (`clustivo-gui`)**: Pinned primary state action rows (`Download`/`Open Release`/`Skip Version`, `Restart Now`/`Remind Later`, `Cancel`) outside the scrollable body inside the Auto-Update modal and enlarged modal bounds (`640×600`, clamped to viewport) so `Download` is always visible immediately without scrolling.

## [0.4.0] - 2026-12-28

Major feature, UI redesign, localization, security, and reliability release covering the full desktop redesign, P0–P2 roadmap capabilities, upgraded Admission Webhook auditing, Pod/Node metrics stability, and three independent review passes plus P0–P2 screenshot QA.

### Added

- **Full UI Redesign (`clustivo-gui`, `clustivo-i18n`)**: Introduced **Obsidian Slate Dark**, **Precision Paper Light**, and **HighContrast AAA** themes; extracted reusable widgets into `src/components/`; added 7 Extension Slots, a Quick Prefs popover, an auto-hide Tab Strip, and a 440px Slide-Over Inspector on narrow viewports (`< 1080px`).
- **P0 Features & Air-Gapped Mode (`P0-1..P0-5`)**:
  - **RBAC Impersonation**: Impersonate users, groups, and service accounts directly in cluster context.
  - **Dive-Style OCI Layer Inspector**: Inspect container image layers offline with pure-Rust `ruzstd` decompression.
  - **Multi-Cluster `:compare`**: Side-by-side resource comparison across clusters with Secret key-only diffs.
  - **Alert-Driven Offline `:rca`**: Offline root-cause analysis correlated from cluster alerts, events, and signals.
  - **Kubernetes 1.35–1.36 Support**: Added `PodCertificateRequest`, DRA `resourceHealth` & MIG awareness, plus `:kueue` and `JobSet` views.
  - **Air-Gapped Mode**: Added `AppConfig::air_gapped` to keep all workflows strictly offline.
- **Upgrade Pack (`UPG-1..3`)**: Added Helm Live Drift Detection, Logs ↔ Traces correlation with an Error Density Minimap, and an AI RO Proxy Audit Strip alongside MCP Resources/Prompts.
- **P1 Features (`P1-1..P1-4`)**: Added universal **Copy as kubectl**, a client-side CRD OpenAPI Form Builder, a loopback HTTP/TLS Diagnostic Bench, and a vCluster Sleep/WakeUp & DevPod Bridge.
- **Local Kubeconfig Permission Warning (`SEC-KC`)**: Warns when local kubeconfig files are looser than `0600` without silently running `chmod`.
- **P2 Features (`P2-1..P2-3`)**: Added a signed WASM Catalog, a local Cloud Billing CSV Importer (using `csv`), and encrypted offline `.clustivo-case` Replay (using `age`).

### Changed

- **Admission Webhook Audit Upgrade (`clustivo-analysis`, `clustivo-core`)**: Added scope classification separating CRD-only `failurePolicy: Ignore` webhooks from critical/core/wildcard webhooks, fixed `scope: "*"` matching, added cluster-scoped CRD awareness, live `kube-system` safety checks, Helm `postRenderers`/Kustomize notes, and 14 unit tests.
- **100% EN/VI Localization (`clustivo-i18n`, `clustivo-gui`)**: Reached `3,007` `MsgKey` entries with 0 inline `Language::Vi` branches across GUI views.
- **Multi-Cluster Periodic Metrics Polling (`clustivo-core`, `clustivo-gui`)**: Enabled periodic metrics polling for connected non-replay clusters in `selected_clusters`.
- **Settings & Layer Inspector Labels (`clustivo-i18n`)**: Aligned `SettingsPricingMultLabel` to `GPU ($/GPU-hr)` and updated `LayersZstdSkippedNotice` for bundled `ruzstd`.

### Fixed

- **Pod/Node CPU & Memory Missing / Flip-Flop Root Cause (`clustivo-k8s`, `clustivo-core`, `clustivo-types`)**: Raised `MAX_METRICS_SERIES_PER_CLUSTER` from `512` to `16_384`, added tier-aware `node:*` protection, pair-atomic `{cpu, memory}` updates, canonical-ID tie-breaking, cluster-wide stale pruning, `hydrate_metrics_onto_snapshot` parity, `tracing::warn!`/`debug!` observability, and a `Quantity::parse` CPU fallback.
- **Phase 0 Bugs (`BUG-01..09`, `BUG-UI-01..07`)**: Resolved baseline functional and GUI regressions tracked for `v0.4.0`.
- **3-Pass Independent Review & P0–P2 Screenshot QA Fixes**: Hardened `effective_client()` and `check_command_full`; enforced MCP `tools/call` redaction and RCA/AI-bundle single-line PEM & JWT redaction; added `OciSsrfSafeResolver`, OWASP CSV formula neutralization, and OS root cert validation for the TLS diagnostic bench; drained stdout/stderr concurrently in `mutations.rs`; fixed per-pod `initContainer` GPU accounting and node-scoped DRA health in `device_resources.rs`; made `billing_csv.rs` idempotent; added WASM rollback; fixed `Progress` fills, `replay:*` Break-Glass clamping, modal/toast z-order, 0-height scroll viewports, singular/plural UI polish, and `helm_live_drift_target` scoping.

## [0.3.7] - 2026-12-26

Bugfix release eliminating two global false positives in the Admission Webhooks audit engine across live clusters.

### Fixed

- **Admission Webhooks Reporting `ready endpoints: 0` on `EndpointSlice`-Backed Services (`clustivo-analysis`, `clustivo-core`)**: Fixed `EndpointSlice` metadata loss caused by `kube::api::DynamicObject` keeping `metadata` outside `data`. `ensure_record_json` now injects `metadata.labels` from `rec.labels` without clobbering existing keys (zero extra `ResourceRecord` RAM), `handle_inspect_webhooks` now runs `ensure_record_json(&rec)` on `list_namespaces_fallback` `EndpointSlice` results instead of pushing bare `summary_json` (which dropped `metadata.namespace`, `metadata.name`, and `kubernetes.io/service-name` while suppressing the legacy `Endpoints` fallback), and `analyze_webhooks` now reads `kubernetes.io/service-name` directly from `rec.labels` as a fallback. Added regression tests including a non-`default` `EndpointSlice`-only webhook E2E test.
- **VAP/MAP False Positive `kube-system` Warnings (`clustivo-k8s`, `clustivo-analysis`, `clustivo-core`)**: Added `ValidatingAdmissionPolicyBinding` fetching (`v1` with `v1beta1` fallback and graceful `403`/`404` handling) and wired bindings into `analyze_webhook_objects` and `analyze_webhooks`. Policies are now recognized as excluding `kube-system` when either the policy itself or all bindings targeting it exclude `kube-system` via `spec.matchResources.namespaceSelector` (or cluster-scoped rules), `MutatingAdmissionPolicyBinding` inherits its policy's exclusion, and `excludes_kube_system` now handles `matchExpressions` `In`/`Exists` on non-system custom opt-in labels while still warning if `matchLabels` explicitly targets `kube-system`.

## [0.3.6] - 2026-12-26

Bugfix and UX polish release for live `Controlled By` ownership metadata, the multi-select Namespace Picker popover, and transient watch error classification.

### Changed

- **Redesigned Multi-Select Namespace Picker (`clustivo-gui`, `clustivo-i18n`)**: Fixed the picker popover layout with a generous scrollable checklist (`312×440`, `min_h(160)`), made clicking anywhere on a namespace row directly toggle it in multi-select mode (with color-coded dots matching the table chips), kept the auto-focused search input with `Enter` / `+ <ns>` custom entry support, added a live count badge and empty state (`shell.no_namespaces_loaded` EN/VI), and expanded `union_selected_namespaces()` to include namespaces from already-loaded resources (not only `NamespacesUpdated`).

### Fixed

- **Duplicate `Event` Under `Cluster & Nodes` (`clustivo-gui`)**: Deduplicated `events.k8s.io/v1` `Event` when core `v1` `Event` is present in the sidebar `Cluster & Nodes` section, keeping a single `Event` row (with fallback to `events.k8s.io/v1` when core `v1` is absent).
- **Live `Controlled By` Missing on Workloads (`clustivo-k8s`)**: Preserved top-level `obj.metadata.owner_references` into `summary_json["metadata"]["ownerReferences"]` in `build_thin_summary_json` (since `kube::api::DynamicObject` stores `metadata` outside `data`), restoring `Controlled By` pills across live clusters even when `ReplicaSet`/`Job` objects are not watched, with unit test coverage.
- **Watch `ReadEvents` Misclassified as `INTERNAL` (`clustivo-k8s`)**: Added explicit `kube::Error::ReadEvents` handling returning `ErrorKind::Network` with troubleshooting hints, and recognized `"deadline has elapsed"` (also in `is_timeout_error` so initial load timeouts still surface immediately) and `"network is unreachable"` in `is_transient_transport_error` to eliminate transient VPN/sleep-wake error log floods.

## [0.3.5] - 2026-12-26

Performance, ecosystem expansion, reliability, and CI/release hardening release — verified by 3 independent code review passes (including a dedicated auto-update deep audit).

### Added

- **CloudNativePG (`CNPG`) & OpenEverest v2 Ecosystem Modules**: Added full end-to-end support across `clustivo-types`, `clustivo-k8s`, `clustivo-analysis`, `clustivo-core`, `clustivo-i18n`, and `clustivo-gui` for `postgresql.cnpg.io/v1` (`Cluster`, `Backup`, `ScheduledBackup`, `Pooler`, `Database`, `ImageCatalog`, `ClusterImageCatalog`) and OpenEverest v2 (`core.openeverest.io`, `backup.openeverest.io`, `monitoring.openeverest.io`, `extensions.openeverest.io` with legacy v1 `everest.percona.com` fallback), complete with official bundled offline vector icons (`cnpg.svg`, `openeverest.svg`), KPI dashboards, redacted Copy/Ask AI Markdown, and EN/VI parity.
- **Inline Namespace Filter Chips & Clickable Namespace Pills**: Added inline `NS: All ▾` / removable color-coded chips (`• ns ×`) / `+ NS ▾` / `Clear Filter` bar, clickable `Namespace` column pills (single/multi-namespace server-side API scoping), and `Pods →` quick jumps in Namespace rows.
- **Admission Webhooks Bulk Actions & Ecosystem Operators Panel**: Added multi-select checkboxes, `Select Issues`, `Select All`, `Clear`, `Copy Selected`, `Send Selected to AI`, and `Copy All Issues` with secret redaction for Admission Webhooks, plus expandable `Ecosystem Operators` state with scanning/empty feedback, `Rescan`, and a working `Close` button.
- **Release Checksum Backfill Script**: Added `scripts/backfill-release-checksums.sh` wired into `release.yml` to produce checksummed Scoop, Homebrew Cask, Winget, and Flatpak manifests.

### Changed

- **CI & Release Workflow Hardening**: Added a dedicated `fast-lint` job in `ci.yml` gating the 3-OS matrix on fast formatting, TOML, typos, shellcheck, AppStream, deny, audit, and machete checks; enabled `cache-on-failure: true` on all `Swatinem/rust-cache` steps; added `concurrency` control, `30m` publish timeout, idempotent per-asset `gh release upload --clobber` retries, and exact basename completeness verification (`comm -23`) in `release.yml`.
- **Full-Repo Performance & Allocation Upgrades**: Replaced redundant JSON clones and rescans with borrowed-slice/COW/memoized paths across `clustivo-analysis`, `clustivo-types`, `clustivo-terminal`, `clustivo-k8s`, `clustivo-platform`, `clustivo-core`, and `clustivo-gui` (including concurrent metrics/Prometheus polling, `init_buffer.shrink_to(0)`, `IncrementalHubbleAnomalies`, atomic `RingInner`, `spawn_blocking` TLS loading, and `JoinSet`-tracked MCP connections).

### Fixed

- **Auto-Update Deep Audit Hardening (`clustivo-platform`, `clustivo-core`, `clustivo-gui`)**: Raised macOS post-update watchdog from `15s` to `30s` to avoid false rollbacks on slow first launches; switched smoke/origin command pipe draining to EOF over bounded `sync_channel(1)` + `recv_timeout(500ms)` (preventing grandchild hangs and `SIGPIPE`); required `4×` free-space headroom for `.dmg`/archives across staging, `$TMPDIR`, and `.app` parent directory; switched Unix free-space probing to `libc::statvfs`; wired live `WAKE_UPDATE_CHECK` cancel/re-arm on settings changes and `CLUSTIVO_NO_UPDATE_CHECK` gating on channel switches; added `ensure_non_option_cli_path` before `/usr/bin/open -n`.
- **FluxCD Favorites Double Icon**: Removed duplicate leading `★ ` prefix in the sidebar so only `ICON_STAR` renders.
- **Metrics, Exec, Terminal & Cache Correctness**: Improved `PodMetrics` partial-failure resilience and `exec` container-not-found diagnostics; fixed empty-sentinel `Vec::new()` blocking real terminal chunks on capacity-1 channels; released `DashMap` read guards before regex/fuzzy log filtering; fixed `SNAPSHOT_SUMMARY_CACHE`, `SANITIZER_FACET_CACHE`, and `PULSE_EVENTS_CACHE` keying; preserved legitimate `ownerReferences` edges in `attack_paths.rs`; fixed CNPG `Pooler` and OpenEverest v2 `BackupStorage` field mapping; fixed `Pods` quick-jump view selection and multi-cluster widget key collisions; tightened pre-connect error suppression to match the exact `Connecting` cluster ID.

## [0.3.4] - 2026-12-25

Hotfix and UX polish release for macOS auto-update, port-forwarding, multi-namespace live loading, table auto-scroll, and the sidebar Activity & Log footer.

### Added

- **True Server-Side Multi-Namespace Watching (`clustivo-types`, `clustivo-k8s`, `clustivo-core`, `clustivo-gui`, `clustivo-i18n`)**: Added optional `namespaces` field (JSON-backwards-compatible `#[serde(default)]`) to `CoreCommand::WatchResourceKind`. Selecting `2..=16` namespaces now spawns dedicated namespaced `watcher::watcher` streams per selected namespace with an atomic initial `is_reset` flush (never falling back to cluster-wide `Api::all`); selections `> 16` reuse the 16-concurrency fallback loop. Added scope hint, active count, Clear Filter button, and top-bar tooltip to the namespace picker popover, plus EN/VI i18n parity.
- **macOS Updater Smoke Test (`clustivo-platform`)**: Added cross-platform arg-builder tests and a `#[cfg(target_os = "macos")]` smoke test exercising real `hdiutil attach`/`detach` and `ditto` on macOS CI.

### Changed

- **Sidebar `Activity & Log` Redesign (`clustivo-gui`, `clustivo-i18n`)**: Renamed `Error Logs` navigation label to **`Activity & Log`** (`Hoạt Động & Nhật Ký`), replaced the warning-triangle icon with a custom 16×16 rounded log-sheet + live pulse waveform SVG icon, and redesigned the pinned sidebar footer as a full-width `Activity & Log` card (healthy dot / unread badge) above a grouped `AI · Updates · Settings` utility bar.

### Fixed

- **macOS Auto-Update `hdiutil attach` Failure (`clustivo-platform`)**: Removed unsupported `--` option terminators from `hdiutil attach`, `hdiutil detach` (restoring `detach <mp> -quiet [-force]` flag order), `ditto` (normal and `osascript` admin fallback), and `lsregister -f`, while rejecting empty or leading-`-` CLI paths via `ensure_non_option_cli_path`.
- **Port-Forwarding Non-Running Pods (`clustivo-gui`)**: Guarded `resolve_port_forward_target` for both `Pod` and workload targets (`Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`) so `Pending`/non-`Running` pods show a warning toast instead of dispatching a doomed `StartPortForward` RPC, and preserved `Pod` mode when falling back to Quick Create.
- **Table Sticky-Top Auto-Scroll (`clustivo-gui`)**: Switched `resources-table` scroll tracking from stale `memo::layout_with` checks inside `on_layout_tx` to live `tx.read_scroll_offset(TABLE_VIEWPORT_KEY, ...)` on `ResourceBatch` flushes — keeping `y = 0.0` when at the top, never stealing scroll after scrolling down, and automatically re-pinning when manually scrolled back to the top.

## [0.3.3] - 2026-12-25

Feature, dependency modernization, UI polish, and two-pass security/correctness audit release.

### Added

- **Dedicated `Updates & About` Tab (`clustivo-gui`, `clustivo-core`, `clustivo-i18n`)**: Promoted update management to a top-level `Updates` tab directly above `Settings` (with live badge/dot in both global and cluster-scoped sidebars), 12-hour periodic auto-check with one-shot in-app toast and optional OS desktop notification, configurable check interval, and an `About` panel.
- **Real-Time Events Stream, Copy & Embedded Ask AI (`clustivo-gui`, `clustivo-core`)**: Added **Stream / Pause stream** toggle, `Reason`/`Object`/`Count`/`Message` columns (keeping `Status` before `Age`), **Copy Event** Markdown formatter, and embedded event context delivery to both the AI Panel and `AiAgentShell` via a `0o600` CSPRNG `CLUSTIVO_AI_CONTEXT_FILE` (short pointer prompt on argv, `spawn_blocking` write).
- **Phase 1–3 Feature-Matrix Upgrades (All 9 Crates)**: Expanded Kubernetes, Helm/Argo Rollouts, analysis, platform diagnostics, GUI workspace views, and read-only MCP tooling (`19 → 28` tools including runtime security, auth health, OTLP traces, and Crossplane status).

### Changed

- **Migrated `rune` & `rune-kit` to `fe9b5cf`**: Removed the obsolete 9-crate `[patch.crates-io]` table, shrank `Cargo.lock` from `710 → 521` packages (`-189` crates, duplicates `43 → 19`), added `"OFL-1.1"` to `deny.toml` for `rune-text-fonts`, and synced `mise.toml` (`just 1.60.0`, `helm 4.3.3`) plus 11 direct Cargo dependencies (`tokio 1.55.0`, `http 1.6.0`, `bytes 1.12.2`, `lru 0.19.2`, `lzma-rust2 0.27.0`, `zip 9.10.1`, `similar 3.3.0`, `libc 0.2.192`, `notify 9.0.1`, `which 8.0.7`, `thiserror 2.0.24`, dropped unused `winsafe`).
- **Cluster Overview Layout (`clustivo-gui`)**: Moved `Cluster Events` below `CPU & Memory Utilization Trend`, `Workload Health & Sanitizer`, `Degraded Workloads Triage`, and `Correlated Incidents`.

### Fixed

- **Embedded Terminal & Pod Exec Bugs**: Fixed all-red terminal background (`NamedColor as u8` truncating `Background=257` to `Indexed(1)` red; preserved `VtCellFlags::DIM` for `NamedColor::Dim*`, removed grid cell gap), properly classified pod `exec` `container not found (500)` with available containers list (including `"is not valid for pod"`), stopped `OpenTerminalForPod` reading the wrong pod's `raw_json`, and eliminated repeated inactive `ai:omp:...` terminal error spam.
- **Two-Pass Independent Code Review Fixes (13 `HIGH` + Verified `MEDIUM`s)**:
  - **Security & Redaction**: Blocked cluster-wide list/watch bypasses in `K8sReadOnlyProxy` when `allowed_namespaces` is set; removed bare AI CLI fallback that dropped mandatory RO/sandbox flags; enforced namespace/cluster/cluster-scoped policies in MCP `get_runtime_security`, `get_auth_health`, and `get_otlp_traces`; used `O_NOFOLLOW` + first-line discard after mid-file seek in `read_trampoline_log_tail`; fixed `InvolvedObject` lookup and full-Markdown redaction in `format_event_context_markdown`; redacted termination/eviction messages in `PodTriageCard`; redacted upstream `502` messages and stripped CR/LF in `Content-Type` in `k8s_ro_proxy`; used CSPRNG filenames and empty-dir cleanup in `EphemeralAiContextGuard`; stopped shadowing POSIX `$UID` in plugins; gated update OS desktop notifications on `config.desktop_notifications.enabled`; switched GUI storage/error-summary reads to `LocalStore::open_read_only`.
  - **Analysis, K8s & Runtime**: Fixed UTF-8 byte-slice panic & prefix collision in `vcluster_lineage`, multi-container `initContainers`+`containers` seccomp & PSS `Restricted` checks in `compliance`, RFC 6125 wildcard & case-sensitivity bugs in `tls` (+ exact RSA bits and `ecdsa-with-SHA1`), nested YAML block diff tagging in `snapshot_diff`, `O(1)` topology graph reuse & namespace-scoped change timelines in `incidents`, CoreDNS `Warning` severities & `kube-dns` matching, `Stale`/rate-limit ESO classification, `template_lint` pod-label fallback, `otlp_receiver` eviction counters, `wasm_registry` LRU eviction, `cloud_wizards` `(region, name)` keys & EKS JSON shape, `updater` bounded `df -kP`, `portforward` error recovery & idle rate decay, `metrics` virtual CNI filtering, `control_plane` image tag/`@sha256:` parsing, `argo_rollouts` boolean `status.abort`, and `KubeletNodeStats` percentage clamping.
  - **GUI & Tests**: Exposed `Updates` button (+ live badge/dot) inside the cluster-scoped sidebar footer, drained `PendingOsIo` on background daemon flushes, preserved `is_reset: true` events and live `Timeline` entries across cluster switches when `events_stream_paused` is enabled, deduplicated empty-`uid` copy keys, grouped Pulse alert/runbook chips, gated the healthy trampoline log card, rendered Node Network errors as warning pills, and eliminated the `notify` watch-registration race in `concurrency_regressions`.

## [0.3.2] - 2026-12-25

Patch release fixing the macOS self-update **Restart** bug where clicking Restart exited the app without relaunching or applying the staged update.

### Fixed

- **macOS Privileged `.app` Swap & Rollback (`clustivo-platform`)**: Mapped `std::io::ErrorKind::PermissionDenied` to `ErrorKind::Forbidden` in `swap_app_bundle_with` (`create_dir(&staged)` + renames), `rollback_app_bundle_directory`, and `ditto_copy` so `osascript` privileged swap/rollback actually runs on non-writable `/Applications` bundles instead of aborting as `ErrorKind::Internal`.
- **Trampoline Diagnostics, Detach & Recovery (`clustivo-platform`, `clustivo-gui`)**:
  - Redirected detached trampoline `stderr` and tracing to a `0o600` rotated `<state_dir>/update-trampoline.log` file, added a 25 ms immediate-exit grace check, and skipped the unnecessary 2 s macOS zsh `PATH` probe for `--apply-staged-update`.
  - Added `libc::setsid()` detachment on Unix so LaunchServices teardown cannot SIGHUP the trampoline.
  - Persisted `RollbackState::RolledBack` + `failure_reason` and relaunched the previous app on pre-relaunch failure or watchdog rollback; surfaced `PendingSwap` + `failure_reason` on manual reopen; logged and exited `1` on `--post-update-handoff` single-instance lock timeout.
  - Stripped `com.apple.quarantine` (best-effort) on staged copies/`.app` bundles and preserved `bundle.file_name()` instead of hardcoding `Clustivo.app`.
- **Staged Update Validation & PID Safety (`clustivo-core`)**: Removed silent fallback to executing the trampoline from inside the `.app` bundle being replaced; added `UpdateEngine::validate_staged_update()` executed **before** stopping the daemon; atomically refreshed `manifest.parent_pid`, `updated_at_ms`, and cleared stale `failure_reason` before spawning the trampoline.

## [0.3.1] - 2026-12-24

Major performance, stability, security, and UI polish release fixing the `v0.3.0` cluster-connect regression, hardening the embedded `alacritty_terminal` / ephemeral `0600` kubeconfig flow, and refreshing core workspace views.

### Fixed

- **Cluster Connection Regression (`v0.3.0`)**: Fixed `enqueue_cluster_hydration_cmds()` inserting `LoadFavorites` (`WorkspaceState`) inside the `ClusterConnect` sequence, which split `dispatch_live()` into two `ReplacePrevious` spawns and cancelled `ConnectCluster` before it ran (`Connected Clusters: 0`). Added `batch_commands_by_slot()` to merge non-adjacent matching non-`AlwaysRun` slots and regression tests covering Catalog selection, reconnect-after-disconnect, and `OpenClusterView`.
- **Transient Transport & Error Log Noise**: Retried transient watch stream drops (`SendRequest`, resets, EOFs) silently with backoff before reporting while keeping initial-load timeouts visible; added a single transient retry for aggregated discovery; suppressed benign `cluster ... is not connected` navigation races and K8s `404 NotFound` persistence while always recording explicit `ConnectCluster`/`ReauthCluster` failures; mapped 13 cluster-scoped commands to `clustivo_k8s`; downgraded expected daemon IPC client disconnects (`BrokenPipe`/`ECONNRESET`) to `debug!`.
- **Embedded Terminal & Ephemeral `0600` Kubeconfig Security**:
  - `AiAgentShell` and `SendAiPrompt` fail closed when `use_ro_proxy` is enabled and proxy startup fails (never leaking host `$KUBECONFIG`); `LocalContextShell` injects `CLUSTIVO_READ_ONLY=1` with warning logs on read-only/protected clusters.
  - Removed silent fallback to unscoped `~/.kube/config` in `build_scoped_ephemeral_kubeconfig()`.
  - Moved ephemeral kubeconfigs into a private `0700` dir with 128-bit CSPRNG filenames and added `sweep_stale_ephemeral_kubeconfigs()`; escaped C0/Unicode line separators in `yaml_quote`; added `PROXY` redaction and percent-encoded proxy credentials.
  - Preserved `tls-server-name`, `proxy-url`, `impersonate*`, `auth-provider`, `exec.dropEnv`, and `exec.installHint`, plus merged `KUBECONFIG` path resolution.
  - Fixed Windows case-insensitive env deduplication, explicit `KUBECONFIG` removal when unscoped, serialized `close()` cleanup, iterative nested bracketed-paste stripping, raw IME/Vietnamese text commits, `F1`–`F12`/`Insert`/modified arrow keys, `mod+shift+t`/`mod+shift+f`/`mod+p` raw-TTY exemptions, `\r` command / `\x0c` clear, per-tab `cluster_id`/`namespace`/`closed_reason`, wide/spacer/italic rendering, and cursor alignment.
- **Cross-Review Reliability & Caching**: Fixed `BoundedEventQueue::pop()` lost-wakeup deadlock and preserved critical/reset events under burst; added critical-event buffering and drop warnings in the standalone observer; replaced chunked keep-alive framing with an incremental RFC 9112 parser, idempotent-only socket retry, and 60s idle TTL in `http_local.rs`; kept HPACK `dyn_table` in sync on `REFUSED_STREAM`; evicted stalest metrics series; replaced `failed_reqs.clear()` with FIFO eviction; reported `sweep_all_resources` truncation and `collect_body_bounded` overflow errors; kept cross-namespace routing/ownership in `compute_blast_radius`; restored `O(1)` `has_critical_cve`; skipped caching truncated `xray` health; keyed GUI `LOG_MATCH_CACHE`, `OWNER_INDEX_CACHE`, and `YAML_RENDER_CACHE` on monotonic revisions and `raw_json` hashes; routed `yaml_diff` updates through `invalidate_yaml_diff_cache()`.

### Changed

- **Performance & Memory Across All 9 Crates**:
  - Compacted `CoreCommand` (`1,256 B → 328 B`), `CoreEvent` (`680 B → 208 B`), `VtCell` (`20 B → 16 B` with `WIDE_CHAR`/`WIDE_CHAR_SPACER` bits), and `LogSpan` (`32 B → 16 B`); flattened `VtGridSnapshot`; deduplicated `LogLine.raw_text` with `Arc<str>` pod/container; moved `ClusterSnapshot.resources_by_kind`, `ResourceRecord.summary_json`, and `RbacBindingEntry.rules` to `Arc` CoW.
  - Enabled `lto = "thin"` and `codegen-units = 1` in `[profile.release]`, restricted `image` features to `["png"]`, enabled `serde/rc`, capped Tokio workers (`2..=6`), and replaced `https://` `curl` subprocesses with pooled `ureq::Agent` requests.
  - Upgraded `clustivo-i18n` lookup to `O(1)` (`OnceLock<HashMap>`), eliminated redundant JSON/ANSI parsing and per-line locks across the log pipeline, gated unused `reflector::Store<DynamicObject>` to test builds, added Prometheus discovery TTL cache, SQLite composite index + pushed `WHERE` predicates, `Semaphore(128)` + 64 KiB port-forward buffers, macOS login-shell `PATH` cache, and `wasmi::Module` cache.
  - Added dirty-checked tray updates, debounced per-session `TerminalResize`, revision-cached `filtered_resources()` / `palette_items()` / `owner_index` / `LOG_MATCH_CACHE` / `SNAPSHOT_DIFF_CACHE` / `DRIFT_DIFF_CACHE` / `FLUX_DAG_LAYOUT_CACHE`, collapsed default RBAC/timeline diffs, and render caps across heavy views.
- **UI & UX Refinements**:
  - Moved the `Status` column immediately before `Age` across Pods, Deployments, and all other resource tables.
  - Added one-click built-in `alacritty_terminal` launch (`>_ Terminal` in Top bar, hotbar menu, `Ctrl/Cmd+Shift+T`).
  - Redesigned the Top bar, 2-tier Resource Filter bar, Bottom bar, Bottom Dock shell & **Audit** tab, **Logs** dock, **Port Forward** dock, **Auto Scaling Dashboard**, and **Error Logs** view (clickable KPI strip, 2-tier filter toolbar, source counts, smart empty states, lazy redacted copy, and upgraded detail modal).

## [0.3.0]

Major feature, architecture, brand, and UX release combining Wave 1 UI/updater/diagnostics hardening with Wave 2 platform capabilities — maintaining 100% local-first, zero-telemetry, `SafetyGuard`-enforced execution and zero new external crates.

### Added

- **Brand Identity & Resource Table Power UX (`clustivo-gui`, `assets/`)**:
  - **Logo B Cluster Triad** icon across `assets/clustivo.svg`, PNGs, macOS `.icns`, Windows `.ico`, and sidebar/shell branding.
  - **Pods Lens-Style Columns & Sticky-Top Scroll**: `Containers` visual status dot squares (Running/Failed/Init/Pending), clickable `Controlled By` owner chips, and non-disruptive `Stick Top ●` / `↑ Top` live-update scroll tracking.
  - **Generic Multi-Select & Bulk Operations**: Header indeterminate/row checkboxes across resource tables with `SafetyGuard`-gated bulk **Delete** and **Rollout Restart** (blocked under Read-Only/RBAC, typed cluster-name confirmation modal on Production, re-validated per command).
- **3-Phase Lens-Style AI Agent Integration (`clustivo-analysis`, `clustivo-core`, `clustivo-k8s`, `clustivo-terminal`, `clustivo-gui`)**:
  - **Read-Only Loopback K8s Proxy (`k8s_ro_proxy`)**: Scoped `127.0.0.1` read-only Kubernetes API proxy with Secret redaction and synthetic kubeconfig isolation for external AI agents.
  - **19-Tool MCP Server + `--mcp-stdio`**: Expanded local MCP server with 19 read-only Kubernetes/GitOps/diagnostics tools and native stdio transport (`clustivo --mcp-stdio`) alongside HTTP loopback Bearer auth.
  - **ACP/RPC Streaming & Contextual Ask AI**: Streaming Agent Client Protocol (`ai_acp_stream`) plus 1-click **Ask AI** actions in Resource Table, Pod Logs, Error Logs, and embedded Terminal.
- **Flux Operator Web UI Upgrade (`FL-01`–`FL-08`, `clustivo-analysis`, `clustivo-helm`, `clustivo-core`, `clustivo-gui`)**:
  - Flux Controllers health strip, `★ Favorites` watchlist (SQLite-persisted & surfaced in Command Palette), `ResourceSets`, `Image Automation`, Sources `Artifact Size`/Digest/Kind filters, `DRIFT` banner + `parse_flux_inventory` live Managed Inventory actions, `Resume` reconcile, and `SafetyGuard`-gated `FluxPullSource`.
  - Interactive 4-tier **`ZoomPan` Flux Lineage DAG** (`Sources → Reconcilers → Workloads → Pods`) with dashed `dependsOn` edges and failure propagation, plus **`gitops_trace`** powering the **GitOps Provenance Breadcrumb** inside the Resource Inspector.
- **Crossplane Composition DAG (`:crossplane`) & Pre-Flight What-If Impact Card (`:what-if`)**:
  - Auto-detected **Crossplane** view visualizing `Claim → XR → Composition → Pipeline Functions → Managed Resource` DAGs (`ZoomPan` canvas, Pipelines & Packages, XRDs & Compositions) and `SafetyGuard`-gated annotation mutations (`MutationAction::CrossplaneMutate`).
  - **Pre-Flight What-If Simulator** evaluating 6 impact dimensions before any Apply, Scale, or Delete mutation hits the cluster, with affected downstream resources and actionable mitigation tips.
- **Observability & Networking Suite (`:traces`, `:dns-probe`, `:auth-health`)**:
  - **Local OTLP Traces & Waterfall (`:traces`)**: Opt-in loopback-only (`127.0.0.1`) OTLP gRPC (`:4317`) + HTTP/JSON (`:4318`) receiver — **OFF by default (zero listening sockets)** — with bounded ring buffer, latency waterfall, error filtering, and JSON export.
  - **DNS & Connectivity Prober (`:dns-probe`)**: 100% read-only CoreDNS health, `Service → Endpoints → NetworkPolicy → Pod` readiness matrix, and `ndots` audit, plus an opt-in ephemeral debug-pod active probe strictly gated behind `MutationAction::ActiveDnsDebugProbe`.
  - **Offline Kubeconfig Auth Health (`:auth-health`)**: Strictly offline, read-only X.509 certificate expiry countdowns, exec credential binary `PATH` verification, and TLS hygiene audit (never mutates kubeconfigs or executes binaries).
- **Node Disk Usage (`used / total`) (`clustivo-types`, `clustivo-k8s`, `clustivo-core`, `clustivo-gui`)**:
  - Displays Node root-filesystem disk usage (`used / total` + color-coded bar) in the Node table and Node Inspector via kubelet `stats/summary` with graceful `403` / `ephemeral-storage` capacity fallback.
- **Core Architecture & UX Upgrades (`U-12`, `U-01`, `U-10`)**:
  - **`U-12` State Hygiene**: Eliminated view-local static globals in favor of typed per-instance `LocalViewStates` on `GuiState`.
  - **`U-01` Cross-View Correlation Mesh**: Connected 8 previously dead-end views (`Compliance`, `Federation`, `GitOps PR`, `Images`, `PVC Disk`, `RBAC`, `Runtime Security`, `Timeline`, `Upgrade`, etc.) into live resource navigation and inspector correlation.
  - **`U-10` Parameterized `:command` Parser & Unified Palette**: Added full parameterized k9s commands (`:po [ns|-A|/regex|-l k=v]`, `:logs`, `:exec`, `:pf`, `:scale` via `SafetyGuard`, `:diff`, `:prom`, `:find`, `:ns`, `:ctx`), scope prefixes (`>`, `@`, `#`, `!`), contextual syntax hints, and MRU/command history ring buffers.
- **Wave 1 UI & Platform Upgrades (integrated from `feat/swarm-ui-and-fixes`)**:
  - Unified Ecosystem Add-ons sidebar group with official monochrome icons and explicit sidebar-collapse precedence over auto-expand.
  - Redesigned Pod & generic Resource Detail Inspector UI with Healthy-first condition ordering, UTF-8-safe truncation, and `SafetyGuard` disabled states.
  - Hardened auto-updater retry, cryptographic verification, rollback, and active-session UX.

### Fixed

- **Cluster Overview & Diagnostics (Wave 1)**: Improved Cluster Overview ring gauges, full-line Limits bars, and event burst histogram; fixed AI opt-in flow, unconnected unwatch spam, error chains, and navigation breadcrumbs.
- **PR #6 Polish & Pluralization**: Refined shell/updater/pulse polish fixes and singular/plural span formatting in `:traces`.

## [0.2.0](https://github.com/era-oss/clustivo/releases/tag/v0.2.0) - 2026-12-23

Major desktop expansion delivering `F-21` / `F-22` features, UX Phase 2 upgrades across Cluster Catalog, Cluster Overview, Argo CD / Flux CD Dashboards, Inspector Actions, Logs, and live table workflows, plus Tier-2 KWOK E2E support and live runtime fixes — with zero new external crates.

### Added

- **Container Image & Helm Chart Inventory (`ActiveView::Images`, `F-21.1`)**: 100% offline inventory (mutable tags, missing digests, cross-namespace tag skew, Helm chart correlation) plus opt-in SSRF-hardened online OCI freshness checks.
- **Compliance Scorecard (`ActiveView::Compliance`, `F-21.2`) & Safe Auto-Fix (`F-22.2`)**: Offline `NSA-CISA`, `CIS K8s API`, and `MITRE ATT&CK` scorecards (12 controls each, OASIS SARIF 2.1.0 export) with diff-gated `"Preview Fix Diff"` strategic-merge patches in both Compliance and Sanitizer.
- **Stranded Capacity (`F-21.3`), AI/LLM Workloads & Idle GPUs (`F-22.1`), `vCluster` Lineage (`F-22.3`)**: Blocking PDBs, `safe-to-evict: false` / `do-not-disrupt`, local-storage pins, Pending-Pod fit diagnostics, `InferencePool` / `LeaderWorkerSet` / `KubeRay` + idle-GPU waste attribution, and host↔virtual `vCluster` lineage.
- **Expanded Operators (`OperatorKind` 8 → 14, `F-21.4`, `F-22.1`)**: `Velero`, `Flagger`, `SealedSecrets`, `InferenceExtension`, `LeaderWorkerSet`, `KubeRay`, plus `SafetyGuard`-gated `VeleroTriggerBackup` and `FlaggerCanaryAction`.
- **Custom Columns & Restricted-RBAC CRDs (`F-21.5`)**: `views.toml` custom JSONPath columns, `Wide` mode toggle, and manual `pinned_gvks`.
- **Container Files & GitOps Export (`F-21.6`)**: `tail -F`, bounded `.tar` download, `SafetyGuard`-gated upload, and symlink-safe `kubectl-slice` GitOps directory export.
- **Themes, SNI, Notifications, Multi-Window & Multi-NS Logs (`F-21.8`, `F-22.4`, `F-02.6`, `F-07.1`)**: Community `themes/*.toml`, custom accent swatch, opt-in `SystemMaterial::Sidebar` vibrancy, kubeconfig `tls-server-name` SNI preservation, opt-in OS desktop notifications with quiet hours, secondary OS window tear-out (`rune::open_window`), and multi-namespace/multi-cluster log fan-out.
- **Cluster Catalog Redesign, GPU Charts & Pod Actions UX**: KPI filter strip, `Clusters | Projects | Workspaces`, `Grid | Table`, folder counts, inline quick-edit, **double-click to open cluster**; GPU Concentric Donut + 5-bar comparison charts on Cluster Overview (`CPU`/`Memory`/`Pods`) and Donut + stacked bars on Argo CD / Flux CD Dashboards; 5-group Pod `Actions` tab; `Logs` container filter, `Clear`, and multi-namespace scope chips.
- **Tier-2 KWOK E2E (`mise run test:kwok`)**: Pinned `github:kubernetes-sigs/kwok@0.8.0` and `scripts/kwok_smoke.sh` (plus `mise run test:k3d` and live `v0.1.3`/`v0.2.0` smoke test).

### Fixed

- **Daemon IPC `BrokenPipe` Noise**: Downgraded normal client disconnects (`BrokenPipe | ConnectionReset | ConnectionAborted | UnexpectedEof`) in `daemon/server.rs` from `WARN` to `debug!`.
- **Premature `"cluster is not connected"` Hydration Race**: Always route `needs_hydration` through the `<1ms` warm-daemon `ConnectCluster` fast-path and sync `Disconnected` state on backend `is not connected` errors.
- **`InspectOperators` Cold Live Fetch**: Hydrate installed operator CRs (`KEDA`, `Karpenter`, `ESO`, `Velero`, `Flagger`, `AI/LLM`) directly when not yet watched.
- **Pods Status Clarity & Live Updates**: Distinct sky-cyan color for `ContainerCreating`/`PodInitializing`/`Init:` vs amber `Pending`, plus `Live: Newest` toggle on `Pods`/`Deployments` without stealing scroll position.
- **Security Hardening**: Fixed IPv6/IPv4-mapped SSRF parsing in `is_safe_public_oci_host`, added Secret/ESO redaction defense-in-depth inside `ExportSlicedGitOpsDirectory` and `GenerateAutoFixPatch`, and normalized notification whitespace.

## [0.1.3](https://github.com/era-oss/clustivo/releases/tag/v0.1.3) - 2026-12-23

Lens 2026 Sprints 2–3 release adding five dedicated cluster-scoped views and dashboards — 100% free, native, zero-agent, and local-first — with automatic per-cluster CRD/GPU detection, strict `SafetyGuard` gating, and zero new external crates.

### Added

- **Free Local-First Auto Scaling Dashboard (`ActiveView::AutoScaling`)**: Operator status bar (`KEDA`, `Karpenter`, `VPA`, `Cluster Autoscaler`), 5 KPI cards (`Scaled Objects`, `HPAs`, `Pending Pods`, `Node Pools`, `Node Claims`), Karpenter `AtLimit`/`Drifted`/spot/expiring diagnostics with virtual Node Pool fallback, prioritized `Needs Attention` queue with `SafetyGuard`-gated KEDA Pause/Resume, and scaling event activity feed.
- **Auto-Detected Device Resources Module (`ActiveView::DeviceResources`)**: 5 sub-tabs (`Overview`, `Resource Claims`, `Claim Templates`, `Device Classes`, `Resource Slices`), DRA `ResourceSlice`↔`ResourceClaim` allocation join, `reservedFor` Pod links, pending/orphaned claim tracking, and unified multi-vendor GPU extended-resource Node matrix (`nvidia.com/gpu`, `amd.com/gpu`, `intel.com/gpu`, `habana.ai/gaudi`, `aws.amazon.com/neuron`, `google.com/tpu`, `nvidia.com/mig-*`).
- **Auto-Detected Dedicated Argo CD Module (+ Rollouts & Settings) (`ActiveView::ArgoCd`)**: 6 sub-tabs (`Dashboard`, `Applications`, `Application Sets`, `Projects`, `Rollouts`, `Settings`), Canary step pipeline visualizer & Blue-Green card with `Promote Step`/`Promote Full`/`Abort`/`Retry`/`Restart` (`ClusterPool::merge_patch_status`), `AnalysisRun`/`Experiment` tracking, multi-source `Application` support, and strictly redacted read-only K8s Secrets/ConfigMaps Settings snapshot. Strictly excludes Argo Workflows from triggering `Argo CD`.
- **Auto-Detected Dedicated Flux CD Module (`ActiveView::FluxCd`)**: Multi-version discovery (`v1`/`v1beta2`/`v2`/`v2beta2`/`v2beta1`/`v1beta3`), 5 sub-tabs (`Dashboard`, `Helm Releases`, `Kustomizations`, `Notifications`, `Sources`), interactive `Source → Reconciler` lineage graph, cross-namespace `Force-Sync`, and 1-click jump to decoded Helm v3 releases.
- **Auto-Detected Dedicated External Secrets Module (`ActiveView::ExternalSecrets`)**: Multi-version support (`v1`/`v1beta1`/`v1alpha1`) plus dynamic `generators.external-secrets.io/*` discovery, 6 sub-tabs (`Dashboard`, `External Secrets`, `Secret Stores`, `Cluster External Secrets`, `Push Secrets`, `Generators`), store-to-consumer cross-references, RFC 7396 `force-sync` merge patch (replacing SSA `ApplyYaml`), and redacted target Secret / `Fake` generator / `Webhook` header protection.

### Changed

- **SafetyGuard High-Risk Gates (`clustivo-core`)**: Added `MutationAction::ArgoRolloutHighRisk` (typed Production confirmation for `PromoteFull`, `Abort`, and `TerminateOperation`) and `MutationAction::ExternalSecretForceSync` (audited, Read-Only locked).
- **Conditional Ecosystem Sidebar (`clustivo-gui`)**: `ActiveView::ALL` expanded from `31` to `36`; `Device Resources`, `Argo CD`, `Flux CD`, and `External Secrets` sections appear strictly when matching CRDs/accelerators exist on the active cluster. Replaced hardcoded `"DRA & Accelerators"` label with localized `nav.device_resources` (EN/VI 100% parity).

## [0.1.2](https://github.com/era-oss/clustivo/releases/tag/v0.1.2) - 2026-12-22

First published release carrying the complete `v0.1.1` wave (GitHub Release `v0.1.1` was superseded after an `aarch64-apple-darwin` runner cancellation and a Windows loopback HTTP `413` fix).

### Added

- **Minisign Setup Docs (`docs/release-signing.md`, `docs/release-signing.vi.md`)**: Complete English and Vietnamese step-by-step guides for generating Minisign Ed25519 keys, configuring GitHub Secrets/Variables via `gh` CLI or Web UI, and verifying releases.

### Fixed

- **Windows Falco Webhook `413 Payload Too Large` Reliability (`clustivo-core`)**: Half-close HTTP responses with TCP FIN (`stream.shutdown()`) and perform a bounded read-half drain (`512 KiB`, `150ms`) on early `413`/`400` exits so Windows Winsock delivers the HTTP status instead of emitting TCP RST while unread chunked payload bytes remain buffered; split client read/write concurrently in `bug_p5_23_p5_25_falco_webhook_chunked_and_standalone_observer`.

## [0.1.1](https://github.com/era-oss/clustivo/releases/tag/v0.1.1) - 2026-12-22

Major UX polish, macOS live-usage fixes, Minisign release-signing parity, and comprehensive Critical/High bug fixes across all 144 features from the post-`v0.1.0` 5-part re-audit.

### Added

- **Sidebar Redesign (Phase 1 + Phase 2) & Global vs Per-Cluster Navigation (`clustivo-gui`, `clustivo-i18n`)**:
  - Dedicated `All Clusters` Global Hub button at the top of the Hotbar; clicking any cluster tile from Global views (`Cluster Catalog`, `Fleet`, `Federation`, `Local Clusters`, `Team Sync`, `Settings`, `Error Logs`) immediately switches into Cluster Scope at **Cluster Overview** (`Pulse`) or the cluster's last view.
  - Native `rune_kit::shell::Sidebar` with 31 custom `16x16` monochrome SVG icons, `3px` accent indicator, unified quick filter (Views + Core Kinds + CRDs), Star-to-Pin Favorites persisted in SQLite workspace state v3, Core K8s accordion with `More (N)` progressive disclosure, collapsed-by-default CRDs with live search auto-expansion, 5 collapsible Intelligence Domains with semantic health dots, single-line `Ops`/`Dev` Persona footer, and `52px` SVG Domain Icon Rail.
- **Lens-Style Cluster Overview (`clustivo-gui`)**:
  - 3 responsive allocation cards for **CPU** and **Memory** (5-metric `Usage / Requests / Limits / Allocatable / Capacity` breakdown with clean metrics-less fallback) and **Pods vs Allocatable Capacity**, plus an interactive click-to-inspect **Cluster Events** feed (`Warnings & Errors` / `All Events`).
- **Smart Inspector Drawer Declutter & Wide Modal (`clustivo-gui`)**:
  - Sticky 2-row header with `<=4` kind-contextual primary actions and 1-click **Expand to Wide Modal (`⤢`)** 2-column layout; dead-end tabs removed (`Data` only on `Secret`, `Files` only on `Pod`/`PVC`, `Manifest | Form | Diff | Blame` sub-modes); flat `DescriptionList` metadata, single-row `Conditions` pills, expandable Pod `Containers` rows, inline `PolicyReport` violation badges, and calm collapsed-by-default secondary sections.
- **Resizable Bottom Dock & Pop-Out Pod Logs Modal (`clustivo-gui`)**:
  - Native `SplitPane::vertical` drag-to-resize handle (`160px..=82%` height, double-click reset, `S / M / L / Max` presets, persisted height/maximized state) and a clean 2-row Logs toolbar (Container selector, `Init Containers`, collapsible `Exclude`, `Clear`) with zero-reconnect **Pop-Out Logs Modal** (`logs-modal`, `Esc` docks back).
- **Minisign Ed25519 Release-Signing Parity (`clustivo-platform`, `.github/workflows/release.yml`)**:
  - Dynamic checksum manifest filenames, release-tag binding (`verify_checksum_manifest_minisig_with_tag`), dual-key rotation (`EXTRA_RELEASE_MINISIGN_PUBKEYS`), `^RW...` format validation, source-fallback pubkey extraction, and `docs/release-signing.md`.

### Fixed

- **Pod & Node CPU/Memory Hydration & Periodic Polling (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`)**:
  - Hydrated `CoreEvent::MetricsUpdated` directly onto cached `Pod`/`Node` `ResourceRecord`s and preserved values across live `ResourceBatch` watch updates; added 20s periodic `PollMetrics` (`namespace: None`).
  - Parsed `metrics.k8s.io/v1beta1` via full `clustivo_types::Quantity`, fell back gracefully on `403`/`404`/`503`, and upgraded Prometheus fallback to Freelens-compatible queries (`container!="",container!="POD"`, `sum by (namespace, pod)` / `sum by (node)`, `/api/v1/query` + `normalize_prometheus_usage_series`).
- **Warm Daemon Snapshot Replay on macOS Reopen (`clustivo-core`, `clustivo-gui`)**:
  - `ConnectCluster` reuses warm `Connected` daemon sessions without tearing down TLS/SSH/discovery caches and replays namespaces, kinds, control plane, cached resources, hydrated metrics, and active port-forwards immediately; `WatchResourceKind` emits warm cache first; skipped redundant `/bin/zsh -lc` probe when `CLUSTIVO_DAEMON_CHILD=1`; separated daemon logging to `clustivo-daemon.log`; eliminated 2s `StartPortForward` RPC drain stall; raised `connect_timeout` to `6s`; added `Daemon (PID N)` / `Standalone` status bar indicator.
- **Port-Forward End-to-End Reliability (`clustivo-k8s`, `clustivo-core`, `clustivo-gui`)**:
  - Auto-detected real TCP ports from `Service`/`Pod` specs (port `0` cluster fallback) and resolved `Deployment`/`StatefulSet`/`DaemonSet`/`ReplicaSet` to matching Service or Ready Pod; surfaced kubelet dial errors via `pf.take_error(remote_port)`; made `http://127.0.0.1:<port>` primary for `Open in Browser`; added `Remove` (`×`) & `Clear Stopped` controls, SQLite preset deletion, disabled invalid actions on Stopped/Error rows, and idempotent `StopPortForward`.
- **macOS UI, Icons & Diagnostics (`clustivo-gui`, `clustivo-platform`, `clustivo-core`)**:
  - Fixed empty `Keyboard Shortcuts` (and 4 other centered scrollable modals collapsed to 0px by Taffy); disambiguated Hotbar cluster badges (`CI`/`NPR`/`PRD`/`DEV`) with distinct color bars and hover tooltips.
  - Shipped full-bleed edge-to-edge `0..1024` `assets/clustivo.svg` and pre-built `clustivo.icns`/`clustivo.ico`/PNGs (removing `qlmanage` inset padding).
  - Resolved all 6 live macOS diagnostic report bugs (Prometheus discovery scoring, pruned Helm `rev - 1` fallback, unconnected-cluster command gating, double-`>` redaction idempotency, macOS `pbcopy` UTF-8 locale + ASCII ` > ` / ` - ` formatting, and `kube_client` 503/404/`eof in poll`/`TLS close_notify` WARN suppression).
- **Post-`v0.1.0` 144-Feature Re-Audit Critical & High Fixes (all crates)**:
  - Binary-safe Secret reveal/edit (`raw_base64`, `binary_keys`, diff-only patch), Break-Glass confirm + Prod alias handling, `aliases.toml` & `promql.toml` persistence, ephemeral Bearer token copy for MCP/Web/Falco, Falco chunked webhook + standalone push observer, GitOps PR `git push --set-upstream` + Forge/BaseBranch preview, Capacity 2x savings fix + OpenCost GPU/Net/Eff chips, Hubble newest-first flows + directed Topology Blast Radius, AI/Orphans/`vcluster` Prod confirmation guardrails, offline Template Preview + unified live drift diff, SBOM-only Trivy scan, proxy support in updater/HTTP, and WASM `DataCount` section rank fix.

## [0.1.0](https://github.com/era-oss/clustivo/releases/tag/v0.1.0) - 2026-12-20

Initial public release of **Clustivo**, a local-first, zero-telemetry native Kubernetes Desktop IDE built in Rust with Rune GPU rendering for Linux, macOS, and Windows (licensed under `GPL-3.0-only`).

### Added

- **Multi-Cluster & Local-First Connectivity (`clustivo-k8s`, `clustivo-platform`)**:
  - Read-only combined kubeconfig discovery scanning **both** the entire `~/.kube/` directory (`~/.kube/config` + all sibling kubeconfig files) **and** `$KUBECONFIG` (OS-aware `:` / `;` splitting, canonical-path deduplicated) plus user-added folders, live `notify` watching, cluster catalog folders/tags, pinned Hotbar, Application Projects, Saved Multi-Cluster Workspaces, Cross-Cluster Global Search (`:find`), and local-dev cluster detection (`k3d`, `kind`, `minikube`, `vcluster`, `OrbStack`, `Rancher Desktop`, `Docker Desktop`, `MicroK8s`, `Colima`).
  - Fault-isolated multi-cluster connection pool, per-cluster QPS/burst rate limiting, reusable HTTP/SOCKS5/SOCKS5h proxy and SSH bastion/Coder tunnel profiles, guided AWS EKS / Azure AKS / GCP GKE import wizards, and interactive exec-plugin / SSO device-code re-authentication.
  - Per-cluster & global Read-Only locks (`SafetyGuard`) with automatic Production detection, Time-Boxed Break-Glass Production Unlock (`5m`/`15m`/`30m`, typed cluster confirmation, countdown pill, auto-relock, dual SQLite audit, never bypassing `global_read_only`), typed resource-name confirmation gates, Secret redaction, and local SQLite WAL write-audit trail.
- **High-Throughput Resource Explorer, Editor & K8s 1.33–1.35 Diagnostics (`clustivo-gui`, `clustivo-analysis`, `clustivo-core`)**:
  - Virtualized multi-cluster & multi-namespace resource tables with column-aware Property Filter DSL (`image:`, `label.*`, `annotation.*`), hidden-match chips, Error Zoom, custom promoted label/annotation columns, `:all` exhaustive cluster sweep, and ad-hoc RFC 9535 JSONPath queries with formula-safe RFC 4180 CSV/JSON export.
  - Contextual slide-out Inspector Drawer (minimizable to bottom dock) with live YAML editor, `managedFields` Blame gutter (`:blame`) with SSA conflict detection, `managedFields` stripping, clean GitOps `Neat` YAML export, diff-on-save, 3-way 409 conflict merge, Server-Side Apply, live dry-run diff, live `/openapi/v3` field documentation, 36 cluster-aware YAML templates (`+ New Manifest` launcher), bidirectional Form ↔ YAML editing, and local Git/Kustomize/Helm drift diff.
  - First-class workload lifecycle actions: Kubernetes 1.33–1.35 In-Place Pod Vertical Resizing (`PATCH /pods/{name}/resize` with mandatory `--dry-run=server` preview, `resizePolicy` impact analysis, and native Sidecar badges), `VolumeAttributesClass` & `ServiceCIDR`, scale, rollout restart/rollback, pod delete, cordon/drain/uncordon, safe PVC resize, container file browser, inline Secret reveal/edit, dynamic CRD browser with `additionalPrinterColumns`, Admission Webhooks & `ValidatingAdmissionPolicy`/`MutatingAdmissionPolicy` inspector, and 8 auto-activated Ecosystem Operator micro-views.
- **Application Error Logs, Cross-Platform User-Space Daemon & Global P0 Tools (`F-18`–`F-20`)**:
  - **Application Error Logs & Diagnostics (`F-18`)**: Secret-scrubbed rotating `clustivo.log` (`ScrubbingLogWriter`), SQLite v3 `app_error_logs` burst-collapsing log store, panic hook capture, dedicated Error Logs view with Detail Modal & unread badge, and redacted Markdown/JSON diagnostic bundle export.
  - **Cross-Platform User-Space Daemon (`F-19`)**: Persistent background daemon (`clustivo --daemon`, `daemon status|stop|restart`, `--no-daemon`) over Unix `0o700` domain sockets (`peer_cred`) and Windows SDDL-hardened Named Pipes with 16 MiB bounded NDJSON IPC, Always Keep-Alive default keeping clusters warm and Port-Forwards alive across GUI close/reopen, retained `DaemonTopicSet(u16)` Pub/Sub push bus, and automatic pre-swap self-update teardown.
  - **25-Kind Orphan Sweeper (`:kor`/`:orphans`, `F-20.2`)**: Partial-snapshot-safe orphan detection with mandatory local `0o600` YAML backup export BEFORE deletion and Production confirmation gates.
  - **Universal Policy Reports Hub (`:policies`, `F-20.3`) & Agentless Attack Path Graph (`:attackpaths`, `F-20.4`)**: Unified `wgpolicyk8s.io/v1beta1` & `v1alpha2` (Kyverno/Trivy/Gatekeeper) + `MutatingAdmissionPolicy` viewer, plus toxic-combination attack chain analyzer with DevSec Map Overlay and live runtime security alert boosting.
  - **Pod Startup Latency Waterfall, Incident Correlation & `df-pv` Disk Dashboard (`F-20.6`–`F-20.7`)**: `events.k8s.io/v1`-aware Pod startup breakdown, alert/event root-cause incident correlation in Cluster Pulse, and dedicated `:dfpv` PVC utilization dashboard (Prometheus + Kubelet stats) with 1-click safe resize.
- **Opt-In Expansion Suite (`F-23.1`–`F-23.10`, Zero External Crates Added)**:
  - **Encrypted Team/Org Sync (`:sync`, `F-23.1`)**: Pure-Rust PBKDF2-HMAC-SHA256 + HKDF-SHA256 + ChaCha20 + HMAC-SHA256 Encrypt-then-MAC sync over Local Directories, Git repos, WebDAV, and S3-compatible buckets (AWS SigV4) with OS Keychain passphrases and conflict resolution.
  - **Self-Hosted Multi-Tenant Web Mode (`clustivo --web-server`, `F-23.2`)**: Hardened HTTP/1.1 + SSE + optional native `rustls` TLS gateway with zero-CDN embedded console, fail-closed `--allow-remote` Bearer/OIDC proxy auth, DNS-rebinding & CSRF guards, tenant cluster/namespace scoping, and full `--no-default-features` headless support.
  - **Hubble L7 Flows (`:hubble`, `F-23.3`) & Autonomous GitOps Draft PR Optimizer (`:gitops-pr`, `F-23.4`)**: Cilium Hubble L7 HTTP/DNS/gRPC flow inspector with p50/p95/p99 latency overlays, plus unified rightsizing/PDB/orphan/security optimization planner generating diff-gated draft GitOps PRs (strictly refusing protected branches).
  - **Local K8s Lifecycle & Cluster API (`:local-clusters`, `F-23.5`) & Traffic Intercept (`:intercept`, `F-23.6`)**: Guided `k3d`/`kind`/`minikube`/`vcluster` lifecycle wizard (isolated kubeconfigs, never mutating `~/.kube/config`) + CAPI inventory, and `SafetyGuard`-gated `MirrorD`/`telepresence`/`kubectl-sniff` staging traffic mirror/steal launcher.
  - **In-Cluster CI/CD Pipelines (`:pipelines`, `F-23.7`), Runtime Security (`:runtime-sec`, `F-23.8`), Multi-Cluster Federation (`:federation`, `F-23.9`), Template Preview & WASM Registry (`:templates-preview`, `:wasm`, `F-23.10`)**: Tekton & Argo Workflows timeline + `https://`-only IDP cards; Falco/Tetragon live runtime security alerts & loopback Falcosidekick webhook feeding Attack Paths; Karmada, Open Cluster Management & Rancher Fleet hub views; local `helm template`/`kubectl kustomize` preview with static diagnostics; and SHA-256/Ed25519 verified read-only WASM ABI v1 extension registry.
- **Streaming Logs, Native Terminal, Visual Topology, Security, FinOps, Localization & Auto-Updater**:
  - Multi-pod/container streaming logs (ANSI SGR, full-buffer filtering, rollout follow, 64 MiB ring buffer), VT100/xterm native terminal (`alacritty_terminal`, Pod exec/attach, auth-hydrated local shells, Node Debug waiting for `Running`), Port-Forward Manager (`:pf`) with `friendly_alias` and HTTP latency histogram, 4-layout GPU Resource Map with blast-radius highlighting and PNG/SVG/PDF export, Node Topology, Pod/Node Heatmap, NetworkPolicy Reachability Matrix, Change Timeline & Config Snapshot Time-Machine, native Helm v3/v4 decoder + CLI upgrade forms, Argo CD / Flux CD GitOps, Sanitizer (`:popeye`), RBAC Who-Can (`:rbac`), Trivy CVE/SBOM Security Center & SARIF 2.1.0, OpenCost/offline FinOps, opt-in ACP/BYOK/Anthropic/Ollama AI panel, local HTTP-only Bearer MCP server, 4 WCAG AA/AAA themes, full English + Vietnamese (`EN`/`VI`) localization, headless CLI companion, and 14-origin Ed25519/SHA-256 cross-platform Auto-Updater with crash-rollback trampoline.

### Verification

- **144 implemented features across 21 pillars** (`F-01`–`F-20` + `F-23.1`–`F-23.10`), **0 new external crates added** for `F-18`–`F-23`.
- Completed 3 full feature-completeness audits, 5 adversarial code-review rounds (`125` defects resolved), an exhaustive line-by-line 134-feature deep audit (`161` fixes/upgrades landed), an adversarial delta review across `F-18`–`F-23` (`50/50` findings resolved), **772/772** workspace tests + **55/55** headless tests (`--no-default-features`) passing with zero warnings, and extended live 2-node `k3d` (`v1.35.5+k3s1`, `helm v4.3.2`) E2E verification covering live K8s 1.35 in-place `pods/resize`, persistent User-Space Daemon + Port-Forward survival, Error Logs scrubbing, Orphan backup-before-delete, Break-Glass dual audit, and `--web-server` security gates.

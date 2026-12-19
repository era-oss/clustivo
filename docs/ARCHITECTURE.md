# Clustivo — Master Technical Architecture & Implementation Blueprint

> **Target Repository:** `/home/oo00spy00oo/Work/Sources/clustivo`
> **Toolchain Baseline:** Rust `1.100.1` · Edition `2024` · Cargo `resolver = "3"` · `rune` / `rune-kit` rev `18266e2165cdf532dfdec35de9068624e33abec4`
> **Reference Conventions:** Modeled strictly on `/home/oo00spy00oo/Work/Sources/broomie` (read-only) for workspace hygiene, layered DAG isolation, headless GUI verification, and cross-platform rigor.
> **Companion Specification:** [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md)

---

## Table of Contents

1. [Workspace Layout & Strict 9-Crate Layered DAG](#1-workspace-layout--strict-9-crate-layered-dag)
2. [Workspace Configuration, Pinning & Hygiene Rules](#2-workspace-configuration-pinning--hygiene-rules)
3. [Public Crate Boundary Contracts (Modules, Traits & DTOs)](#3-public-crate-boundary-contracts-modules-traits--dtos)
   - [3.1 Layer 0: `clustivo-types`](#31-layer-0-clustivo-types)
   - [3.2 Layer 0.5: `clustivo-platform`](#32-layer-05-clustivo-platform)
   - [3.3 Layer 1: `clustivo-k8s` (+ `fakekube`)](#33-layer-1-clustivo-k8s--fakekube)
   - [3.4 Layer 1: `clustivo-helm`](#34-layer-1-clustivo-helm)
   - [3.5 Layer 1: `clustivo-analysis`](#35-layer-1-clustivo-analysis)
   - [3.6 Layer 1: `clustivo-terminal`](#36-layer-1-clustivo-terminal)
   - [3.7 Layer 2: `clustivo-core` (`CoreBackend`, `RealCoreBackend`, `MockCoreBackend`)](#37-layer-2-clustivo-core-corebackend-realcorebackend-mockcorebackend)
   - [3.8 Layer 2.5: `clustivo-i18n`](#38-layer-25-clustivo-i18n)
4. [Rune Desktop GUI Architecture (`clustivo-gui`)](#4-rune-desktop-gui-architecture-clustivo-gui)
   - [4.1 `GuiHost`, `GuiState` & Feature Gating (`rune-ui`)](#41-guihost-guistate--feature-gating-rune-ui)
   - [4.2 `GuiTaskManager`, 60 ms Event Batching & `WakeKey` Scheduling](#42-guitaskmanager-60-ms-event-batching--wakekey-scheduling)
   - [4.3 `rune-kit` Widget Mapping Matrix](#43-rune-kit-widget-mapping-matrix)
   - [4.4 Custom GPU Canvas Renderers (Topology & Terminal Grid)](#44-custom-gpu-canvas-renderers-topology--terminal-grid)
   - [4.5 Theming Tokens (Dark, Light, High-Contrast AAA, k9s Dense)](#45-theming-tokens-dark-light-high-contrast-aaa-k9s-dense)
   - [4.6 Global Keyboard Shortcut Map (`on_key_capture`)](#46-global-keyboard-shortcut-map-on_key_capture)
5. [Cross-Platform Specifications (Linux, macOS, Windows)](#5-cross-platform-specifications-linux-macos-windows)
6. [Testing Pyramid, Visual Audits & Quality Gates](#6-testing-pyramid-visual-audits--quality-gates)
7. [Phase 3 Parallel Implementation Plan (M1 Execution Tracks)](#7-phase-3-parallel-implementation-plan-m1-execution-tracks)

---

## 1. Workspace Layout & Strict 9-Crate Layered DAG

Clustivo enforces an **acyclic 9-crate layered DAG**. Layer 1 domain crates **never** depend on each other or on `clustivo-core`; `clustivo-core` composes them behind `CoreBackend`, and `clustivo-gui` is the **sole** crate touching Rune or activating `k8s-openapi`'s runtime `v1_*` feature.

```mermaid
flowchart TD
    T["Layer 0: clustivo-types\n(Pure DTOs, IDs, Quantity, Filter DSL, CoreCommand/Event)"]
    P["Layer 0.5: clustivo-platform\n(StandardPaths, Keychain, SQLite WAL, TOML, OS Process Helpers)"]

    K["Layer 1: clustivo-k8s\n(kube 5.3 pool, Discovery, Reflectors, SSA, Exec/Logs/PF,\nRBAC SSAR/SSRR, Metrics/Prom Proxy, fakekube)"]
    H["Layer 1: clustivo-helm\n(Pure-Rust Helm v3 decoder, Revision Diff, Helm CLI, Argo/Flux)"]
    A["Layer 1: clustivo-analysis\n(Popeye Sanitizer, Pod Triage, petgraph 4-Layout Topology,\nXRay, Reachability, RBAC Tree, Capacity, Timeline)"]
    TM["Layer 1: clustivo-terminal\n(alacritty_terminal grid, portable-pty local shell,\nRemote stream bridge, Stern LogEngine)"]

    C["Layer 2: clustivo-core\n(CoreBackend, RealCoreBackend, MockCoreBackend, SafetyGuard)"]
    I["Layer 2.5: clustivo-i18n\n(Zero-UI localization tables & formatters)"]

    G["Layer 3: clustivo-gui\n(Rune + rune-kit Desktop App, GuiHost, Views, Canvas, Audits)"]

    P --> T
    K --> P
    K --> T
    H --> P
    H --> T
    A --> T
    TM --> P
    TM --> T

    C --> K
    C --> H
    C --> A
    C --> TM
    C --> P
    C --> T

    I --> T

    G --> C
    G --> I
    G --> P
    G --> T
```

### Crate Dependency & Compile-Budget Matrix

| Layer | Crate | Allowed Workspace Deps | Must NEVER Depend On |
| :---: | :--- | :--- | :--- |
| **0** | `clustivo-types` | *(none)* | `tokio`, `kube`, `rusqlite`, `rune`, `rune-kit` |
| **0.5** | `clustivo-platform` | `clustivo-types` | `kube`, `rune`, `rune-kit` |
| **1** | `clustivo-k8s` | `clustivo-types`, `clustivo-platform` | Other Layer 1 crates, `clustivo-core`, `rune*` |
| **1** | `clustivo-helm` | `clustivo-types`, `clustivo-platform` | Other Layer 1 crates, `clustivo-core`, `rune*` |
| **1** | `clustivo-analysis` | `clustivo-types` **only** (100% pure in-memory!) | `tokio`, `kube`, `rusqlite`, `clustivo-platform`, `rune*` |
| **1** | `clustivo-terminal` | `clustivo-types`, `clustivo-platform` | `kube`, other Layer 1 crates, `clustivo-core`, `rune*` |
| **2** | `clustivo-core` | `clustivo-types`, `clustivo-platform`, all 4 Layer 1 crates | `rune`, `rune-kit`, `clustivo-i18n` |
| **2.5** | `clustivo-i18n` | `clustivo-types` **only** | `tokio`, `kube`, `clustivo-core`, `rune*` |
| **3** | `clustivo-gui` | `clustivo-types`, `clustivo-platform`, `clustivo-core`, `clustivo-i18n` | Direct Layer 1 crates (always go through `CoreBackend`!) |

### Directory Tree

```text
clustivo/
├── Cargo.toml                       # Workspace root, [workspace.dependencies], [patch.crates-io], lints
├── rust-toolchain.toml              # channel = "1.100.1", components = ["clippy", "rustfmt"]
├── mise.toml                        # rust 1.100.1, nextest, deny, audit, machete, taplo, zig, helm, k3d
├── rune.toml                        # `rune dev` hot-patch globs for clustivo-gui
├── rustfmt.toml / clippy.toml / deny.toml / lefthook.yml
├── .cargo/config.toml               # Windows MSVC 8 MiB thread stack (/STACK:8388608)
├── .config/nextest.toml             # CI profile + heavy test groups
├── assets/                          # SVG/PNG/ICNS/ICO brand icons, .desktop, metainfo.xml
├── scripts/audit/                   # verify.sh, gui_smoke.sh, macos_check.sh, windows_check.sh
└── crates/
    ├── clustivo-types/
    ├── clustivo-platform/
    ├── clustivo-k8s/
    ├── clustivo-helm/
    ├── clustivo-analysis/
    ├── clustivo-terminal/
    ├── clustivo-core/
    ├── clustivo-i18n/
    └── clustivo-gui/
```

---

## 2. Workspace Configuration, Pinning & Hygiene Rules

### 2.1 Critical Build & Dependency Rules

1. **Exact Rune Pin & Patches:** Root `Cargo.toml` pins `rune` and `rune-kit` to `git = "https://github.com/anomalyco/rune", rev = "18266e2165cdf532dfdec35de9068624e33abec4", default-features = false`, and includes **all 9** `[patch.crates-io]` entries (`winit`, `sctk-adwaita`, `parley_engine`, `wgpu-hal`, `naga`, `accesskit_windows`, `accesskit_macos`, `accesskit_atspi_common`, `accesskit_unix`) at the exact same URL and `rev`.
2. **`rune-kit` Features for Clustivo:** Enable `features = ["syntax", "markdown", "serde"]` on `rune-kit` in `clustivo-gui` (gated behind `rune-ui`):
   - `syntax`: built-in 80-language highlighting (`rune-highlights`) for YAML/JSON/Shell/Logs.
   - `markdown`: safe CommonMark/GFM rendering for Helm READMEs, OpenAPI descriptions, and triage notes.
   - `serde`: `Serialize`/`Deserialize` persistence for `rune_kit::shell::DockLayout`.
3. **Single `k8s-openapi` Version Feature Rule:**
   - Library crates (`clustivo-k8s`, `clustivo-core`) depend on `k8s-openapi = { workspace = true }` **with zero `v1_*` feature enabled** in `[dependencies]`.
   - To keep standalone `cargo test -p clustivo-k8s` compiling, `clustivo-k8s` activates `k8s-openapi = { workspace = true, features = ["v1_34"] }` in `[dev-dependencies]`.
   - `clustivo-gui` activates `k8s-openapi = { workspace = true, features = ["v1_34"] }` in `[dependencies]` (single process-wide baseline).
   - Default table/tree/YAML paths operate on `DynamicObject` / `ResourceRecord`, **never** assuming a fixed cluster minor version.
4. **TLS Crypto Provider Rule:**
   - Standardize exclusively on **`rustls` + `aws-lc-rs`** (zero OpenSSL / `native-tls`, zero `rustls-pemfile` — use `rustls-pki-types`).
   - `clustivo-gui/src/main.rs` installs `let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();` as its first line before any Tokio task or `kube::Client` runs.
5. **Strict Lints (inherited by every crate via `[lints] workspace = true`):**
   - `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`
   - `clippy::await_holding_lock = "deny"`, `clippy::dbg_macro = "deny"`, `clippy::let_underscore_must_use = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`
   - `clippy::unwrap_used = "warn"`, `clippy::expect_used = "warn"`, `clippy::todo = "warn"` (tests allowed via `clippy.toml`).
6. **Zero-`tokio` Default Features:** Workspace `tokio = { version = "1.54.2", default-features = false }`; crates opt into minimal feature subsets (`sync`, `time`, `io-util`, `net`, `process`, `fs`, `rt-multi-thread`, `macros`).
7. **Deterministic `mise` Invocation:** Pin `rust = "1.100.1"`, `cargo:cargo-nextest = "0.9.154"`, `cargo:cargo-deny = "0.22.3"`, `cargo:cargo-audit = "0.23.0"`, `cargo:cargo-machete = "0.10.1"`, `taplo = "0.10.0"`, `zig = "0.17.1"`, `helm = "4.3.2"`, `k3d = "5.9.0"` in `mise.toml` and run `mise trust` during scaffolding.

---

## 3. Public Crate Boundary Contracts (Modules, Traits & DTOs)

All types crossing `CoreBackend` are `Clone + Debug + Serialize + Deserialize + Send + Sync + 'static`. Engineers building crates in parallel **build directly against these exact signatures**.

### 3.1 Layer 0: `clustivo-types`

Pure data, identifiers, error enum, quantity math, and filter DSL. Zero async runtime, zero I/O.

```rust
// crates/clustivo-types/src/lib.rs
pub mod command;     // CoreCommand, CoreEvent
pub mod config;      // AppConfig, NetworkProfile, ClusterMetadata, AliasRule, KeymapEntry
pub mod error;       // AppError, ErrorKind
pub mod filter;      // ColumnFilterExpr, FilterToken, FilterOp, FilterParseError
pub mod helm;        // HelmReleaseSummary, HelmReleaseDetail, HelmRevisionDiff, GitOpsAppSummary
pub mod identity;    // ClusterId, ResourceUid, ResourceKindRef, NamespaceScope, ObjectKey
pub mod logs;        // LogChunk, LogLine, LogSeverity, LogStreamSpec, LogStreamStatus
pub mod metrics;     // MetricsSeries, MetricPoint, MetricsSourceKind, CapacityRow, ControlPlaneHealth
pub mod portforward; // PortForwardId, PortForwardSpec, PortForwardTarget, PortForwardStatus
pub mod quantity;    // CpuMillicores, MemoryBytes, Quantity (exact K8s quantity parser/formatter)
pub mod resource;    // ResourceRecord, ClusterSnapshot, DerivedPodHealth, ResourceColumnValue
pub mod sanitizer;   // SanitizerReport, SanitizerFinding, SanitizerSeverity, PodTriageCard
pub mod terminal;    // TerminalSessionId, TerminalSize, TerminalTarget, VtCell, VtGridSnapshot
pub mod topology;    // TopologyGraph, TopologyNode, TopologyEdge, TopologyLayoutKind,
                     // ReachabilityMatrix, ReachabilityCell, RbacSubjectTree, ChangeTimelineEntry
```

#### Core Identifiers & Resource Contracts

```rust
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ClusterId(pub String); // Stable hash/slug of (kubeconfig_path, context_name)

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceUid(pub String); // K8s metadata.uid (or synthetic GVK/ns/name fallback)

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceKindRef {
    pub group: String,       // "" for core v1, "apps", "gateway.networking.k8s.io", etc.
    pub version: String,     // "v1", "v1beta1", ...
    pub kind: String,        // "Pod", "Deployment", "HTTPRoute", ...
    pub plural: String,      // "pods", "deployments", ...
    pub namespaced: bool,
    pub short_names: Vec<String>,
    pub category: ResourceCategory, // Workloads | Networking | Storage | Config | Rbac | Cluster | Dra | Custom
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectKey {
    pub cluster_id: ClusterId,
    pub kind: ResourceKindRef,
    pub namespace: Option<String>,
    pub name: String,
    pub uid: ResourceUid,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DerivedPodHealth {
    pub worst_state: String,              // e.g. "CrashLoopBackOff", "OOMKilled", "Running"
    pub worst_count: u32,
    pub other_problem_count: u32,         // renders "+1" in "CrashLoopBackOff (2) +1"
    pub ready_pods: u32,
    pub total_pods: u32,
    pub total_restarts: u32,
    pub breakdown: Vec<PodStateBreakdown>, // Feeds HoverCard
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub key: ObjectKey,
    pub resource_version: String,
    pub created_at_epoch_ms: i64,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub owner_uids: Vec<ResourceUid>,
    pub status_phase: String,             // Canonical status string
    pub health: HealthLevel,              // Healthy | Warning | Error | Pending | Unknown
    pub derived_pod_health: Option<DerivedPodHealth>,
    pub restarts: Option<u32>,
    pub node_name: Option<String>,
    pub pod_ip: Option<String>,
    pub ready_ratio: Option<(u32, u32)>,
    pub cpu_usage_m: Option<u64>,
    pub cpu_request_m: Option<u64>,
    pub cpu_limit_m: Option<u64>,
    pub mem_usage_bytes: Option<u64>,
    pub mem_request_bytes: Option<u64>,
    pub mem_limit_bytes: Option<u64>,
    pub extra_columns: BTreeMap<String, String>, // CRD additionalPrinterColumns + kind-specific cols
    /// Compact projected JSON (heavy managedFields/secret data stripped for lists; full fetched on inspect)
    pub summary_json: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub server_version: Option<String>,
    pub connection_state: ClusterConnectionState, // Disconnected | Connecting | Connected | SignInNeeded(String) | Error(String)
    pub read_only: bool,
    pub namespaces: Vec<String>,
    pub discovered_kinds: Vec<ResourceKindRef>,
    pub resources_by_kind: BTreeMap<String, Vec<ResourceRecord>>, // keyed by canonical "group/version/kind"
    pub control_plane: Option<ControlPlaneHealth>,
    pub captured_at_epoch_ms: i64,
}
```

#### Property Filter DSL (`clustivo-types/src/filter.rs`)

```rust
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterOp {
    Eq,        // col = val
    Neq,       // col != val
    Contains,  // col : substr
    NotContains, // col !: substr
    Regex,     // /pattern/ or col ~ /pattern/
    NotRegex,  // !/pattern/
    Gt, Ge, Lt, Le, // restarts > 0, age < 1h
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColumnFilterExpr {
    MatchAll,
    LabelSelector(String),                           // -l app=api,tier!=db
    FreeText { pattern: String, negated: bool },
    Predicate { column: String, op: FilterOp, value: String },
    And(Vec<ColumnFilterExpr>),
    Or(Vec<ColumnFilterExpr>),
}

impl ColumnFilterExpr {
    pub fn parse(input: &str) -> Result<Self, FilterParseError>;
    /// Evaluates against a ResourceRecord; returns matching hidden column (col, val) chips for Name cell.
    pub fn evaluate(&self, record: &ResourceRecord, visible_cols: &[&str], now_epoch_ms: i64)
        -> Option<Vec<(String, String)>>;
}
```

#### Logs, Terminal, Port-Forward, Helm, Sanitizer, Topology, Reachability, Metrics & Config Contracts

```rust
// --- Logs ---
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogStreamId(pub String);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogStreamSpec {
    pub stream_id: LogStreamId,
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub target: LogTarget, // Pod { name, container: Option<String> } | Workload { kind, name } | LabelSelector(String)
    pub follow: bool,
    pub previous: bool,
    pub timestamps: bool,
    pub tail_lines: Option<i64>,
    pub since_seconds: Option<i64>,
    pub max_concurrent_streams: usize, // defaults to 20
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogChunk {
    pub stream_id: LogStreamId,
    pub lines: Vec<LogLine>,
    pub active_pod_count: usize,
    pub total_matching_pods: usize, // renders "20 of 47" when capped
    pub notices: Vec<String>,       // graceful inline partial-RBAC / terminated-pod banners
}

// --- Terminal ---
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalSessionId(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSize { pub cols: u16, pub rows: u16 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TerminalTarget {
    LocalContextShell { cluster_id: ClusterId, namespace: Option<String>, shell: Option<String> },
    PodExec { cluster_id: ClusterId, namespace: String, pod: String, container: String, command: Vec<String> },
    PodAttach { cluster_id: ClusterId, namespace: String, pod: String, container: String },
    NodeDebugShell { cluster_id: ClusterId, node_name: String, image: String },
}

// --- Port-Forward ---
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortForwardId(pub String);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortForwardSpec {
    pub id: PortForwardId,
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub target: PortForwardTarget, // Pod { name, remote_port } | Service { name, service_port }
    pub local_host: String,        // "127.0.0.1"
    pub local_port: u16,           // 0 = ephemeral
    pub friendly_alias: Option<String>,
    pub auto_reconnect: bool,
}

// --- Helm ---
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelmReleaseSummary {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub name: String,
    pub revision: u32,
    pub status: String,
    pub chart_name: String,
    pub chart_version: String,
    pub app_version: String,
    pub updated_epoch_ms: i64,
    pub storage_driver: HelmStorageDriver, // Secret | ConfigMap
}

// --- Sanitizer ---
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SanitizerReport {
    pub cluster_id: ClusterId,
    pub score: u8,                       // 0..=100 weighted cluster health score
    pub grade: char,                     // A..=F
    pub category_scores: BTreeMap<String, u8>,
    pub findings: Vec<SanitizerFinding>, // rule_id ("CLV-101"), severity, target ObjectKey, message, remediation
    pub suppressed_count: usize,
    pub scanned_at_epoch_ms: i64,
}

// --- Topology & Reachability ---
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyLayoutKind { Architecture, Lanes, Grouped, Force }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub cluster_id: ClusterId,
    pub layout: TopologyLayoutKind,
    pub effective_layout: TopologyLayoutKind, // Force auto-falls back to Architecture >400 nodes
    pub nodes: Vec<TopologyNode>,             // id, ObjectKey, x, y, w, h, group_id, health, badges
    pub edges: Vec<TopologyEdge>,             // from, to, relation (Owner|Selector|Route|Mount|Rbac|NetPol|Bridged)
    pub groups: Vec<TopologyGroupBox>,        // Namespace cards, Argo CD Application frames, Swimlanes
    pub fallback_banner: Option<String>,
    pub over_limit_namespaces: Vec<(String, usize)>, // Populated when >1,500 resources safeguard triggers
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReachabilityMatrix {
    pub cluster_id: ClusterId,
    pub namespace: String,
    pub workloads: Vec<String>,
    pub cells: Vec<ReachabilityCell>, // (src_idx, dst_idx, verdict: Allow|Deny|Partial, ports, http_rules, policies)
}

// --- Metrics & Control Plane ---
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricsSeries {
    pub id: String,
    pub label: String,
    pub unit: MetricUnit,           // Millicores | Bytes | Percent | CountPerSec
    pub source: MetricsSourceKind,  // PrometheusProxy | PrometheusExternal | MetricsServer | RequestsLimits
    pub points: Vec<MetricPoint>,   // (timestamp_epoch_ms, value: f64)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlPlaneHealth {
    pub api_server_url: String,
    pub version: String,
    pub livez_ok: bool,
    pub readyz_ok: bool,
    pub failing_checks: Vec<String>,
    pub components: Vec<ControlPlaneComponent>, // name, status: Healthy | Degraded | Unhealthy | NotVisible
}

// --- AppConfig & NetworkProfile ---
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub id: String,
    pub name: String,
    pub transport: NetworkTransport, // Direct | HttpProxy { url, username } | Socks5 { url, username }
                                     // | SshBastion { host_alias, ssh_config_path, dynamic_socks_port }
    pub no_proxy: Vec<String>,
    pub keychain_secret_ref: Option<String>, // Password/passphrase stored strictly in OS Keychain
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    pub theme: ThemeKind,                    // Adaptive | StudioLight | HighContrast | K9sDense | ...
    pub ui_font_scale: f32,                  // 0.9..=1.3
    pub language: Language,
    pub global_read_only: bool,
    pub kubeconfig_paths: Vec<String>,
    pub hotbar_cluster_ids: Vec<ClusterId>,
    pub network_profiles: Vec<NetworkProfile>,
    pub cluster_overrides: BTreeMap<ClusterId, ClusterUserSettings>, // folder, badge, color, read_only, network_profile_id, prom_cfg
    pub aliases: BTreeMap<String, String>,   // k9s `:alias` -> GVK / view
    pub api_qps: f32,
    pub api_burst: u32,
    pub reduced_motion: bool,
}
```

#### `CoreCommand` & `CoreEvent` Contracts

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CoreCommand {
    // Catalog & Clusters
    ReloadKubeconfigs,
    ConnectCluster { cluster_id: ClusterId },
    DisconnectCluster { cluster_id: ClusterId },
    ReauthCluster { cluster_id: ClusterId },
    ProbeControlPlane { cluster_id: ClusterId },
    EvaluateRbac { cluster_id: ClusterId, namespace: Option<String> },

    // Resources & Subscriptions
    WatchResourceKind { cluster_ids: Vec<ClusterId>, kind: ResourceKindRef, namespace: Option<String> },
    UnwatchResourceKind { cluster_id: ClusterId, kind: ResourceKindRef },
    FetchResourceFull { key: ObjectKey, strip_managed_fields: bool },
    DiffResources { left: ObjectKey, right: ObjectKey, strip_volatile: bool },

    // Safe Mutations (checked against SafetyGuard & ReadOnly)
    DryRunApplyYaml { cluster_id: ClusterId, yaml: String },
    ApplyYaml { cluster_id: ClusterId, yaml: String, force_conflicts: bool },
    ScaleWorkload { key: ObjectKey, replicas: i32 },
    RolloutRestart { key: ObjectKey },
    DeleteResource { key: ObjectKey, force: bool, confirmation_name: Option<String> },
    ForceFinalize { key: ObjectKey, confirmation_name: Option<String> },
    RevealSecret { key: ObjectKey },

    // Logs, Terminal & Port-Forward
    StartLogStream(LogStreamSpec),
    StopLogStream { stream_id: LogStreamId },
    OpenTerminal { session_id: TerminalSessionId, target: TerminalTarget, size: TerminalSize },
    TerminalInput { session_id: TerminalSessionId, data: Vec<u8> },
    TerminalResize { session_id: TerminalSessionId, size: TerminalSize },
    CloseTerminal { session_id: TerminalSessionId },
    StartPortForward(PortForwardSpec),
    StopPortForward { id: PortForwardId },

    // Helm, Analysis, Topology & Metrics
    ListHelmReleases { cluster_id: ClusterId, namespace: Option<String> },
    InspectHelmRelease { cluster_id: ClusterId, namespace: String, name: String, revision: u32 },
    DiffHelmRevisions { cluster_id: ClusterId, namespace: String, name: String, from_rev: u32, to_rev: u32 },
    RunSanitizer { cluster_id: ClusterId },
    BuildTopology { cluster_id: ClusterId, namespace: Option<String>, layout: TopologyLayoutKind,
                    hidden_kinds: Vec<String>, ego_center: Option<ObjectKey>, ego_hops: u8 },
    BuildXRayTree { cluster_id: ClusterId, namespace: Option<String>, root: Option<ObjectKey> },
    ComputeCapacityMatrix { cluster_ids: Vec<ClusterId> },
    ComputeReachability { cluster_id: ClusterId, namespace: String },
    BuildRbacSubjectTree { cluster_id: ClusterId },
    PollMetrics { cluster_id: ClusterId, namespace: Option<String> },

    // Config Persistence
    SaveConfig(AppConfig),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CoreEvent {
    CatalogUpdated(Vec<ClusterCatalogEntry>),
    ClusterStateChanged { cluster_id: ClusterId, state: ClusterConnectionState, version: Option<String> },
    NamespacesUpdated { cluster_id: ClusterId, namespaces: Vec<String> },
    DiscoveredKindsUpdated { cluster_id: ClusterId, kinds: Vec<ResourceKindRef> },
    ControlPlaneUpdated { cluster_id: ClusterId, health: ControlPlaneHealth },
    RbacPermissionsUpdated { cluster_id: ClusterId, summary: RbacEffectiveSummary },

    /// Chunked initial snapshot or delta update for a watched GVK
    ResourceBatch { cluster_id: ClusterId, kind: ResourceKindRef, is_reset: bool,
                    upserts: Vec<ResourceRecord>, deletes: Vec<ResourceUid> },
    ResourceFullLoaded { key: ObjectKey, yaml: String, triage: Option<PodTriageCard>,
                         used_by: Vec<ObjectKey>, raw_json: serde_json::Value },
    SecretRevealed { key: ObjectKey, decoded_keys: BTreeMap<String, String> },
    YamlDiffReady { title: String, left_label: String, right_label: String, left_yaml: String, right_yaml: String },
    DryRunResult { cluster_id: ClusterId, ok: bool, diff_left: String, diff_right: String, warnings: Vec<String>, error: Option<String> },
    MutationCompleted { action: String, summary: String },

    LogChunkReceived(LogChunk),
    TerminalFrameUpdated { session_id: TerminalSessionId, snapshot: VtGridSnapshot },
    TerminalClosed { session_id: TerminalSessionId, exit_reason: String },
    PortForwardUpdated(PortForwardStatus),

    HelmReleasesUpdated { cluster_id: ClusterId, releases: Vec<HelmReleaseSummary> },
    HelmReleaseDetailLoaded(Box<HelmReleaseDetail>),
    SanitizerCompleted(SanitizerReport),
    TopologyReady(TopologyGraph),
    XRayTreeReady { cluster_id: ClusterId, roots: Vec<XRayTreeNode> },
    CapacityMatrixReady { rows: Vec<CapacityRow> },
    ReachabilityReady(ReachabilityMatrix),
    RbacSubjectTreeReady(RbacSubjectTree),
    MetricsUpdated { cluster_id: ClusterId, series: Vec<MetricsSeries> },

    WarningToast(String),
    Error(AppError),
}
```

---

### 3.2 Layer 0.5: `clustivo-platform`

- `StandardPaths`: resolves config/data/cache/state dirs via `directories::ProjectDirs`, respecting `XDG_*` on Linux and an absolute **`CLUSTIVO_HOME`** override + `StandardPaths::for_home(PathBuf)` for hermetic tests.
- `KeychainBackend` trait (`get`, `set`, `delete`) with `OsKeychainBackend` (`keyring = "4.2.0"`, non-blocking via `spawn_blocking`, graceful degradation if Linux Secret Service is locked/absent) + `MockKeychainBackend` for tests.
- `LocalStore`: bundled `rusqlite` (`WAL` mode + `ReaderPool` + monotonic `PRAGMA user_version` migrations) storing cluster metadata, saved port-forwards, sanitizer suppressions, write-audit diffs, and local event history; plus **atomic temp-file-and-rename TOML** persistence for `config.toml`, `aliases.toml`, `keymaps.toml`.
- `process.rs`:
  - `split_kubeconfig_env(raw: &str) -> Vec<PathBuf>` (`;` on Windows, `:` on Unix).
  - `command_no_window(program: &OsStr) -> tokio::process::Command` (sets `CREATE_NO_WINDOW = 0x0800_0000` on Windows).
  - `hydrate_macos_login_path()` (runs `$SHELL -lc 'printf %s "$PATH"'` once asynchronously with 2s timeout on macOS GUI launches).

---

### 3.3 Layer 1: `clustivo-k8s` (+ `fakekube`)

- **`KubeconfigCatalog`**: reads & watches kubeconfig files via `notify = "9.0.0"`, detects exec plugin binary names & `insecure-skip-tls-verify`, never writes user kubeconfigs.
- **`ClusterPool` & `ClusterSession`**: `DashMap<ClusterId, Arc<ClusterSession>>`. Independent connect/disconnect/cancel tokens per cluster. Honors `NetworkProfile` (direct, HTTP/HTTPS/SOCKS5 proxy, SSH SOCKS tunnel, `NO_PROXY`).
- **`DiscoveryCache`**: runs `Discovery::new(client).run_aggregated().await` with automatic legacy fallback; caches `(GVK, ApiResource, ApiCapabilities)` and CRD `additionalPrinterColumns`; refreshes on CRD watch events.
- **`WatchManager`**: lazy subscription-driven `watcher` + `reflector` + `Store<DynamicObject>`.
  - Thin list projections strip heavy `managedFields` / Secret payloads for table lists; full objects fetched on drawer open.
  - Delivers initial load in 2,000-row chunks; delta-only updates on watch reconnect (`410 Gone` diff against previous store state).
  - Caps namespace-scoped fallback listings at **16 concurrent requests** when cluster-wide list returns `403`.
  - Computes `DerivedPodHealth` by joining cached Pods against Workload selectors/ownerRefs.
- **`RbacEvaluator`**: runs 1 cluster-scoped `SelfSubjectAccessReview` (`*/*`) fast-path; for non-admins runs 1 `SelfSubjectRulesReview` per namespace cached in `lru::LruCache` (60s TTL), falling back to targeted SSAR only for unresolved rules.
- **`ControlPlaneProber`**: queries `/version`, `/livez?verbose`, `/readyz?verbose`, and probes `kube-system` pods (`etcd`, `kube-scheduler`, `kube-controller-manager`, `coredns`, `kube-proxy`), classifying forbidden/absent managed components strictly as `NotVisible`.
- **`MetricsClient`**: queries `metrics.k8s.io/v1beta1` (`k8s-metrics`), kubelet `/api/v1/nodes/{node}/proxy/stats/summary`, and auto-discovered in-cluster Prometheus via **`kube::Client` API Service Proxy** (`/api/v1/namespaces/{ns}/services/{scheme}:{svc}:{port}/proxy/api/v1/query_range`).
- **`PortForwardManager`**: manages local `TcpListener` ↔ `Api::portforward` tunnels; for `Service` targets watches `EndpointSlice` and transparently rebinds to a healthy ready Pod on Pod termination.
- **`fakekube` (`#[cfg(any(test, feature = "test-support"))]`)**: pure-Rust in-process mock K8s API HTTP + WebSocket server bound to `127.0.0.1:0`, generating a real temporary kubeconfig and serving Discovery, List/Watch NDJSON, Logs, Exec WS, PortForward, SSAR/SSRR, `/livez`/`/readyz`, SSA dry-run/apply, Helm secrets, and Metrics endpoints for deterministic offline CI integration testing.

---

### 3.4 Layer 1: `clustivo-helm`

- **Pure-Rust Helm v3 Decoder (`decode.rs`)**:
  - `decode_helm_secret_data(b64_bytes: &[u8]) -> Result<HelmReleaseDetail>` (double Base64 + `GzDecoder` wrapped in `.take(64 * 1024 * 1024)` zip-bomb guard + JSON parse).
  - `decode_helm_configmap_data(b64_bytes: &[u8]) -> Result<HelmReleaseDetail>` (single Base64 + bounded `GzDecoder` + JSON).
- **Revision Diff (`diff.rs`)**: produces structured line diffs via `similar = "3.2.1"` for values and rendered multi-doc YAML manifests between revisions.
- **Helm CLI Orchestrator (`cli.rs`, M2)**: wraps `helm` via `clustivo_platform::process::command_no_window` always pinning `--kubeconfig`, `--kube-context`, `--namespace`.
- **GitOps Adapters (`gitops.rs`, M2)**: parses Argo CD (`argoproj.io/v1alpha1`) and Flux CD (`toolkit.fluxcd.io/*`) `DynamicObject` JSON payloads into typed `GitOpsAppSummary` and reconcile/suspend patch builders.

---

### 3.5 Layer 1: `clustivo-analysis`

**100% pure-Rust, zero-I/O, zero-`tokio` computational crate** operating directly on `&ClusterSnapshot` / `&[ResourceRecord]`. Compiles in seconds and achieves near-100% unit test coverage:

- **`sanitizer.rs`**: `trait SanitizerRule: Send + Sync` + built-in `CLV-101..CLV-599` rules (missing CPU/mem requests & limits, `:latest` tag, missing probes, root/privileged/hostNetwork/hostPath, broken ConfigMap/Secret/PVC/SA refs, 0-endpoint Services, orphaned objects, wildcard RBAC) → weighted `0..=100` `SanitizerReport`.
- **`triage.rs`**: deterministic zero-LLM `PodTriageCard` generator parsing container waiting/terminated reasons, exit codes (`137` OOMKilled, `143` SIGTERM, `127` not found), scheduling failure events, and probe failures.
- **`topology.rs`**: `petgraph::stable_graph::StableGraph` builder indexing `ownerReferences`, label selectors, Ingress/Gateway routes, Service→Pod, ConfigMap/Secret/PVC mounts, SA→RBAC, NetworkPolicy/Cilium, HPA, and Argo CD ownership. Implements:
  - 4 deterministic layout engines (`Architecture`, `Lanes`, `Grouped`, `Force` with automatic >400-node fallback to `Architecture`),
  - Auto-detected platform namespaces,
  - **Kind Bridging** (transitive edges across hidden kinds),
  - **1-hop / 2-hop Ego Subgraph** & **Blast Radius** reachability sets,
  - Pre-count namespace safeguard (>1,500 resources).
- **`xray.rs`**: builds `ownerReferences` + ref hierarchy trees (`XRayTreeNode`).
- **`reachability.rs`**: pure-Rust static evaluator of `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` label selectors, CIDR rules, ports, and L7 HTTP paths → `ReachabilityMatrix`.
- **`rbac.rs`**: builds reverse `RbacSubjectTree` (`Users`/`Groups`/`ServiceAccounts` → Bindings → Roles → Rules) + reverse "Who can `<verb>` `<resource>`?" lookup.
- **`capacity.rs`**: aggregates `Cluster → Node Pool → Node → Pod → Container` `CapacityRow` matrix + overprovisioning/OOM-risk ratios + virtual Node Pool grouping (`eks.amazonaws.com/nodegroup`, `karpenter.sh/nodepool`, `cloud.google.com/gke-nodepool`, `agentpool`).
- **`timeline.rs` & `deprecation.rs`** (M2): diffs sequential ReplicaSets/ControllerRevisions + Helm revisions + Events into `ChangeTimelineEntry`, and checks `apiVersion` against a bundled offline K8s deprecation matrix.

---

### 3.6 Layer 1: `clustivo-terminal`

- **`TerminalManager`**: tracks active sessions (`DashMap<TerminalSessionId, TerminalHandle>`).
- **Unified `alacritty_terminal = "0.26.0"` VT State**: parses byte streams into a damage-tracked cell grid, exporting compact `VtGridSnapshot` frames throttled at 60 fps (`16 ms`).
- **Dual Transports**:
  - `LocalPtyTransport` (`portable-pty = "0.9.0"`): spawns OS shell with an **isolated per-session temporary kubeconfig** locked to the selected cluster/namespace (deleted on drop), debounced 50 ms ConPTY resize, Windows early-output buffering, and `select!` race against `child.wait()` so closed Windows shells never leak `conhost.exe`.
  - `RemoteStreamTransport`: bridges any `AsyncRead + AsyncWrite + Unpin + Send` + `mpsc::Sender<TerminalSize>` (fed by `clustivo-core` from `clustivo-k8s` WebSocket `exec`/`attach`).
- **Stern-Style `LogEngine`**: bounded `VecDeque<LogLine>` ring buffer (default 100k lines / 64 MiB), `anstyle-parse` SGR span tokenizer, deterministic per-pod color assignment, JSON line detector, SIMD literal (`memchr`/`aho-corasick`) + `regex` + `nucleo-matcher` fuzzy filter, include/exclude regex predicates, and raw-line strip mode.

---

### 3.7 Layer 2: `clustivo-core` (`CoreBackend`, `RealCoreBackend`, `MockCoreBackend`)

```rust
#[async_trait::async_trait]
pub trait CoreBackend: Send + Sync {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: tokio::sync::mpsc::Sender<CoreEvent>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), AppError>;

    fn profile(&self) -> PlatformProfile;
    fn config(&self) -> AppConfig;
    fn paths(&self) -> StandardPaths;
}
```

- **`RealCoreBackend`**: holds `ClusterPool`, `LocalStore`, `KeychainBackend`, `TerminalManager`, `LogEngine`, `SafetyGuard`, and `RwLock<AppConfig>`. Routes every `CoreCommand` to the appropriate Layer 1 engine, enforces `SafetyGuard` (blocking mutations when `global_read_only` or per-cluster `read_only` is active; verifying `confirmation_name` for Production clusters; redacting Secrets unless explicitly requested; writing SQLite audit entries), and streams `CoreEvent`s until completion or `cancel.cancelled()`.
- **`MockCoreBackend` (`#[cfg(any(test, feature = "test-support"))]`)**: deterministic zero-network backend seeded with a realistic multi-cluster dataset:
  - 3 clusters (`prod-us-east` [Prod badge, Read-Only], `staging-eu` [Exec plugin badge], `dev-local-k3d` [TLS warning badge]),
  - Nodes across 2 regions/3 zones with allocatable bars + GPU labels,
  - Healthy + degraded Deployments (`CrashLoopBackOff (2) +1`, `OOMKilled`), Pods, Services (including a 0-endpoint Service), Ingress, Gateway/HTTPRoute, ConfigMaps, Secrets, PVCs, CRDs, RBAC Roles/Bindings,
  - Decoded Helm v3 releases with 2 revisions for instant diff preview,
  - Pre-seeded Sanitizer findings (score 78/100), Topology graph, Capacity Matrix, streaming mock logs, and an interactive echo mock terminal!
  - Powers headless GUI layout tests, `CpuPainter` PNG screenshots, and `--scene` inspection with zero cluster dependency.

---

### 3.8 Layer 2.5: `clustivo-i18n`

Depends **only** on `clustivo-types` (`Language`). Zero UI dependencies. Exposes `tr(lang, key)`, `tr_fmt(lang, key, &[("k", v)])`, `tr_plural(lang, key, n)`, plus locale-aware `format_bytes`, `format_millicores`, `format_age`, `format_number`. Ships with a compile-time/unit test enforcing 100% key parity across every supported locale (`en` baseline in M1).

---

## 4. Rune Desktop GUI Architecture (`clustivo-gui`)

### 4.1 `GuiHost`, `GuiState` & Feature Gating (`rune-ui`)

Mirroring Broomie's exact pattern:
- `crates/clustivo-gui/Cargo.toml` defines `default = ["rune-ui"]`, gating `rune`, `rune-kit`, `zeroize`, `image`, and platform windowing crates behind `rune-ui`.
- `src/state/` (`GuiState`, `GuiAction`, view enums, filter state, table sort/selection, tabs, drawer state, modal state) compiles cleanly with **`--no-default-features`** so unit tests exercise state transitions without compiling `wgpu`/`winit`.
- `src/widgets.rs` (`GuiWidgets`, `#[cfg(feature = "rune-ui")]`) holds persistent Rune widget states (`PaneState` for sidebar/inspector/dock, `TableState` per active table, `TreeModel`, `DockLayout`, `ZoomPan`, `DiffState`, `ToastStackState`, `TextEdit` inputs with `Zeroize` on secret fields).
- **`GuiHost` trait**:
  ```rust
  pub trait GuiHost: Sized + 'static {
      fn gui(&self) -> &GuiState;
      fn gui_mut(&mut self) -> &mut GuiState;
      fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction);
  }
  ```
  Implemented by both `GuiState` (for headless `rune::Runtime<GuiState>` tests) and `RuneAppState` (for live desktop execution). Every view/component is generic over `<S: GuiHost>`.

### 4.2 `GuiTaskManager`, 60 ms Event Batching & `WakeKey` Scheduling

- **`TaskSlot` enum**: `CatalogWatch`, `ClusterConnect(ClusterId)`, `ResourceWatch(ClusterId, String)`, `ResourceInspect`, `LogStream(LogStreamId)`, `Terminal(TerminalSessionId)`, `PortForward(PortForwardId)`, `HelmInspect`, `SanitizerScan`, `TopologyBuild`, `MetricsPoll`, `Mutation`.
- Each slot tracks `(gen_id: u64, cancel: CancellationToken)` and `SpawnPolicy` (`IgnoreIfRunning` for idempotent polls vs `ReplacePrevious` for watches/filters vs `AlwaysRun` for mutations).
- **60 ms Coalescing Batcher** (`BATCH_INTERVAL = Duration::from_millis(60)`): Background Tokio tasks drain incoming `mpsc::Receiver<CoreEvent>` frames, coalesce bursts (e.g., 5,000 watch upserts or 10,000 log lines/sec), check `s.tasks.is_current(slot, gen_id)`, and commit via `app_handle.update_if(|state, tx| -> bool { ... })` using state fingerprints so idle/unchanged polls trigger **zero repaints (<1% CPU)**.
- **Timers**: Never spawn busy loops. Use Rune's `spec.poll` + keyed `tx.wake_after_key(WAKE_AGE_TICK, Duration::from_secs(1))`, `WAKE_METRICS_POLL` (10s), `WAKE_TOAST_PRUNE` — cancelling wakes immediately inside `App::on_visibility` when the window is hidden or minimized.

### 4.3 `rune-kit` Widget Mapping Matrix

Every UI surface maps directly to verified `rune-kit` rev `18266e2` primitives:

| Clustivo UI Surface | Exact `rune` / `rune-kit` Primitives | Notes |
| :--- | :--- | :--- |
| **Root Overlay Stack** | `rune_kit::root(body, overlay_layer)` | Escapes clipping for Palette, Dialogs, Popovers, Menus, HoverCards, Toasts |
| **Desktop 3-Pane Shell** | `SplitView`, `Sidebar`, `SidebarSection`, `SidebarRow`, `Toolbar`, `PaneState`, `WindowTitlebar` | Unified toolbar (`toolbar_in_panel`), `.titlebar_inset(cx.titlebar_inset())`; collapses sidebar to 64 px icon rail |
| **Hotbar Left Rail** | `col()` + `IconButton` + `Tooltip` + `context_menu` | Pinned clusters with Prod accent border & status dot |
| **Multi-Tab & Split Workspace** | `TabStrip` + `Dock` / `DockLayout` (`rune-kit/serde`) + `SplitPane` (`SplitAxis`) | Up to 3 side-by-side panes + resizable Bottom Dock (Terminals, Logs, Minimized Inspector, YAML) |
| **100k+ Row Resource Tables** | `Table`, `TableColumn`, `TableState`, `TableStyle`, `Cell`, `SortDir` | Virtualized rows, sticky resizable headers, horizontal scroll; `TableRowNesting` for Capacity Matrix & XRay |
| **CRD / RBAC / XRay Trees** | `Tree`, `TreeModel<T>`, `TreeItem`, `TreeRow` | Virtualized 50k+ nodes; `domain › api-group › Kind` & RBAC Subject Tree |
| **Inspector Drawer** | Contextual `PaneState` right pane + `Collapsible` cards + `DescriptionList` + `CopyButton` + `Badge` + `Link` | Click-outside dismiss; **Minimize-to-Dock** transfers state into `TabStrip` bottom tab |
| **Hover Breakdown Cards** | `HoverCard` + `Badge` + `Progress` | Worst-Pod breakdown on Workload rows; Node conditions on Node rows |
| **Property Filter Bar** | `TextInput` + `Popover` auto-suggestions + filter chip `Badge`s + `SegmentedControl` | Live DSL parse feedback + hidden-column match chips beside Name |
| **Command Palette & `:mode`** | Floating modal `Card` (`scrim_tx`) + `TextInput` + `PopupList` + `Keybind` | `Cmd/Ctrl+K` fuzzy palette; `:` k9s command jumper |
| **YAML Viewer & Editor** | `CodeView` / `CodeEditor` + `LineNumberGutter` + `FindBar` (`rune-kit/syntax`) | 80-lang highlighting; `managedFields` toggle; inline dry-run error `Callout` |
| **YAML & Helm Diffs** | `rune_kit::diff::{DiffView, DiffState, FileDiff, DiffMode}` | Virtualized unified & split diffs with word-level highlights |
| **Charts & Sparklines** | `LineChart`, `BarChart`, `Progress`, `ProgressCircle` | Crosshair hover readout + Accessible Table View toggle (`Table`) |
| **Helm READMEs & Triage** | `rune_kit::Markdown` (`rune-kit/markdown`) + `Callout` | Safe CommonMark/GFM (never raw HTML) |
| **Logs Viewer** | Virtualized `Table`/scroll (`ScrollSpec { stick_bottom: true }`) + `FindBar` + `SegmentedControl` | 60 ms batched ring-buffer tailing + JSON inspector side split |
| **Confirmations & Toasts** | `Dialog`, `ToastStack` / `ToastStackState`, `Menu::from_popup_menu` | Prod delete requires typing resource name; Linux popup/field menu fallback wired |
| **Secondary Floating / Tray Windows** | `rune::OverlayHandle<T>`, `OverlaySpec`, `OverlayOptions` (`prewarm: true`) | Tray cluster quick-switcher & tear-out floating panels bridged back via `AppHandle<RuneAppState>::update` |
| **Topology Map** | `rune_kit::zoom_pan::{ZoomPan, Canvas}` + `rune::canvas_with` + interactive node `El`s | Zero rebuild on pan (`Tx::live_only`), full hit-testing inside zoomed nodes |
| **Terminal Emulator** | Custom `rune::canvas_with` + `on_key_capture` backed by `alacritty_terminal` | Damage-tracked monospace cell grid, selection, clipboard, IME/bracketed paste |

> **Cross-OS Narrow-Pane Wrapping Rule (mandatory in every view):** Always apply `.wrap().w_full().min_w(0.0)` on wrapping text, `.truncate().shrink().min_w(0.0)` on single-line text, `.flex_wrap().shrink().min_w(0.0)` on pill/chip bars, and `.min_w(0.0).min_h(0.0)` on growing flex containers so wider macOS SF Pro / Windows Segoe UI glyphs never overflow!

### 4.4 Custom GPU Canvas Renderers (Topology & Terminal Grid)

1. **Topology Map (`crates/clustivo-gui/src/views/topology_canvas.rs`)**:
   - Uses `rune_kit::zoom_pan::Canvas` bound to `ZoomPan` state in `GuiWidgets` (pinch/Cmd+wheel zoom around pointer, drag pan with `Tx::live_only`, double-click fit, `+`/`-`/`0` keyboard zoom).
   - **Layer 1 (Background Edges & Group Frames):** `rune::canvas_with` draws dashed namespace/Argo CD frames, orthogonal/cubic Bezier edges colored by relation type (`Owner`, `Route`, `Mount`, `NetPol`, `Bridged`), and animated selection/blast-radius halos (static when `reduced_motion` is true).
   - **Layer 2 (Interactive Resource Nodes):** Positioned Rune `El` cards inside the zoomed coordinate space—automatically inheriting Rune hit-testing so clicking selects/opens Ego actions, hovering illuminates connected paths (dimming non-connected nodes to 0.2 opacity), and double-clicking opens the object in a new tab.
2. **Terminal Cell Grid (`crates/clustivo-gui/src/views/terminal_canvas.rs`)**:
   - Renders `VtGridSnapshot` rows directly in `rune::canvas_with` using measured monospace cell advance (`cell_w × cell_h`), painting background runs, truecolor/256-color foreground glyphs, underline/bold/italic attributes, block/bar cursor, and drag-selection highlight.
   - Translates `KeyEvent` chords (Ctrl+C → `0x03`, Ctrl+D → `0x04`, arrows, PgUp/PgDn, Home/End, bracketed paste `Cmd/Ctrl+Shift+V`) into `CoreCommand::TerminalInput`, and debounces viewport dimension changes (50 ms) into `CoreCommand::TerminalResize`.

### 4.5 Theming Tokens (Dark, Light, High-Contrast AAA, k9s Dense)

Wrap `rune_kit::Kit` in `ClustivoTheme` cached in a `thread_local!` keyed by `(ThemeKind, system_dark, scale_key)`:

| Theme Preset | Surface Hierarchy (`bg_deep` → `bg_base` → `layer_01` → `layer_02`) | Accent & Density Tokens |
| :--- | :--- | :--- |
| **`Adaptive` (Dark)** | `#0B0F17` → `#111622` → `#171E2E` → `#20293D` | Sky-Cyan `#38BDF8` accent; semantic `success #22C55E`, `warning #F59E0B`, `danger #EF4444`, `info #60A5FA`; standard `34px` table rows |
| **`StudioLight`** | `#EAEEF4` → `#F4F7FA` → `#FFFFFF` (2-layer shadow) → `#EEF2F7` | Deep Cobalt `#0284C7` accent; crisp elevated cards; `34px` table rows |
| **`HighContrast` (AAA)** | `#000000` → `#050505` → `#121212` → `#1F1F1F` (`1.5px` crisp borders) | `PaletteFocus::Ink`; disables backdrop blur, gradients, and glows; ≥7:1 contrast |
| **`K9sDense` (High-Density)** | `#090C10` → `#0D1117` → `#131922` → `#1B2330` | Electric Cyan `#00D7FF` + Amber `#FFB000`; compact `24px` table rows, tighter `4px` padding, full monospace cells |

- **Tabular Numerals Everywhere:** Enforce `features: "'tnum' 1, 'zero' 1"` on all CPU, Memory, Restart, Pod Ratio, Age, and KPI `TextStyle`s so live metrics never jitter horizontally.
- **Production Environment Chrome:** Clusters tagged `Prod` render a `3px` high-visibility crimson/amber indicator strip along the top toolbar and tab header.

### 4.6 Global Keyboard Shortcut Map (`on_key_capture`)

Evaluated in `handle_key_capture(host, ev: &KeyEvent, tx: &mut Tx) -> bool` using `rune::Chord` (`mod` = `Cmd` on macOS, `Ctrl` on Linux/Windows). **Rule:** Bare single-key bindings **always** return `false` when `tx.text_focused()` is true or a terminal tab holds focus!

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `mod+k` / `mod+p` | Global | Toggle Global Fuzzy Command Palette |
| `:` | Non-text | Open k9s Command Mode (`:po`, `:dp`, `:ns`, `:ctx`, `:helm`, `:popeye`, `:topo`, `:pf`, `:cap`) |
| `/` or `mod+f` | Global | Focus Property Filter Bar (or `FindBar` inside Logs/YAML) |
| `mod+b` | Global | Toggle Sidebar ↔ 64 px Icon Rail |
| `mod+j` | Global | Toggle Bottom Dock (Terminal / Logs / Minimized Drawer) |
| `mod+1`..`mod+9` | Global | Switch Hotbar Cluster #1..#9 |
| `mod+w` / `mod+t` | Global | Close active tab / New tab |
| `mod+\` | Global | Split active tab into side-by-side pane |
| `ctrl+z` | Table | Toggle **Error Zoom** (hide Healthy rows) |
| `-` (in switcher) | Context/NS | Toggle previous Cluster or Namespace (`kubectx -` / `kubens -`) |
| `j` / `k` or `↓` / `↑` | Table/Tree | Move selection down / up |
| `Enter` / `d` | Resource | Open Inspector Drawer (Describe / Overview) |
| `y` / `e` | Resource | Open Read-Only YAML / Open Editable YAML (`DiffView` + SSA) |
| `l` / `p` | Pod/Workload | Stream Logs (multi-pod Stern) / Previous Terminated Logs |
| `s` | Pod / Workload | Exec Pod Shell (on Pod) / Scale Dialog (on Deployment/StatefulSet) |
| `x` | Secret | Toggle Base64 Secret Decode / Reveal |
| `f` | Pod/Service | Open Port-Forward Dialog |
| `ctrl+d` / `ctrl+k` | Resource | Delete (with confirm) / Force Delete (`grace=0`, guarded) |
| `?` | Non-text | Toggle Live Context-Aware Hotkey Cheat Sheet |
| `Esc` | Global | Close top Overlay / Drawer / Command Mode / Clear Filter |

---

## 5. Cross-Platform Specifications (Linux, macOS, Windows)

| Platform | Renderer & Windowing | Platform-Specific Engineering Requirements |
| :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | `wgpu` Vulkan (Lavapipe software ICD fallback in headless CI); `rune` features `x11`, `dbus`, `wayland-csd-title` | Wire `App::on_popup_menu` + `App::on_field_menu` into `rune_kit::root` overlay layer (`Menu::from_popup_menu`). Respect `XDG_*` + `CLUSTIVO_HOME`. Handle locked/missing Secret Service gracefully without blocking UI. |
| **macOS** (`aarch64`, `x86_64`) | Native Metal via `rune` feature `metal-backend` (`RUNE_GPU_BACKEND=wgpu` override) | `Titlebar::new(38.0)`, pass `cx.titlebar_inset()` into `SplitView`, `.past_lights(14.0)` on sidebar toggle, wire `App::on_reopen` for Dock icon clicks. **Hydrate login-shell `PATH` asynchronously at startup** so Finder-launched builds find Homebrew `aws`/`gcloud`/`kubelogin`/`helm`/`kubectl`. Cross-typecheck from Linux via `aarch64-apple-darwin` + `zig cc`. |
| **Windows** (`x86_64-msvc`, `aarch64-msvc`) | `wgpu` D3D12 (WARP fallback) | **`.cargo/config.toml` 8 MiB stack (`/STACK:8388608`)** prevents Rune `El` tree stack overflow in debug builds. `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` + `winresource` icon embedding. **`CREATE_NO_WINDOW` (`0x0800_0000`)** on every spawned exec plugin / `helm` / `kubectl` process. Split `KUBECONFIG` on `;`. Buffer early ConPTY output + race reader shutdown against `child.wait()` + debounce resizes (50 ms). Cross-typecheck via `x86_64-pc-windows-gnu` Docker/MinGW. |

- **Hygiene Rule:** Keep `#[cfg(target_os = ...)]` strictly to syscalls/FFI/process creation. All YAML/Helm/Filter/Quantity/Kubeconfig parsing stays unconditional so Linux CI exercises Windows & macOS logic too. Never interpolate `Path::display()` into raw JSON/TOML strings in tests.

---

## 6. Testing Pyramid, Visual Audits & Quality Gates

### 4-Layer Testing Pyramid

| Tier | Scope & Crate | Tooling & Invariants | Speed / CI Requirement |
| :--- | :--- | :--- | :--- |
| **1. Unit & Property Tests** | `clustivo-types`, `clustivo-platform`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`, `clustivo-i18n`, `clustivo-gui --no-default-features` | `cargo nextest` + `proptest`: K8s `Quantity` math, Filter DSL parser/eval, Helm double-b64+gzip+zip-bomb cap, all `CLV-xxx` sanitizer rules, 4 topology layouts + Kind Bridging + Blast Radius, static NetworkPolicy reachability, RBAC tree, `alacritty_terminal` damage grid, PEM key formats (PKCS#1/PKCS#8/SEC1/CRLF), 100% i18n key parity, `GuiState` transitions. | <10 s · Required on every PR |
| **2. Headless GUI Layout & Visual Audits** | `clustivo-gui` (`tests/visual_layout_audit.rs` + `src/preview.rs`) backed by **`MockCoreBackend`** | Zero GPU / zero display! Runs `rune::Runtime::new` across viewports (`960×620`, `1280×820`, `1728×1117@2x`, `1920×1080@2x`), Dark/Light/HighContrast/K9sDense, and `ui_font_scale = 1.15` on an 8 MiB stack thread. Asserts: `toolbar_count == 1`, zero horizontal overflows, zero text overlaps, zero traffic-light overlaps, non-empty trees. Exports pure-CPU PNG screenshots via **`CpuPainter`** for every scene (`overview`, `workloads`, `inspector_drawer`, `logs_dock`, `terminal_dock`, `yaml_diff`, `helm_releases`, `sanitizer`, `topology_map`, `capacity_matrix`, `command_palette`). | <25 s · Required on every PR |
| **3. Offline Fake-API Integration Tests** | `clustivo-core` + `clustivo-k8s` against **`fakekube`** (`test-support`) | Real `RealCoreBackend` + real `kube::Client` over loopback HTTP/WS against `fakekube`: multi-cluster connect, auth-expired `SignInNeeded` transition, aggregated Discovery, chunked watch + `410 Gone` delta reconnect, 1-SSAR / per-ns SSRR RBAC, Control Plane `NotVisible` handling, Pod log stream fan-in, WebSocket `exec`, Service `EndpointSlice` port-forward rebind, SSA dry-run & apply, Helm secret decoding, Read-Only safety rejection. | <15 s · Required on every PR |
| **4. Live Cluster & Xvfb GUI Smoke** | `scripts/audit/gui_smoke.sh` + optional `k3d` / `kwok` live smoke | Runs binary `--list-scenes`, `--scene <name> --tree --snap` (using Mesa Lavapipe ICD on Linux CI), 4s `xvfb-run` live window boot. Optional `k3d` (`v5.9.0` installed locally) real cluster smoke test (`CLUSTIVO_LIVE_K3D=1`) & `kwok` 5,000-pod perf benchmark. | CI `gui-smoke` job; `k3d` nightly/manual |

### Single-Source-of-Truth Verification Gate (`scripts/audit/verify.sh` / `mise run verify`)

Following Broomie's convention, missing host tools print `SKIP:` and exit **`77`** (never `0`):
1. `cargo fmt --all -- --check` + `taplo format --check`
2. `typos`
3. `cargo clippy --locked --workspace --all-targets -- -D warnings` + `cargo clippy -p clustivo-gui --no-default-features --all-targets -- -D warnings`
4. `cargo build --workspace --locked` + headless `clustivo-gui --no-default-features`
5. `cargo nextest run --workspace --locked --profile ci` + headless `clustivo-gui --no-default-features`
6. `cargo deny check` + `cargo audit` + `cargo machete`
7. `scripts/audit/gui_smoke.sh` (scenes + tree JSON + PNG snapshots + Xvfb live boot)
8. `scripts/audit/macos_check.sh` (`aarch64-apple-darwin` via `zig`) & `scripts/audit/windows_check.sh` (`x86_64-pc-windows-gnu`)

---

## 7. Phase 3 Parallel Implementation Plan (M1 Execution Tracks)

Designed so **6 parallel engineering tracks** execute concurrently with **zero overlapping file ownership**, converging cleanly onto a compiling, tested, visually verified **Clustivo M1** binary.

### Track Dependency Graph

```mermaid
flowchart LR
    T0["Track 0: Scaffold & Foundation\n(Root configs, clustivo-types, clustivo-platform, clustivo-i18n)"]

    TA["Track A: K8s Engine & fakekube\n(crates/clustivo-k8s)"]
    TB["Track B: Analysis & Topology\n(crates/clustivo-analysis)"]
    TC["Track C: Helm v3 & Terminal/Logs\n(crates/clustivo-helm, crates/clustivo-terminal)"]
    TD["Track D: Core Orchestrator & Mock\n(crates/clustivo-core — CoreBackend + MockCoreBackend first)"]

    TE["Track E: GUI Shell, Tables & Inspector\n(clustivo-gui: app, theme, state, shell, tables, drawer, yaml/diff, palette)"]
    TF["Track F: GUI Rich Views & Canvases\n(clustivo-gui: pulse, topology_canvas, terminal_canvas, logs, helm, sanitizer, capacity, rbac)"]

    TG["Track G: Integration, Visual Audits & Verification\n(RealCoreBackend wiring, fakekube E2E, visual_layout_audit, CpuPainter PNGs, gui_smoke, k3d smoke)"]

    T0 --> TA
    T0 --> TB
    T0 --> TC
    T0 --> TD

    TD --> TE
    TD --> TF

    TA --> TG
    TB --> TG
    TC --> TG
    TD --> TG
    TE --> TG
    TF --> TG
```

### Exact Track Ownership & Deliverables

| Track | Exclusively Owned Paths | Depends On | Key M1 Deliverables |
| :--- | :--- | :---: | :--- |
| **Track 0: Foundation & Contracts** | Root `Cargo.toml`, `rust-toolchain.toml`, `mise.toml`, `rune.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml`, `.cargo/config.toml`, `.config/nextest.toml`, `crates/clustivo-types/**`, `crates/clustivo-platform/**`, `crates/clustivo-i18n/**`, stub `Cargo.toml`/`src/lib.rs` for remaining 6 crates | *(none)* | Workspace compiles & passes `cargo check --workspace` immediately; complete DTOs, `Quantity` parser, `ColumnFilterExpr` DSL parser/eval + tests, `StandardPaths`, `KeychainBackend` + mock, SQLite WAL + atomic TOML `LocalStore`, OS process helpers, `clustivo-i18n` `en` tables. |
| **Track A: K8s Engine & `fakekube`** | `crates/clustivo-k8s/**` | Track 0 | `KubeconfigCatalog` + `notify` watch, `ClusterPool` + `ClusterSession`, aggregated `DiscoveryCache`, subscription-driven `DynamicObject` `WatchManager` (thin list projection, 2k chunks, delta reconnect, 16-ns cap, `DerivedPodHealth`), `RbacEvaluator` (1-SSAR / per-ns SSRR), `ControlPlaneProber` (`NotVisible`-aware), `MetricsClient` (`metrics.k8s.io`), resilient `PortForwardManager` (Service `EndpointSlice` rebind), SSA dry-run/apply, exec/logs streams, and full in-process `fakekube` HTTP/WS server + unit/integration tests. |
| **Track B: Pure-Rust Analysis & Topology** | `crates/clustivo-analysis/**` | Track 0 | `SanitizerEngine` (20+ `CLV-xxx` rules, 0–100% score, suppressions), `PodTriageEngine` (CrashLoop/OOM/ImagePull/Pending), `TopologyBuilder` (`petgraph`, all 4 layouts `Architecture`/`Lanes`/`Grouped`/`Force`, Kind Bridging, 1/2-hop Ego, Blast Radius, >1,500 safeguard), `XRayBuilder`, `ReachabilityEvaluator`, `RbacGraphBuilder`, `CapacityMatrixBuilder` + virtual Node Pools, comprehensive unit test suite. |
| **Track C: Helm v3 & Terminal/Logs** | `crates/clustivo-helm/**`, `crates/clustivo-terminal/**` | Track 0 | Pure-Rust Helm v3 Secret & ConfigMap decoder (64 MiB zip-bomb cap) + `similar` revision diff + tests; `TerminalManager` (`alacritty_terminal` 0.26 damage grid + `portable-pty` local shell w/ isolated temp kubeconfig + ConPTY lifecycle + generic remote stream transport); Stern-style `LogEngine` (bounded ring buffer, 20-stream cap, ANSI SGR spans, SIMD/regex/fuzzy search, JSON inspector, raw-line copy) + tests. |
| **Track D: Core Backend & Deterministic Mock** | `crates/clustivo-core/**` | Track 0 *(Stage 1: trait + `MockCoreBackend` immediately)*; Tracks A/B/C *(Stage 2: `RealCoreBackend` wiring)* | **Stage 1 (unblocks GUI immediately):** `CoreBackend` trait, `SafetyGuard`, rich multi-cluster `MockCoreBackend` (`test-support`). **Stage 2:** Full `RealCoreBackend` wiring `clustivo-k8s` + `clustivo-helm` + `clustivo-analysis` + `clustivo-terminal` + `LocalStore` audit log + `fakekube` end-to-end integration tests. |
| **Track E: GUI Shell, Tables, Inspector & YAML** | `crates/clustivo-gui/Cargo.toml`, `build.rs`, `src/main.rs`, `src/lib.rs`, `src/theme.rs`, `src/state/**`, `src/widgets.rs`, `src/app/**`, `src/components/**`, `src/views/{mod,shell,catalog,resources,inspector,yaml_diff,command_palette,hotkeys}.rs` | Track D (Stage 1) | Complete Rune app bootstrap (`aws_lc_rs` default provider, single instance, headless preview flag), `GuiHost`/`GuiState`/`GuiTaskManager` (60 ms batching), 4 Themes (`Adaptive`, `StudioLight`, `HighContrast`, `K9sDense`), Hotbar + 64 px collapsible Sidebar + Toolbar + Multi-Tab/Split/Dock + Command Palette (`Cmd/Ctrl+K`) + k9s `:command` + hotkeys + `?` cheat sheet, virtualized 100k+ `Table` + Property Filter DSL + Error Zoom + Worst-Pod `HoverCard`, Inspector Drawer w/ **Minimize-to-Dock**, YAML `CodeEditor` + `DiffView` + SSA Dry-Run/Apply + Secret reveal + Scale/Restart/Delete/Force Finalize dialogs. |
| **Track F: GUI Rich Operational Views & Canvases** | `crates/clustivo-gui/src/views/{pulse,topology_canvas,xray,logs,terminal_canvas,port_forwards,helm,sanitizer,capacity,rbac}.rs` | Track E *(only trait/state definitions — or coordinate view registration in `views/mod.rs`)* | Control Plane Health Strip + Triage-First Cluster Pulse, GPU 4-Layout Topology Map (`ZoomPan` + `canvas_with` + Ego Map + Blast Radius), XRay Tree, Stern Multi-Pod Logs dock/tab view, GPU `alacritty_terminal` cell grid renderer + input/resize wiring, Port-Forward Manager (`:pf`), Helm v3 Release + Revision Diff view, Cluster Sanitizer (0–100% dashboard + findings), Unified Capacity Matrix (`kube-capacity`) + Node Pool bars, RBAC Subject Tree. |
| **Track G: Integration, Visual Audits & CI Gates** | `crates/clustivo-gui/src/preview.rs`, `crates/clustivo-gui/tests/visual_layout_audit.rs`, `crates/clustivo-core/tests/fakekube_e2e.rs`, `scripts/audit/**`, `assets/**` | Tracks D, E, F | Wires all 11 preview scenes (`overview`, `workloads`, `inspector_drawer`, `logs_dock`, `terminal_dock`, `yaml_diff`, `helm_releases`, `sanitizer`, `topology_map`, `capacity_matrix`, `command_palette`), runs automated `Runtime` layout audits (zero overlaps/overflows across viewports & themes), generates & visually inspects `CpuPainter` PNG screenshots, runs `fakekube` E2E + `gui_smoke.sh` (Xvfb + Lavapipe) + optional live `k3d` smoke test + `verify.sh` full gate. |

> **Zero-Collision Rule for Track E & Track F:** Track E owns `views/mod.rs` and `state/` structs; Track F implements pure view functions `pub fn view_<screen><S: GuiHost>(host: &S, k: &Kit, dispatch: DispatchFn<S>, layer: &mut Vec<El>) -> El` in its dedicated module files (`views/{pulse,topology_canvas,xray,logs,terminal_canvas,port_forwards,helm,sanitizer,capacity,rbac}.rs`), cleanly registered by Track E/G in `views/mod.rs`.

### M1 Acceptance Criteria (Definition of Done)

Clustivo M1 is **DONE** only when **every** criterion below passes with zero warnings or waivers:

1. **Clean Build & Lint Gate:** `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo clippy -p clustivo-gui --no-default-features --all-targets -- -D warnings`, `cargo deny check`, and `cargo machete` all exit `0`.
2. **Full Offline Test Suite Passes:** `cargo nextest run --workspace --locked --profile ci` AND `cargo nextest run -p clustivo-gui --no-default-features` pass 100%, including:
   - Pure-Rust unit tests across all 9 crates (`Quantity`, Filter DSL, Helm v3 decoder + zip-bomb guard, Sanitizer rules, 4-layout Topology + Kind Bridging + Blast Radius, Reachability, RBAC tree, `LogEngine`, `TerminalManager`, i18n parity).
   - Full `RealCoreBackend` ↔ `fakekube` HTTP/WS integration tests (multi-cluster watch, `SignInNeeded` state, SSA dry-run/apply, Read-Only guard rejection, logs, WebSocket exec, Service port-forward rebind, RBAC SSAR/SSRR, Control Plane `NotVisible`).
3. **Headless Layout Audits & Visual Verification Pass:**
   - `visual_layout_audit` passes with zero horizontal overflows, zero text/traffic-light overlaps, and `toolbar_count == 1` across `960×620`, `1280×820`, `1728×1117@2x`, Dark/Light/HighContrast/K9sDense, and `ui_font_scale = 1.15`.
   - `CpuPainter` renders PNG screenshots for all 11 M1 preview scenes, visually verified crisp and artifact-free.
   - `scripts/audit/gui_smoke.sh` passes `--list-scenes`, `--tree`, `--snap`, and 4-second `xvfb-run` live boot.
4. **Live Cluster Smoke Verification:** Booting Clustivo against a local `k3d` cluster (or real kubeconfig) connects cleanly, displays Control Plane Health + Nodes + Pods + Deployments + CRDs, streams live Pod logs, opens an interactive Pod `exec` shell, creates a working Port-Forward, decodes a Helm release, runs the Sanitizer, renders the Topology Map, and previews a `--dry-run=All` YAML diff without panics or console errors.
5. **Cross-Target Typecheck Verification:** `aarch64-apple-darwin` (via `zig`) compiles cleanly with zero `#[cfg(target_os = "macos")]` errors.

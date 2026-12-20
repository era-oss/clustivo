# Clustivo `F-20` P0 Engineering Specification (`v0.1.0` Contract)

> **Status:** Locked `v0.1.0` engineering contract (post-`/grill-me` approval)
> **Scope:** `F-20.1`–`F-20.8` (8 Global P0 features) integrated alongside `F-01`–`F-17`, `F-18` (Error Logs), and `F-19` (Always Keep-Alive User-Space Daemon)
> **Companion Specs:** [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) · [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) · [AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md) · [research-global-gap-round2.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-global-gap-round2.md) · [research-broomie-daemon.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-broomie-daemon.md)
> **New External Crates Required:** **0** (all 8 features reuse locked workspace dependencies only)

---

## 1. User-Approved `/grill-me` Decisions (Locked Verbatim)

1. **`v0.1.0` Scope (134 features / 20 pillars):** `F-01`–`F-17` + `F-18` (Error Logs) + `F-19` (User-Space Daemon) + `F-20.1`–`F-20.8` (all 8 P0 global features from [research-global-gap-round2.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/research-global-gap-round2.md)). P1/P2 (`F-21`–`F-22`) stay cleanly documented in the roadmap as `v0.2.0`.
2. **`F-19` User-Space Daemon Default:** **Always Keep-Alive** (`daemon_enabled = true`, `daemon_keep_alive_on_close = true` by default) — stays alive after GUI closes for instant warm reopen & CLI sharing, stopping cleanly ONLY on explicit Stop / Quit All / `clustivo daemon stop`, or automatically via `prepare_daemon_for_self_update` before auto-update.
3. **Strict `SafetyGuard` Guardrails for `F-20`:**
   - **`F-20.8` Break-Glass Prod Unlock:** Requires typing cluster name + choosing duration (`5m` / `15m` / `30m`, default `15m`), renders live countdown pill in toolbar, auto-relocks when timer expires, writes both unlock & relock events to SQLite audit trail, and **NEVER bypasses `global_read_only`**.
   - **`F-20.2` Orphan Sweeper Delete:** Selective delete automatically exports a clean YAML backup bundle locally before deleting + requires typed confirmation on Prod clusters.
   - **`F-20.5` In-Place Pod Vertical Resize (`pods/resize`):** Mandatory `--dry-run=server` diff preview + container `resizePolicy` impact (`NotRequired` vs `RestartContainer`) before applying + Prod confirmation + SQLite audit log.
4. **Verification Contract:** Delta adversarial code review on `F-18`/`F-19`/`F-20` + extended live 2-node `k3d` (`v1.35.5+k3s1`) E2E (testing live Daemon, Error Logs, and `F-20` incl. real `pods/resize` on K8s 1.35!) + 100% green cross-platform CI before tagging `v0.1.0`.

---

## 2. Strict 9-Crate Acyclic DAG & Layering Contract

All `F-20` code strictly preserves Clustivo's crate DAG:

- **Layer 0 (`clustivo-types`):** Pure DTOs + `CoreCommand`/`CoreEvent` variants (zero `tokio`, `kube`, `rusqlite`, `rune`).
- **Layer 0.5 (`clustivo-platform`):** Safe `0o600` symlink-refusing local YAML backup bundle writer (`F-20.2`) + `AppConfig` persistence for `cluster_workspaces` (`F-20.8`). Zero schema bump required — `audit_log` already exists in SQLite schema v3!
- **Layer 1 (`clustivo-analysis`):** **100% pure in-memory, zero `tokio`/I/O.** Houses `blame.rs`, `orphans.rs`, `policy_reports.rs`, `attack_paths.rs`, `startup_waterfall.rs`, `incidents.rs`, plus targeted extensions to `webhooks.rs`, `triage.rs`, `capacity.rs`, `rightsizing.rs`, and `sweep.rs`.
- **Layer 1 (`clustivo-k8s`):** Never imports `clustivo-analysis`, `clustivo-helm`, `clustivo-terminal`, or `clustivo-core`. Adds `pods/resize` subresource `PATCH`, `VolumeAttributesClass` / `ServiceCIDR` / `IPAddress` / `wgpolicyk8s.io` / `constraints.gatekeeper.sh` / `MutatingAdmissionPolicy` discovery & fetch helpers, and reuses existing kubelet volume stats + Prometheus fallback.
- **Layer 2 (`clustivo-core`):** Enforces `SafetyGuard` (zero `rune`/`clustivo-i18n`), implements handlers in `RealCoreBackend` + deterministic seeded parity in `MockCoreBackend`, and classifies every new `CoreCommand` exhaustively in `DaemonCoreBackend::is_idempotent_retryable_command` (`F-19`).
- **Layer 2.5 (`clustivo-i18n`):** 100% EN + VI `MsgKey` and placeholder parity in `crates/clustivo-i18n/src/tables.rs`.
- **Layer 3 (`clustivo-gui`):** Views, drawers, dialogs, k9s aliases, keyboard shortcuts, and `960x620` narrow-pane wrapping compliance across both default (`rune-ui`) and `--no-default-features` builds.

---

## 3. Layer 0 Contracts (`crates/clustivo-types`)

### 3.1 New & Extended DTOs

#### `F-20.1` — `crates/clustivo-types/src/ops.rs`
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlBlameLine {
    pub line_no: u32,
    pub manager: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subresource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_epoch_ms: Option<i64>,
    pub field_path: String,
    #[serde(default)]
    pub conflict: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldManagerSummary {
    pub manager: String,
    pub operation: String,
    pub line_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_epoch_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YamlBlameReport {
    pub key: ObjectKey,
    pub canonical_yaml: String,
    #[serde(default)]
    pub lines: Vec<YamlBlameLine>,
    #[serde(default)]
    pub managers: Vec<FieldManagerSummary>,
    #[serde(default)]
    pub conflict_paths: Vec<String>,
}
```

#### `F-20.2` — `crates/clustivo-types/src/sanitizer.rs`
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanedResourceEntry {
    pub key: ObjectKey,
    pub category: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimable_storage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<i64>,
    #[serde(default)]
    pub suppressed_by_annotation: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSweepReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub entries: Vec<OrphanedResourceEntry>,
    #[serde(default)]
    pub counts_by_kind: BTreeMap<String, usize>,
    pub total_reclaimable_bytes: u64,
    pub scanned_at_epoch_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanDeleteResult {
    pub backup_bundle_path: String,
    #[serde(default)]
    pub deleted_keys: Vec<ObjectKey>,
    #[serde(default)]
    pub failed: Vec<(ObjectKey, String)>,
}
```

#### `F-20.3` — `crates/clustivo-types/src/intelligence.rs`
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReportResult {
    Pass,
    Fail,
    #[default]
    Warn,
    Error,
    Skip,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReportFinding {
    pub report_name: String,
    pub policy: String,
    pub rule: String,
    /// e.g. `"kyverno"`, `"trivy"`, `"kubescape"`, `"falco"`, `"gatekeeper"`.
    pub source: String,
    pub category: String,
    pub severity: SecuritySeverity,
    pub result: PolicyReportResult,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_epoch_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReportSummary {
    pub cluster_id: ClusterId,
    pub pass_count: usize,
    pub fail_count: usize,
    pub warn_count: usize,
    pub error_count: usize,
    pub skip_count: usize,
    #[serde(default)]
    pub findings: Vec<PolicyReportFinding>,
    #[serde(default)]
    pub detected_sources: Vec<String>,
    pub scanned_at_epoch_ms: i64,
}
```
Extend existing `WebhookKind` in `crates/clustivo-types/src/intelligence.rs` with:
- `MutatingAdmissionPolicy`
- `MutatingAdmissionPolicyBinding`

#### `F-20.4` — `crates/clustivo-types/src/intelligence.rs` & `src/topology.rs`
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathRiskTag {
    #[default]
    PublicEntrypoint,
    HostEscape,
    PrivilegedSa,
    ClusterEscalation,
    SecretReadAccess,
    CloudIamRole,
    NoEgressNetPol,
    CriticalCve,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathChain {
    pub id: String,
    pub severity: SecuritySeverity,
    /// Weighted risk score (`0..=100`).
    pub score: u8,
    #[serde(default)]
    pub hops: Vec<ObjectKey>,
    #[serde(default)]
    pub risk_tags: Vec<AttackPathRiskTag>,
    pub summary: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub chains: Vec<AttackPathChain>,
    #[serde(default)]
    pub tags_by_object: BTreeMap<String, Vec<AttackPathRiskTag>>,
    pub scanned_at_epoch_ms: i64,
}

// In crates/clustivo-types/src/topology.rs:
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyOverlayMode {
    #[default]
    Standard,
    DevSecAttackSurface,
}
```

#### `F-20.5` — `crates/clustivo-types/src/ops.rs` & `src/resource.rs`
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRoleKind {
    #[default]
    Main,
    Init,
    /// Kubernetes 1.33 GA native sidecar (`initContainers` with `restartPolicy: Always`).
    Sidecar,
    Ephemeral,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerResizePolicy {
    #[default]
    NotRequired,
    RestartContainer,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodContainerResizeSpec {
    pub container_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<String>,
    #[serde(default)]
    pub cpu_restart_policy: ContainerResizePolicy,
    #[serde(default)]
    pub memory_restart_policy: ContainerResizePolicy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodResizePreview {
    pub key: ObjectKey,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    pub before_yaml: String,
    pub after_yaml: String,
    pub will_restart_containers: Vec<String>,
    #[serde(default)]
    pub no_restart_containers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_status_resize: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodResizeStatus {
    pub key: ObjectKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_resize: Option<String>, // Proposed | InProgress | Deferred | Infeasible
    #[serde(default)]
    pub allocated_resources: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub conditions: Vec<String>,
}
```

#### `F-20.6` — `crates/clustivo-types/src/sanitizer.rs` & `src/topology.rs`
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodStartupPhase {
    /// Scheduling | VolumeAttach | ImagePull | InitContainers | ContainerStart | ReadinessProbe | Ready
    pub phase_name: String,
    pub start_epoch_ms: i64,
    pub duration_ms: u64,
    pub detail: String,
    pub bottleneck: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodStartupWaterfall {
    pub key: ObjectKey,
    pub total_duration_ms: u64,
    pub is_ready: bool,
    #[serde(default)]
    pub phases: Vec<PodStartupPhase>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub id: String,
    pub severity: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_candidate: Option<ObjectKey>,
    pub title: String,
    pub first_seen_epoch_ms: i64,
    pub last_seen_epoch_ms: i64,
    #[serde(default)]
    pub affected_resources: Vec<ObjectKey>,
    #[serde(default)]
    pub alert_names: Vec<String>,
    pub warning_event_count: usize,
    #[serde(default)]
    pub summary: String,
}
```

#### `F-20.7` — `crates/clustivo-types/src/metrics.rs`
```rust
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PvcDiskUsageRow {
    pub pvc_key: ObjectKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_attributes_class: Option<String>,
    pub allow_expansion: bool,
    pub capacity_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inodes_used_percent: Option<f64>,
    pub source: MetricsSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}
```

#### `F-20.8` — `crates/clustivo-types/src/config.rs` & `src/ops.rs`
```rust
// In crates/clustivo-types/src/config.rs:
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterWorkspaceDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub cluster_ids: Vec<ClusterId>,
    #[serde(default)]
    pub default_namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_hex: Option<String>,
}
// Add to AppConfig:
// #[serde(default)]
// pub cluster_workspaces: Vec<ClusterWorkspaceDef>,

/// Allowed time-boxed Break-Glass Prod unlock durations (`F-20.8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakGlassDuration {
    Minutes5,
    #[default]
    Minutes15,
    Minutes30,
}

impl BreakGlassDuration {
    pub const ALL: [Self; 3] = [Self::Minutes5, Self::Minutes15, Self::Minutes30];
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        match self {
            Self::Minutes5 => 300,
            Self::Minutes15 => 900,
            Self::Minutes30 => 1_800,
        }
    }
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Minutes5 => "5m",
            Self::Minutes15 => "15m",
            Self::Minutes30 => "30m",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassUnlockState {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub unlocked_at_epoch_ms: i64,
    pub expires_at_epoch_ms: i64,
    pub duration: BreakGlassDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// In crates/clustivo-types/src/ops.rs:
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSearchQuery {
    pub expr: String,
    #[serde(default)]
    pub cluster_ids: Vec<ClusterId>,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSearchHit {
    pub cluster_id: ClusterId,
    pub key: ObjectKey,
    pub status: String,
    pub health: HealthLevel,
    #[serde(default)]
    pub matched_fields: Vec<String>,
}
```

### 3.2 `CoreCommand` & `CoreEvent` Contract Matrix

| Feature | `CoreCommand` Variant | `is_cluster_mutation()` | `target_cluster_id()` | `DaemonCoreBackend` Idempotent Retry? | Paired `CoreEvent` |
| :---: | :--- | :---: | :---: | :---: | :--- |
| `F-20.1` | `ComputeYamlBlame { key }` | `false` | `Some(&key.cluster_id)` | `true` | `YamlBlameReady(YamlBlameReport)` |
| `F-20.2` | `ScanOrphanedResources { cluster_id, namespace, include_kinds }` | `false` | `Some(cluster_id)` | `true` | `OrphanedResourcesReady(OrphanSweepReport)` |
| `F-20.2` | `DeleteOrphanedResources { cluster_id, keys, confirmation_name }` | **`true`** | `Some(cluster_id)` | **`false`** | `OrphanedResourcesDeleted(OrphanDeleteResult)` |
| `F-20.3` | `InspectPolicyReports { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `PolicyReportsReady(PolicyReportSummary)` |
| `F-20.4` | `AnalyzeAttackPaths { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `AttackPathsReady(AttackPathReport)` |
| `F-20.5` | `PreviewResizePodInPlace { key, container_resizes }` | `false` | `Some(&key.cluster_id)` | `true` | `PodResizePreviewReady(PodResizePreview)` |
| `F-20.5` | `ResizePodInPlace { key, container_resizes, confirmation_name }` | **`true`** | `Some(&key.cluster_id)` | **`false`** | `PodResizeApplied(PodResizeStatus)` |
| `F-20.5` | `UpdatePvcVolumeAttributesClass { key, class_name, confirmation_name }` | **`true`** | `Some(&key.cluster_id)` | **`false`** | `MutationSucceeded { .. }` |
| `F-20.6` | `ComputePodStartupWaterfall { key }` | `false` | `Some(&key.cluster_id)` | `true` | `PodStartupWaterfallReady(PodStartupWaterfall)` |
| `F-20.6` | `BuildIncidents { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `IncidentsReady(Vec<CorrelatedIncident>)` |
| `F-20.7` | `ComputePvcDiskUsage { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `PvcDiskUsageReady(Vec<PvcDiskUsageRow>)` |
| `F-20.8` | `SaveClusterWorkspace(ClusterWorkspaceDef)` | `false` | `None` | **`false`** | `ClusterWorkspacesUpdated(Vec<ClusterWorkspaceDef>)` |
| `F-20.8` | `DeleteClusterWorkspace { workspace_id }` | `false` | `None` | **`false`** | `ClusterWorkspacesUpdated(Vec<ClusterWorkspaceDef>)` |
| `F-20.8` | `GlobalSearchAcrossClusters(GlobalSearchQuery)` | `false` | `None` | `true` | `GlobalSearchResults(Vec<GlobalSearchHit>)` |
| `F-20.8` | `UnlockClusterTemporarily { cluster_id, confirmation_name, duration, reason }` | `false` | `Some(cluster_id)` | **`false`** | `BreakGlassStateUpdated(Vec<BreakGlassUnlockState>)` |
| `F-20.8` | `RelockCluster { cluster_id }` | `false` | `Some(cluster_id)` | **`false`** | `BreakGlassStateUpdated(Vec<BreakGlassUnlockState>)` |

---

## 4. Layer 0.5 (`clustivo-platform`)

- **`crates/clustivo-platform/src/backup.rs` (new small helper, re-exported in `lib.rs`):**
  - `write_orphan_backup_bundle(backups_dir: &Path, cluster_id: &str, yaml_bundle: &str, now_ms: i64) -> Result<PathBuf, AppError>`
  - Writes to `<state_dir>/backups/orphans-<sanitized_cluster>-<now_ms>.yaml` atomically (`0o700` parent dir, `0o600` file, symlink-refusing, prunes oldest files beyond 50 bundles).
  - Never interpolates raw `Path::display()` into TOML/JSON; returns canonicalized `PathBuf`.
- **`crates/clustivo-platform/src/store.rs`:** No SQLite schema migration required! Break-glass unlock & relock events, orphan deletions, and `pods/resize` mutations all reuse the existing `audit_log` table (`SCHEMA_VERSION = 3`). `cluster_workspaces` persists cleanly in `config.toml` via `#[serde(default)]`.

---

## 5. Layer 1 Pure Analysis (`crates/clustivo-analysis`, Zero `tokio`/I/O)

| Module | Public Functions | Key Semantics |
| :--- | :--- | :--- |
| `src/blame.rs` (`F-20.1`) | `compute_yaml_blame(key: &ObjectKey, raw_object_json: &Value) -> YamlBlameReport` | Walks `metadata.managedFields[*].fieldsV1` (`f:`, `k:{...}`, `v:`, `.: {}`) alongside deterministic canonical YAML rendering (stripping `managedFields` itself from displayed lines). Attributes each line to manager/operation/subresource/timestamp and flags paths claimed by `>1` `Apply` manager as conflicts. |
| `src/orphans.rs` (`F-20.2`) | `scan_orphaned_resources(snapshot: &ClusterSnapshot, namespace: Option<&str>, include_kinds: &[String], now_ms: i64) -> OrphanSweepReport` | Cross-references 20+ kinds (`Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `ConfigMap`, `Secret`, `Service`, `Ingress`, `HTTPRoute`, `PVC`, `PV`, `StorageClass`, `HPA`, `PDB`, `NetworkPolicy`, `ServiceAccount`, `Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `PriorityClass`, `CRD`). Honors `kor/used: "true"` and `clustivo.dev/keep: "true"` annotations (recorded with `suppressed_by_annotation: true`, excluded from default delete selection). |
| `src/policy_reports.rs` (`F-20.3`) | `parse_policy_reports(snapshot: &ClusterSnapshot, raw_reports: &[Value], now_ms: i64) -> PolicyReportSummary` | Parses `wgpolicyk8s.io/v1alpha2` `PolicyReport`/`ClusterPolicyReport` and Gatekeeper `Constraint` `status.violations`. Indexes findings by target `ObjectKey` string for instant Inspector Drawer lookups. |
| `src/webhooks.rs` (`F-20.3`) | Extend `analyze_webhook_objects` | Recognizes `MutatingAdmissionPolicy` & `MutatingAdmissionPolicyBinding`, surfacing CEL expression summaries, `failurePolicy`, and `matchConditions` risks. |
| `src/attack_paths.rs` (`F-20.4`) | `analyze_attack_paths(snapshot: &ClusterSnapshot, topology: &TopologyGraph, reachability: &ReachabilityMatrix, rbac: &RbacSubjectTree, cloud_iam: &CloudIamReport, security: &[SecurityReportSummary], now_ms: i64) -> AttackPathReport` | Composes the existing 5 pure-Rust analyzers into ranked toxic-combination chains (`PublicEntrypoint` → `HostEscape`/`CriticalCve` → `PrivilegedSa`/`ClusterEscalation`/`SecretReadAccess`/`CloudIamRole` → `NoEgressNetPol`). Caps chains deterministically at top 100 sorted by `(score DESC, id ASC)`. |
| `src/triage.rs` & `src/rightsizing.rs` (`F-20.5`) | `classify_container_role(is_init: bool, restart_policy: Option<&str>, is_ephemeral: bool) -> ContainerRoleKind`; extend `triage_pod` for `status.resize` (`Infeasible`/`Deferred`) | `initContainers` with `restartPolicy == Some("Always")` return `ContainerRoleKind::Sidecar`. Flags stalled/infeasible in-place resizes clearly. |
| `src/startup_waterfall.rs` (`F-20.6`) | `compute_pod_startup_waterfall(key: &ObjectKey, pod_json: &Value, events: &[Value]) -> PodStartupWaterfall` | Correlates `metadata.creationTimestamp`, `status.conditions` (`PodScheduled`, `Initialized`, `ContainersReady`, `Ready`), container `startedAt`/`finishedAt`, and `Pulling`/`Pulled`/`Created`/`Started` Events into ordered phases; marks the single longest non-trivial phase as `bottleneck = true`. |
| `src/incidents.rs` (`F-20.6`) | `build_correlated_incidents(snapshot: &ClusterSnapshot, topology: &TopologyGraph, alerts: &[PrometheusAlert], events: &[Value], now_ms: i64) -> Vec<CorrelatedIncident>` | Clusters warning events, firing Prometheus alerts, and unhealthy workloads sharing a 10-minute window and `TopologyGraph` owner/service/node edges, picking the highest-indegree/earliest failing node as `root_candidate`. |
| `src/capacity.rs` (`F-20.7`) | `compute_pvc_disk_usage(snapshot: &ClusterSnapshot, kubelet_stats: &[KubeletNodeStats], prom_volume_bytes: &[(String, String, u64, u64, Option<f64>)]) -> Vec<PvcDiskUsageRow>` | Joins `PVC` + `PV` + `StorageClass` (`allowVolumeExpansion`, `volumeAttributesClass`) + mounted `Pod` + `Node` + kubelet volume stats (falling back to Prometheus `kubelet_volume_stats_*`), sorted by `used_percent DESC` (unknown last). |
| `src/sweep.rs` (`F-20.8`) | `global_search_snapshots(snapshots: &[&ClusterSnapshot], query: &GlobalSearchQuery) -> Vec<GlobalSearchHit>` | Reuses `ColumnFilterExpr` (`F-03.2`) + fast substring matching across all connected cluster snapshots and cached kinds (bounded by `query.limit`, default 200). |

---

## 6. Layer 1 Kubernetes API Contracts (`crates/clustivo-k8s`)

| Feature | Module | Exact Kubernetes API Call / Fallback |
| :---: | :--- | :--- |
| `F-20.3` | `src/webhooks.rs` + `src/discovery.rs` | List `wgpolicyk8s.io/v1alpha2` (`policyreports`, `clusterpolicyreports`) and `constraints.gatekeeper.sh/*` when discovered. List `admissionregistration.k8s.io/v1beta1` (fallback `v1alpha1`) `mutatingadmissionpolicies` & `mutatingadmissionpolicybindings`. Gracefully degrade on `403`/`404`. |
| `F-20.5` | `src/mutations.rs` | **`preview_and_apply_pod_resize(client, key, resizes, dry_run)`:** Builds container `resources` patch body and executes `PATCH /api/v1/namespaces/{ns}/pods/{name}/resize` (`application/strategic-merge-patch+json` with `?dryRun=All` for mandatory preview and without `?dryRun` for apply). Extracts `spec.containers[*].resizePolicy` (`NotRequired` vs `RestartContainer`) and `status.resize` / `status.allocatedResources` / `status.conditions`. Returns clean `supported: false` explanation if API returns `404`/`405` (cluster <1.33 or feature disabled). |
| `F-20.5` | `src/mutations.rs` + `src/discovery.rs` | `update_pvc_volume_attributes_class(client, key, class_name)` patches `spec.volumeAttributesClassName` on PVC (`storage.k8s.io/v1`, fallback `v1beta1`). Discover & list `VolumeAttributesClass` (`storage.k8s.io/v1`) and `ServiceCIDR`/`IPAddress` (`networking.k8s.io/v1`, fallback `v1beta1`). |
| `F-20.7` | `src/metrics.rs` | Reuse existing `nodes/proxy/stats/summary` (`KubeletVolumeStat`) with Prometheus fallback queries `kubelet_volume_stats_capacity_bytes`, `kubelet_volume_stats_used_bytes`, `kubelet_volume_stats_available_bytes`, `kubelet_volume_stats_inodes_used / kubelet_volume_stats_inodes`. Attach graceful per-node RBAC note on `403`. |

---

## 7. Layer 2 Core & `SafetyGuard` Contracts (`crates/clustivo-core`)

### 7.1 Strict `SafetyGuard` Rules (`crates/clustivo-core/src/safety.rs`)

Extend `MutationAction` with:
- `DeleteOrphans { count: usize }` (`"delete_orphans"`)
- `ResizePodInPlace` (`"resize_pod_in_place"`)
- `UpdateVolumeAttributesClass` (`"update_volume_attributes_class"`)

Extend `SafetyGuard` with break-glass state management (shared inside `RealCoreBackend` so GUI and CLI see identical unlock state when running through `F-19` Daemon!):
```rust
// Checked INSIDE SafetyGuard::is_effective_read_only_with_break_glass:
// 1. If config.global_read_only == true -> ALWAYS return true! Break-Glass NEVER bypasses global_read_only!
// 2. If active BreakGlassUnlockState exists for cluster_id AND now_epoch_ms < state.expires_at_epoch_ms -> return false (temporarily unlocked).
// 3. If expired -> prune atomically AND write "break_glass_relock" (reason: "expired") to SQLite audit_log!
// 4. Otherwise fall back to existing SafetyGuard::is_effective_read_only(cluster_id, config).
```

1. **`F-20.8` Break-Glass Prod Unlock (`UnlockClusterTemporarily` / `RelockCluster`):**
   - **Hard Block on `global_read_only`:** Immediately returns `AppError::read_only_blocked("Global Read-Only mode cannot be bypassed by Break-Glass unlock.")`.
   - **Typed Confirmation Required:** `confirmation_name` MUST match the cluster's display name or `cluster_id` (case-sensitive exact match).
   - **Duration:** `BreakGlassDuration::{Minutes5, Minutes15, Minutes30}` (default `Minutes15`).
   - **Auto-Relock Enforcement:** Background tokio timer on `RealCoreBackend` (AND deadline check on every `SafetyGuard` call so even paused UI timers never extend access!) relocks on expiry and emits `CoreEvent::BreakGlassStateUpdated`.
   - **Dual SQLite Audit Trail:** Writes `"break_glass_unlock"` (cluster, duration, expiry, reason) on unlock and `"break_glass_relock"` (cluster, `"manual"` or `"expired"`) on relock into `audit_log`.
2. **`F-20.2` Orphan Sweeper Selective Delete (`DeleteOrphanedResources`):**
   - Blocked whenever cluster is effectively read-only (`global_read_only` or locked Prod).
   - On Production clusters, requires typed `confirmation_name` matching cluster name (or `"DELETE <N>"` — lock to exact cluster name to stay consistent with `F-20.8` and `F-01.7`).
   - **Mandatory Auto-Backup Before Delete:** Fetches full YAML for every selected key (volatile `managedFields` stripped via `Neat` stripping), writes local bundle via `clustivo_platform::backup::write_orphan_backup_bundle(...)` FIRST; if backup write fails, aborts deletion immediately with **0** resources deleted!
   - Executes deletes one-by-one, logs `"delete_orphans"` + backup path into `audit_log`, and returns `OrphanDeleteResult`.
3. **`F-20.5` In-Place Pod Vertical Resize (`PreviewResizePodInPlace` / `ResizePodInPlace`):**
   - `PreviewResizePodInPlace` is read-only (`?dryRun=All`), allowed even in Read-Only mode so operators can plan resizes.
   - `ResizePodInPlace` **ALWAYS** runs a fresh `--dry-run=server` check immediately before live `PATCH`, rejects if read-only, requires **typed Pod name confirmation on Production clusters**, records `"resize_pod_in_place"` with before/after diff + `resizePolicy` impact (`NotRequired` vs `RestartContainer`) into `audit_log`, and applies the patch.

### 7.2 `DaemonCoreBackend` (`F-19`) Compatibility
- Add `DaemonTopic::BreakGlassState` (bit 6, retained snapshot) in `crates/clustivo-core/src/daemon/protocol.rs` (or push via `DaemonTopic::ClusterState` if Wave 1 lands prior to `F-19` integration) so multiple GUI/CLI clients stay synced on Break-Glass countdown expiry.
- Exhaustively classify all 16 new `CoreCommand` variants in `is_idempotent_retryable_command` (no wildcard arm!) matching the table in §3.2.

---

## 8. Layer 2.5 Localization (`crates/clustivo-i18n/src/tables.rs`)

Add `MsgKey` entries with **100% EN + VI key & placeholder parity**:

| Group | Dot Keys (Prefix) | Representative English / Vietnamese Labels |
| :--- | :--- | :--- |
| Blame (`F-20.1`) | `blame.{toggle,manager_filter,conflicts_title,no_managed_fields,op_apply,op_update}` | `Blame` / `Nguồn gốc`, `SSA Conflicts` / `Xung đột SSA` |
| Orphans (`F-20.2`) | `orphans.{nav,title,sweep_btn,reclaimable,backup_notice,delete_selected,confirm_prod_title,kept_annotation}` | `Orphan Sweeper` / `Dọn Tài Nguyên Thừa`, `Backup saved before delete` / `Đã lưu bản sao lưu trước khi xóa` |
| Policy (`F-20.3`) | `policy_reports.{nav,title,pass,fail,warn,source_filter,mutating_admission}` | `Policy Reports` / `Báo Cáo Chính Sách` |
| Attack Paths (`F-20.4`) | `attack_paths.{nav,title,devsec_overlay,public_entrypoint,score,remediation,empty}` | `Attack Paths` / `Đường Tấn Công`, `DevSec Overlay` / `Lớp Phủ DevSec` |
| K8s 1.35 (`F-20.5`) | `resize.{btn,dialog_title,dry_run_preview,policy_no_restart,policy_restart,unsupported,confirm_prod}`, `pod.role_sidecar`, `nav.{volume_attributes_classes,service_cidrs}` | `Resize In-Place` / `Đổi Tài Nguyên Trực Tiếp`, `Sidecar` / `Sidecar`, `RestartContainer` / `Khởi động lại Container` |
| Waterfall & Incidents (`F-20.6`) | `waterfall.{title,total,bottleneck,phase_*}`, `incidents.{title,root_candidate,alerts_count,events_count}` | `Startup Waterfall` / `Tiến Trình Khởi Động`, `Incidents` / `Sự Cố Liên Kết` |
| `df-pv` (`F-20.7`) | `dfpv.{nav,title,used,available,inodes,resize_btn,rbac_fallback}` | `Volume Usage (df-pv)` / `Dung Lượng Ổ Đĩa (df-pv)` |
| Workspaces / Search / Break-Glass (`F-20.8`) | `workspace.{title,new,switch}`, `global_search.{title,placeholder,shortcut}`, `break_glass.{unlock_btn,dialog_title,type_cluster_hint,duration,reason,countdown_pill,relock_now,global_ro_blocked}` | `Unlocked {time} · Re-lock` / `Mở khóa {time} · Khóa lại`, `Break-Glass Unlock` / `Mở Khóa Khẩn Cấp` |

---

## 9. Layer 3 GUI Contracts (`crates/clustivo-gui`)

### 9.1 `ActiveView`, `TaskSlot`, `GuiAction` & Routing

- **New `ActiveView` variants** (updating `ActiveView::ALL`, string round-trip, sidebar Operator/Developer presets, and `views/mod.rs` match):
  - `ActiveView::Orphans` (`nav.orphans`, `"orphans"`)
  - `ActiveView::PolicyReports` (`nav.policy_reports`, `"policy_reports"`)
  - `ActiveView::AttackPaths` (`nav.attack_paths`, `"attack_paths"`)
  - `ActiveView::VolumeUsage` (`nav.volume_usage`, `"dfpv"`)
- **Inline / Existing-View Surfaces (zero sidebar clutter!):**
  - `F-20.1` Blame Gutter → Inspector YAML tab (`views/inspector.rs`) toggle pill
  - `F-20.4` DevSec Overlay → Topology toolbar toggle (`views/topology.rs`)
  - `F-20.5` Resize In-Place Dialog + `Sidecar` badge → Pod Inspector Drawer (`views/inspector.rs`) & Workloads table (`views/table.rs`); `VolumeAttributesClass` & `ServiceCIDR` → Storage / Networking sidebar sub-items routing to `ActiveView::Workloads` with GVK kind selector
  - `F-20.6` Pod Startup Waterfall → Pod Inspector Drawer (`views/inspector.rs`); Incidents Rollup → top of `ActiveView::Pulse` (`views/pulse.rs`) & Events view
  - `F-20.8` Workspace switcher chips → Hotbar (`shell.rs`) & Command Palette; Global Search → modal (`views/palette.rs`, `Cmd/Ctrl+Shift+F`); Break-Glass Countdown Pill → main toolbar (`shell.rs`)
- **New `TaskSlot` variants:** `YamlBlame`, `OrphanSweep`, `OrphanDelete`, `PolicyReports`, `AttackPaths`, `PodResizePreview`, `PodResizeApply`, `PodStartupWaterfall`, `IncidentsBuild`, `PvcDiskUsage`, `GlobalSearch`, `BreakGlassControl`.
- **k9s Command Aliases (`execute_k9s_command` in `state.rs`):**
  - `:blame` → opens Inspector YAML tab with Blame enabled for selected object (or prompts to select an object)
  - `:kor` / `:orphans` → `ActiveView::Orphans` + `ScanOrphanedResources`
  - `:policies` / `:policyreports` → `ActiveView::PolicyReports` + `InspectPolicyReports`
  - `:attackpaths` → `ActiveView::AttackPaths` + `AnalyzeAttackPaths`
  - `:dfpv` → `ActiveView::VolumeUsage` + `ComputePvcDiskUsage`
  - `:find` → opens Cross-Cluster Global Search modal (`Cmd/Ctrl+Shift+F`)
- **Shortcuts Cheat Sheet (`?` in `views/palette.rs`):** Add `Cmd/Ctrl+Shift+F` (Global Search), `:blame`, `:kor`/`:orphans`, `:policies`, `:attackpaths`, `:dfpv`, `:find`.
- **Narrow-Pane `960x620` & Accessibility Rules:** All toolbar/chip bars use `.flex_wrap().shrink().min_w(0.0)`; text labels wrap (`.wrap().w_full().min_w(0.0)`) or truncate (`.truncate().shrink().min_w(0.0)`); Break-Glass countdown pill uses `max_w(180.0)` with high-contrast amber warning badge + AccessKit label; Resize In-Place and Break-Glass dialogs clamp cleanly within `960x620` with vertical scroll.

---

## 10. Non-Overlapping Parallel Implementation Wave Plan

Disjoint file ownership enables parallel execution with zero merge conflicts:

| Wave | Track | Strictly Owned Paths | Dependencies | Gate |
| :---: | :--- | :--- | :---: | :--- |
| **Wave 1** | **Track A: L0 Types & L2.5 i18n** | `crates/clustivo-types/src/{ops,sanitizer,intelligence,topology,metrics,config,command,lib}.rs`<br>`crates/clustivo-i18n/src/tables.rs` | `F-18`/`F-19` Wave 1 landed | `nextest -p clustivo-types -p clustivo-i18n` green; 100% EN/VI parity |
| **Wave 1** | **Track B: L0.5 Backup Helper** | `crates/clustivo-platform/src/{backup.rs,lib.rs}` | None | Symlink-refusal, `0o600`, & prune tests green |
| **Wave 2** | **Track C: L1 Pure Analysis** | `crates/clustivo-analysis/src/{blame,orphans,policy_reports,attack_paths,startup_waterfall,incidents,webhooks,triage,capacity,sweep,lib}.rs` | Wave 1 (Track A) | 100% pure unit tests (`<5s`, zero `tokio`/I/O) |
| **Wave 2** | **Track D: L1 K8s API Calls** | `crates/clustivo-k8s/src/{mutations,discovery,metrics,webhooks,fakekube,lib}.rs` | Wave 1 (Track A) | `fakekube` tests incl. `PATCH .../pods/{name}/resize?dryRun=All`, `VolumeAttributesClass`, `ServiceCIDR`, `wgpolicyk8s.io`, `MutatingAdmissionPolicy` |
| **Wave 3** | **Track E: L2 Core & SafetyGuard** | `crates/clustivo-core/src/{safety,real,real_ops,mock,mock_ops,mock_seed}.rs`<br>`crates/clustivo-core/src/daemon/{protocol,client}.rs` | Wave 1 + Wave 2 | `SafetyGuard` matrix tests (`F-20.2` backup-first abort on error, `F-20.5` mandatory dry-run + Prod confirm + audit, `F-20.8` deadline expiry + dual audit + `global_read_only` block) |
| **Wave 4** | **Track F: L3 Core GUI Wiring & Shell** | `crates/clustivo-gui/src/{state,state_models,task_manager,shell}.rs`<br>`crates/clustivo-gui/src/views/{mod,palette,inspector,topology,pulse,table}.rs` | Wave 3 | k9s aliases, shortcuts, Blame gutter, DevSec overlay, Waterfall, Incidents, Resize modal, Global Search, Break-Glass pill |
| **Wave 4** | **Track G: L3 New Dedicated Views** | `crates/clustivo-gui/src/views/{orphans,policy_reports,attack_paths,volume_usage}.rs`<br>`crates/clustivo-gui/tests/f20_views_audit.rs` | Wave 3 | Sharded `960x620` & `1280x800` EN/VI layout audits (`<15s` each) |
| **Wave 5** | **Track H: Verification & Release Gate** | Read-only review + live `k3d` E2E script | Wave 4 | Delta review + live `k3d v1.35.5+k3s1` E2E + all 5 `AGENTS.md` gates + cross-platform CI green |

---

## 11. `v0.1.0` Verification Contract (Pre-Tag Checklist)

Before tagging `v0.1.0`:
1. **All 5 `AGENTS.md` Workspace Gates Green:**
   ```bash
   mise exec -- cargo fmt --all -- --check
   mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
   mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
   mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
   mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
   ```
2. **Delta Adversarial Code Review:** Focused security & correctness pass covering `F-18` (Error Logs redaction/panic/watermark), `F-19` (IPC auth, SDDL, port-forward persistence, self-update teardown), and `F-20` (`SafetyGuard` invariants for Break-Glass, Orphan auto-backup, and `pods/resize` dry-run gate).
3. **Extended Live 2-Node `k3d` (`v1.35.5+k3s1`) E2E:** Exercise real cluster connection via live `clustivo --daemon` (confirm warm CLI `--snapshot` reuse & port-forward survival across GUI disconnect), real `F-18` error capture into `clustivo.log` + SQLite, and real `F-20` operations including **live `PATCH /api/v1/namespaces/{ns}/pods/{name}/resize` on Kubernetes 1.35**, `managedFields` Blame, Orphan sweep + backup file verification, Pod Startup Waterfall, `df-pv`, and Break-Glass unlock/auto-relock audit trail.
4. **100% Green Cross-Platform CI:** `ubuntu-latest`, `macos-latest`, `windows-latest` matrix green before tagging `v0.1.0`.

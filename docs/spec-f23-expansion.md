# Clustivo `F-23` Opt-In Expansion Engineering Specification (`Pillar 3.21`)

> **Status:** Locked engineering contract — **144 features / 21 pillars** (`F-01`–`F-20` + `F-23.1`–`F-23.10`)
> **Promoted Scope:** `R-01, R-02, R-03, R-05, R-06, R-07, R-08, R-09, R-10, R-12` → **`F-23.1`–`F-23.10`** (`R-04` and `R-11` remain in [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) §5 Future Research Backlog)
> **Companion Specs:** [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md) · [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) · [spec-f20-p0.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/spec-f20-p0.md) · [AGENTS.md](file:///home/oo00spy00oo/Work/Sources/clustivo/AGENTS.md)
> **New External Crates Required:** **0** (100% reuse of already-locked workspace dependencies in [Cargo.toml](file:///home/oo00spy00oo/Work/Sources/clustivo/Cargo.toml))

---

## 1. Architectural Guarantees & Zero-Bloat Posture

Every feature in Pillar `3.21` (`F-23.1`–`F-23.10`) preserves Clustivo's local-first, zero-telemetry, single-binary architecture without exceptions:

1. **Zero New External Crates:** Every subsystem compiles strictly against already-locked workspace dependencies in [Cargo.toml](file:///home/oo00spy00oo/Work/Sources/clustivo/Cargo.toml) (`tokio`, `http`, `serde`, `serde_json`, `serde-saphyr`, `ed25519-dalek`, `rustls`, `rustls-pki-types`, `ureq`, `base64`, `tar`, `zip`, `similar`, `regex`, `petgraph`, `rusqlite`, `toml`, `zeroize`, `which`, `dashmap`, `tokio-util`, plus the locked gzip decoder crate).
   - Only one internal workspace re-export is added in `crates/clustivo-core/Cargo.toml`: `rustls = { workspace = true }` and `rustls-pki-types = { workspace = true }` (both already locked in root `Cargo.toml` / `Cargo.lock`) to support optional native TLS on `clustivo --web-server` (`F-23.2`) via `rustls::ServerConnection` directly over `tokio::net::TcpStream` — zero `tokio-rustls` crate required.
2. **Strict 9-Crate Acyclic DAG (`AGENTS.md`):**
   - **Layer 0 (`clustivo-types`):** Pure DTOs + `CoreCommand`/`CoreEvent` variants (zero `tokio`, `kube`, `rusqlite`, `rune`).
   - **Layer 0.5 (`clustivo-platform`):** Pure-Rust authenticated sync encryption (`sync_crypto.rs`), Local/Git/WebDAV/S3 sync transports (`sync_transport.rs`), OS process helpers (`command_no_window`), and strict argv validators. Zero `kube`, zero `rune`.
   - **Layer 1 (`clustivo-analysis`):** **100% pure in-memory, zero `tokio`, zero I/O, zero `clustivo-platform`.** Retains its exact 3 dependencies (`clustivo-types`, `petgraph`, `serde_json`).
   - **Layer 1 (`clustivo-k8s` & `clustivo-helm`):** Never depend on each other, other Layer 1 crates, or `clustivo-core`.
   - **Layer 2 (`clustivo-core`):** Enforces `SafetyGuard`, hosts `--web-server` HTTP/1.1 + optional TLS engine, CLI bridges, Falco loopback webhook receiver, WASM registry/dispatch, `RealCoreBackend`, `MockCoreBackend`, and `DaemonCoreBackend` classification. Zero `rune`, zero `clustivo-i18n`.
   - **Layer 2.5 (`clustivo-i18n`):** Depends solely on `clustivo-types`; 100% EN + VI key and placeholder parity.
   - **Layer 3 (`clustivo-gui`):** Sole binary crate (`clustivo`), enabling `k8s-openapi/v1_34` and installing `rustls::crypto::aws_lc_rs::default_provider()`. Works cleanly in **both** default (`rune-ui`) AND `--no-default-features` headless builds (including `clustivo --web-server`!).
3. **Strictly Opt-In & Local-First Default:**
   - Zero telemetry, zero mandatory cloud accounts, zero license checks, zero bundled hypervisor (`k0s`/QEMU/Lima), zero Node.js/Electron/WebView runtime.
   - `F-23.1` Team Sync is disabled by default (`enabled = false`); zero plaintext secrets ever leave the machine.
   - `F-23.2` Web Server is never started unless explicitly invoked (`clustivo --web-server` or Settings opt-in), defaults to loopback `127.0.0.1:8787` and read-only mode, and fails closed if `--allow-remote` is passed without authentication.
   - `F-23.3`, `F-23.7`, `F-23.8`, `F-23.9` auto-activate read-only views strictly when *existing* cluster CRDs/metrics/pods are detected or when the user explicitly launches a local CLI bridge/loopback receiver.
   - `F-23.4` generates strictly human-reviewed patches and draft GitOps PRs — **zero silent cluster writes**.
   - Every cluster mutation (`F-23.6` Traffic Intercept/Sniff launch, `F-23.5` `vcluster` targeting a live cluster) honors `SafetyGuard` (`global_read_only`, per-cluster `read_only`, Production typed confirmation, and SQLite `audit_log`).

---

## 2. Feature-to-Crate Traceability & Security Matrix

| ID | Promoted From | Capability Summary | Primary Crates | Default State | Cluster Mutation? | `SafetyGuard` / Security Gate |
| :---: | :---: | :--- | :--- | :---: | :---: | :--- |
| `F-23.1` | `R-01` | Encrypted Team/Org Sync & Shared Spaces (Git / S3 / WebDAV / Local Dir) | `types`, `platform`, `core`, `gui` | Off (`enabled: false`) | No | PBKDF2-HMAC-SHA256 (600k) + HKDF-SHA256 + RFC 8439 ChaCha20 + HMAC-SHA256 EtM; pre-seal sanitization; passphrase in OS Keychain; plugins opt-in only (`SEC-06`) |
| `F-23.2` | `R-02` | Self-Hosted Multi-Tenant Web Mode (`clustivo --web-server`) | `types`, `core`, `gui` | Off (CLI / Settings opt-in) | Only via explicit POST actions when `--web-allow-mutations` | Default `127.0.0.1:8787` + read-only; `--allow-remote` fails closed without auth; DNS-rebinding `Host`/`Origin`/CSRF guards; trusted proxy CIDR for OIDC headers; optional `rustls` TLS; zero external CDN; headless-compatible |
| `F-23.3` | `R-03` | eBPF / Cilium Hubble Relay & L7 Flow Inspector | `types`, `analysis`, `k8s`, `core`, `gui` | Auto-read-only on Prom / opt-in CLI | No | Strict argv validation for `hubble observe --output json` via `command_no_window`; bounded 5,000-flow ring buffer |
| `F-23.4` | `R-05` | Autonomous Optimization & Diff-Gated GitOps PR Generator | `types`, `analysis`, `core`, `gui` | On-demand | No (local Git repo / draft PR only) | Refuses pushing directly to `main`/`master`/`production`; strict Git ref & repo containment validation; draft PR by default; SQLite audit log |
| `F-23.5` | `R-06` | Local K8s Lifecycle (`k3d`/`kind`/`minikube`/`vcluster`) & Cluster API (`CAPI`) | `types`, `analysis`, `k8s`, `core`, `gui` | Auto-detect CLIs / CAPI CRDs | Only `vcluster` on live K8s host | Strict RFC 1123 cluster name regex; zero shell; typed confirm on Delete/Reset; writes Clustivo-managed kubeconfig (never mutates `~/.kube/config`); CAPI view strictly read-only |
| `F-23.6` | `R-07` | Staging Traffic Intercept & Queue/Header Isolation (`MirrorD`/`telepresence`/`kubectl-sniff`) | `types`, `core`, `terminal`, `gui` | On-demand CLI launcher | **Yes** (`is_cluster_mutation = true`) | Blocked in `global_read_only` & cluster `read_only`; Prod requires typed target name confirmation; `MirrorD` `--steal` high-risk warning; strict argv & BPF filter validation; SQLite audit log |
| `F-23.7` | `R-08` | In-Cluster CI/CD Pipelines (Tekton / Argo Workflows) & IDP Status Cards | `types`, `analysis`, `k8s`, `core`, `gui` | Auto-read-only on CRDs / annotations | No | Strictly read-only; IDP deep links validated via `validate_external_url` AND restricted strictly to **`https://` only** |
| `F-23.8` | `R-09` | Live Runtime Security Streams (Falco / Tetragon) + Attack Path Feed | `types`, `analysis`, `k8s`, `core`, `gui` | Auto-read-only on CRDs/pods; opt-in webhook | No | Falcosidekick webhook strictly bound to `127.0.0.1` + Bearer token + 256 KiB cap + 32-conn semaphore; secrets scrubbed; boosts `F-20.4` Attack Paths via `ActiveRuntimeAlert` |
| `F-23.9` | `R-10` | Multi-Cluster Fleet & Federation Controllers (Karmada / OCM / Rancher Fleet) | `types`, `analysis`, `k8s`, `core`, `gui` | Auto-read-only on CRDs | No | Strictly read-only CRD micro-views integrated into Fleet Overview & `:federation`; repo URLs sanitized |
| `F-23.10` | `R-12` | Helm/Kustomize Template Preview, Static Diagnostics & WASM Extension Registry | `types`, `platform`, `analysis`, `helm`, `core`, `gui` | On-demand | No | Zero Node.js/Electron; `helm template`/`kubectl kustomize` via `command_no_window` + `--` guards; WASM SHA-256 + Ed25519 `.minisig` + ABI v1 + read-only capabilities + 64 KiB/256 KiB bounded host dispatch |

---

## 3. Layer 0 Contracts (`crates/clustivo-types`)

To keep existing modules focused and avoid merge conflicts, all new `F-23` DTOs live in a dedicated **`crates/clustivo-types/src/expansion.rs`** module (re-exported in `crates/clustivo-types/src/lib.rs`), with minimal targeted additions to `config.rs`, `intelligence.rs`, `ecosystem.rs`, and `command.rs`.

### 3.1 Targeted Extensions to Existing Type Files

1. **`crates/clustivo-types/src/intelligence.rs`:**
   - Add `ActiveRuntimeAlert` variant to `AttackPathRiskTag` (`F-23.8` feeding `F-20.4`).
2. **`crates/clustivo-types/src/ecosystem.rs`:**
   - Extend `WasmExtensionSummary` with `#[serde(default)] pub sha256_hex: String`, `#[serde(default)] pub enabled: bool`, `#[serde(default)] pub signature_verified: bool`, and `#[serde(default)] pub has_abi_v1_descriptor: bool` (`F-23.10`, backwards-compatible serde defaults).
3. **`crates/clustivo-types/src/config.rs`:**
   - Add to `AppConfig` (all `#[serde(default)]` for zero-breakage legacy config loading):
     - `pub team_sync: TeamSyncConfig` (`F-23.1`)
     - `pub web_server: WebServerConfig` (`F-23.2`)
     - `pub enabled_wasm_extensions: Vec<String>` (`F-23.10`)

### 3.2 New Module: `crates/clustivo-types/src/expansion.rs`

All types implement `Clone + Debug + PartialEq + Serialize + Deserialize` (with secrets wrapped in `RedactedSecret` so `Debug` prints `[REDACTED]`).

#### `F-23.1` — Encrypted Team/Org Sync & Shared Spaces
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TeamSyncBackendKind {
    #[default]
    LocalDirectory {
        path: String,
    },
    GitRepo {
        repo_path: String,
        #[serde(default = "default_git_remote")]
        remote_name: String,
        #[serde(default = "default_git_branch")]
        branch: String,
        #[serde(default)]
        subdir: String,
    },
    WebDav {
        endpoint_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_secret_ref: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
    },
    S3Compatible {
        endpoint_url: String,
        bucket: String,
        region: String,
        #[serde(default)]
        object_prefix: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_access_key_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_secret_key_ref: Option<String>,
        #[serde(default)]
        allow_insecure_http: bool,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub space_id: String,
    #[serde(default)]
    pub space_name: String,
    #[serde(default)]
    pub backend: TeamSyncBackendKind,
    /// Keychain account key holding the team encryption passphrase (never plaintext in TOML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_passphrase_ref: Option<String>,
    /// Explicit opt-in required before synced `plugins.toml` entries are imported (`SEC-06`).
    #[serde(default)]
    pub allow_import_plugins: bool,
    #[serde(default)]
    pub last_synced_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_sha256: Option<String>,
}

/// Sanitized plaintext payload sealed inside an [`EncryptedSyncEnvelope`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TeamSpacePayload {
    pub schema_version: u32,
    pub space_id: String,
    pub space_name: String,
    pub revision: u64,
    pub updated_by_label: String,
    pub updated_at_epoch_ms: i64,
    pub preset_bundle: WorkspacePresetBundle,
    #[serde(default)]
    pub cluster_workspaces: Vec<ClusterWorkspaceDef>,
}

/// Authenticated encrypted envelope persisted on Git / S3 / WebDAV / local shared directories.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSyncEnvelope {
    /// Always `"CLVSYNC1"`.
    pub magic: String,
    /// Always `"pbkdf2-hmac-sha256"`.
    pub kdf: String,
    pub kdf_iterations: u32,
    /// Always `"chacha20-hmac-sha256-etm"`.
    pub cipher: String,
    pub space_id: String,
    pub revision: u64,
    pub updated_at_epoch_ms: i64,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub aad: String,
    pub ciphertext_b64: String,
    pub mac_b64: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictResolution {
    #[default]
    AcceptRemote,
    KeepLocalForcePush,
    MergeNonConflicting,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncSpaceSummary {
    pub space_id: String,
    pub space_name: String,
    pub local_revision: u64,
    pub remote_revision: u64,
    pub remote_sha256: String,
    pub updated_at_epoch_ms: i64,
    pub has_conflict: bool,
    #[serde(default)]
    pub diff_summary: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSyncStatusReport {
    pub space_id: String,
    pub revision: u64,
    pub bundle_sha256: String,
    pub action: String, // "pulled" | "pushed" | "conflict" | "preview"
    pub conflict_detected: bool,
    #[serde(default)]
    pub changed_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
```

#### `F-23.2` — Self-Hosted Multi-Tenant Web Mode (`clustivo --web-server`)
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthMode {
    #[default]
    BearerToken,
    OidcProxyHeader,
    BearerOrOidcProxy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_web_bind_address")]
    pub bind_address: String, // Default: "127.0.0.1:8787"
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub auth_mode: WebAuthMode,
    /// Optional explicit bearer secret (keychain/env-sourced, redacted in Debug).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<RedactedSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_user_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_groups_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_token_header: Option<String>,
    /// Peer CIDRs allowed to assert OIDC proxy headers (default: loopback only).
    #[serde(default = "default_trusted_proxy_cidrs")]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Allowed `Host` header values when behind reverse proxy / remote bind.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    #[serde(default)]
    pub allowed_clusters: Vec<ClusterId>,
    #[serde(default)]
    pub allowed_namespaces: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebServerState {
    pub running: bool,
    pub bind_address: String,
    pub tls_enabled: bool,
    pub allow_remote: bool,
    pub read_only: bool,
    pub auth_mode: WebAuthMode,
    pub active_connections: u32,
    pub request_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}
```

#### `F-23.3` — eBPF / Cilium Hubble Relay & L7 Flow Inspector
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubbleVerdict {
    #[default]
    Forwarded,
    Dropped,
    Audit,
    Error,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubbleL7Protocol {
    #[default]
    Unknown,
    Http,
    Dns,
    Grpc,
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleFlowRecord {
    pub timestamp_epoch_ms: i64,
    pub verdict: HubbleVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_reason: Option<String>,
    pub source_namespace: String,
    pub source_pod: String,
    pub source_workload: String,
    pub dest_namespace: String,
    pub dest_pod: String,
    pub dest_workload: String,
    pub dest_port: u16,
    pub protocol: HubbleL7Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l7_summary: Option<String>, // e.g. "GET /api/v1/orders -> 200", "A api.internal -> NOERROR"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    pub is_error: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleServiceLatencySummary {
    pub source_namespace: String,
    pub source_workload: String,
    pub dest_namespace: String,
    pub dest_workload: String,
    pub protocol: HubbleL7Protocol,
    pub total_flows: u64,
    pub forwarded_flows: u64,
    pub dropped_flows: u64,
    pub audit_flows: u64,
    pub error_rate_percent: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_latency_ms: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubbleStreamFilter {
    pub cluster_id: ClusterId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<HubbleVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<HubbleL7Protocol>,
    /// Optional explicit Hubble Relay address (e.g. `"127.0.0.1:4245"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_server: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HubbleFlowBatch {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub flows: Vec<HubbleFlowRecord>,
    #[serde(default)]
    pub service_summaries: Vec<HubbleServiceLatencySummary>,
    #[serde(default)]
    pub topology_edges: Vec<TrafficEdgeMetric>,
}
```

#### `F-23.4` — Autonomous Optimization & Diff-Gated GitOps PR Generator
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationCategory {
    #[default]
    Rightsizing,
    ReliabilityPdb,
    OrphanCleanup,
    SecurityHardening,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OptimizationProposal {
    pub id: String,
    pub category: OptimizationCategory,
    pub target: ObjectKey,
    pub title: String,
    pub rationale: String,
    pub risk_level: String, // "low" | "medium" | "review_required"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_monthly_savings_usd: Option<f64>,
    pub suggested_file_path: String,
    pub before_yaml: String,
    pub after_yaml: String,
    pub unified_diff: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OptimizationPlan {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub proposals: Vec<OptimizationProposal>,
    pub total_estimated_monthly_savings_usd: f64,
    pub pr_title: String,
    pub pr_body_markdown: String,
    pub generated_at_epoch_ms: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitForgeCliKind {
    #[default]
    GitLocalOnly,
    GitHubGh,
    GitLabGlab,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsPrRequest {
    pub cluster_id: ClusterId,
    pub repo_path: String,
    pub branch_name: String,
    pub base_branch: String,
    pub commit_message: String,
    pub pr_title: String,
    pub pr_body_markdown: String,
    #[serde(default)]
    pub proposal_ids: Vec<String>,
    #[serde(default)]
    pub forge_cli: GitForgeCliKind,
    #[serde(default = "default_true")]
    pub draft: bool,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsPrResult {
    pub dry_run: bool,
    pub branch_name: String,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub command_preview: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    pub summary: String,
}
```

#### `F-23.5` — Local K8s Lifecycle & Cluster API (`CAPI`) Wizards
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalClusterProvider {
    #[default]
    K3d,
    Kind,
    Minikube,
    VCluster,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterProviderStatus {
    pub provider: LocalClusterProvider,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub existing_clusters: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalClusterActionKind {
    #[default]
    Create,
    Start,
    Stop,
    Reset,
    Delete,
    ImportKubeconfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterActionSpec {
    pub provider: LocalClusterProvider,
    pub action: LocalClusterActionKind,
    pub cluster_name: String,
    #[serde(default)]
    pub workers: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_image_or_version: Option<String>,
    /// Required only for `vcluster` targeting an existing host cluster/namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_cluster_id: Option<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_namespace: Option<String>,
    /// Required for `Delete` and `Reset` (must equal `cluster_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalClusterActionResult {
    pub provider: LocalClusterProvider,
    pub action: LocalClusterActionKind,
    pub cluster_name: String,
    pub exit_code: i32,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_kubeconfig_path: Option<String>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiMachineRow {
    pub key: ObjectKey,
    pub cluster_name: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_message: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiClusterSummary {
    pub key: ObjectKey,
    pub phase: String,
    pub control_plane_ready: bool,
    pub infrastructure_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_version: Option<String>,
    pub desired_machines: u32,
    pub ready_machines: u32,
    #[serde(default)]
    pub machine_deployments: Vec<String>,
    #[serde(default)]
    pub machines: Vec<CapiMachineRow>,
    pub health: HealthLevel,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapiInventoryReport {
    pub cluster_id: ClusterId,
    pub detected: bool,
    #[serde(default)]
    pub clusters: Vec<CapiClusterSummary>,
    pub scanned_at_epoch_ms: i64,
}
```

#### `F-23.6` — Staging Traffic Intercept & Queue/Header Isolation Launcher
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficInterceptTool {
    #[default]
    MirrorD,
    Telepresence,
    KubectlSniff,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficInterceptMode {
    #[default]
    Mirror,
    Steal,
    Sniff,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptToolStatus {
    pub tool: TrafficInterceptTool,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptSpec {
    pub tool: TrafficInterceptTool,
    pub mode: TrafficInterceptMode,
    pub target: ObjectKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// HTTP header filter regex or `Key: Value` (for `MirrorD` / `telepresence`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_header_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_path_filter: Option<String>,
    /// Optional queue/topic filter (`queue_id -> filter_expr`, for `MirrorD` queue splitting).
    #[serde(default)]
    pub queue_split_filters: BTreeMap<String, String>,
    #[serde(default)]
    pub exclude_env_vars: Vec<String>,
    /// Local command argv executed under the `MirrorD` CLI (`exec -- <local_command...>`, optional).
    #[serde(default)]
    pub local_command: Vec<String>,
    /// Optional BPF filter expression for `kubectl-sniff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bpf_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcap_output_filename: Option<String>,
    /// Mandatory on Production clusters (must match `target.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficInterceptLaunchPreview {
    pub tool: TrafficInterceptTool,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_config_json: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}
```

#### `F-23.7` — In-Cluster CI/CD Pipelines & IDP Status Cards
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineEngineKind {
    #[default]
    Tekton,
    ArgoWorkflows,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStepSpan {
    pub task_name: String,
    pub step_name: String,
    pub phase: String, // "Succeeded" | "Running" | "Failed" | "Pending" | "Skipped"
    pub started_at_epoch_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_epoch_ms: Option<i64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineRunSummary {
    pub engine: PipelineEngineKind,
    pub key: ObjectKey,
    pub pipeline_name: String,
    pub phase: String,
    pub health: HealthLevel,
    pub progress_label: String, // e.g. "4/5 steps"
    pub started_at_epoch_ms: i64,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    #[serde(default)]
    pub steps: Vec<PipelineStepSpan>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpDeepLinkCard {
    pub workload_key: ObjectKey,
    pub provider_label: String, // "Backstage" | "GitHub" | "GitLab" | "Tekton" | "Argo CD"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    /// Strictly validated `https://`-only external URL (via `validate_external_url`).
    pub https_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineHubReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub detected_engines: Vec<PipelineEngineKind>,
    #[serde(default)]
    pub runs: Vec<PipelineRunSummary>,
    #[serde(default)]
    pub idp_cards: Vec<IdpDeepLinkCard>,
    pub scanned_at_epoch_ms: i64,
}
```

#### `F-23.8` — Live Runtime Security Streams (Falco / Tetragon)
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSecuritySource {
    #[default]
    FalcoPodLogs,
    FalcosidekickWebhook,
    TetragonPodLogs,
    TetragonCrd,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAlertCategory {
    #[default]
    UnexpectedShell,
    SensitiveFileRead,
    PrivilegeEscalation,
    OutboundSuspicious,
    KernelProbeEnforcement,
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityAlert {
    pub id: String,
    pub cluster_id: ClusterId,
    pub source: RuntimeSecuritySource,
    pub category: RuntimeAlertCategory,
    pub severity: SecuritySeverity,
    pub rule_name: String,
    pub message: String, // Secret-redacted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_taken: Option<String>, // e.g. "Sigkill", "Alert"
    pub timestamp_epoch_ms: i64,
    pub occurrence_count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetragonPolicySummary {
    pub key: ObjectKey,
    pub namespaced: bool,
    pub kprobe_count: usize,
    pub tracepoint_count: usize,
    pub enforces_sigkill: bool,
    #[serde(default)]
    pub hooks: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FalcoWebhookReceiverState {
    pub running: bool,
    pub bind_address: String, // Strictly "127.0.0.1"
    pub port: u16,
    pub received_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSecurityReport {
    pub cluster_id: ClusterId,
    #[serde(default)]
    pub detected_sources: Vec<RuntimeSecuritySource>,
    #[serde(default)]
    pub tracing_policies: Vec<TetragonPolicySummary>,
    #[serde(default)]
    pub alerts: Vec<RuntimeSecurityAlert>,
    pub webhook_state: FalcoWebhookReceiverState,
    pub scanned_at_epoch_ms: i64,
}
```

#### `F-23.9` — Multi-Cluster Fleet & Federation Controllers (Karmada / OCM / Rancher Fleet)
```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationControllerKind {
    #[default]
    Karmada,
    OpenClusterManagement,
    RancherFleet,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedMemberCluster {
    pub controller: FederationControllerKind,
    pub key: ObjectKey,
    pub member_name: String,
    pub ready: bool,
    pub health: HealthLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<String>, // "Push" | "Pull" | "HubAcceptsClient"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_version: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationBindingRow {
    pub controller: FederationControllerKind,
    pub key: ObjectKey,
    pub policy_or_repo_name: String,
    pub target_resource: String,
    #[serde(default)]
    pub placed_clusters: Vec<String>,
    pub ready_clusters: u32,
    pub desired_clusters: u32,
    pub health: HealthLevel,
    pub status_summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationReport {
    pub hub_cluster_id: ClusterId,
    #[serde(default)]
    pub detected_controllers: Vec<FederationControllerKind>,
    #[serde(default)]
    pub member_clusters: Vec<FederatedMemberCluster>,
    #[serde(default)]
    pub bindings: Vec<FederationBindingRow>,
    pub scanned_at_epoch_ms: i64,
}
```

#### `F-23.10` — Helm/Kustomize Template Preview & WASM Extension Registry
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreviewRequest {
    pub local_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    #[serde(default)]
    pub values_files: Vec<String>,
    #[serde(default)]
    pub set_overrides: Vec<(String, String)>,
    #[serde(default)]
    pub diff_against_live: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTemplateDoc {
    pub source_file: String,
    pub api_version: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub rendered_yaml: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateDiagnostic {
    pub rule_id: String, // e.g. "TPL-001", "KUST-002"
    pub severity: SanitizerSeverity,
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_no: Option<u32>,
    pub message: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreviewReport {
    pub source_kind: LocalManifestSourceKind,
    pub source_path: String,
    #[serde(default)]
    pub documents: Vec<RenderedTemplateDoc>,
    #[serde(default)]
    pub drift_entries: Vec<LocalDriftEntry>,
    #[serde(default)]
    pub diagnostics: Vec<TemplateDiagnostic>,
    #[serde(default)]
    pub cli_warnings: Vec<String>,
    pub rendered_at_epoch_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExtensionInstallSpec {
    /// Local path to a directory containing `clustivo-extension.toml` + `.wasm`, or a `.tar.gz`/`.zip` package.
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub enable_after_install: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmHostDispatchRequest {
    pub extension_id: String,
    /// Must match a granted read-only capability (e.g. `"custom_column"`, `"sanitizer_rule"`).
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    /// Bounded JSON payload (<= 64 KiB, Secrets pre-redacted).
    pub input_json: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmHostDispatchResult {
    pub extension_id: String,
    pub capability: String,
    pub ok: bool,
    pub output_json: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
```

### 3.3 `CoreCommand` & `CoreEvent` Matrix (`crates/clustivo-types/src/command.rs`)

Every new `CoreCommand` MUST be explicitly classified in `is_cluster_mutation()`, `target_cluster_id()`, and `DaemonCoreBackend::is_idempotent_retryable_command` (no wildcard catch-all!).

| Feature | `CoreCommand` Variant | `is_cluster_mutation()` | `target_cluster_id()` | `DaemonCoreBackend` Idempotent Retry? | Paired `CoreEvent` |
| :---: | :--- | :---: | :---: | :---: | :--- |
| `F-23.1` | `ConfigureTeamSync { config, passphrase, backend_secret }` | `false` | `None` | `false` | `TeamSyncStatusUpdated(TeamSyncStatusReport)` |
| `F-23.1` | `ListTeamSyncSpaces` | `false` | `None` | `true` | `TeamSyncSpacesListed(Vec<TeamSyncSpaceSummary>)` |
| `F-23.1` | `PreviewTeamSyncDiff { space_id }` | `false` | `None` | `true` | `TeamSyncStatusUpdated(TeamSyncStatusReport)` |
| `F-23.1` | `PullTeamSyncSpace { space_id, allow_import_plugins }` | `false` | `None` | `false` | `TeamSyncStatusUpdated(TeamSyncStatusReport)` |
| `F-23.1` | `PushTeamSyncSpace { space_id, force }` | `false` | `None` | `false` | `TeamSyncStatusUpdated(TeamSyncStatusReport)` |
| `F-23.1` | `ResolveTeamSyncConflict { space_id, resolution }` | `false` | `None` | `false` | `TeamSyncStatusUpdated(TeamSyncStatusReport)` |
| `F-23.2` | `StartWebServer(WebServerConfig)` | `false` | `None` | `false` | `WebServerStatusUpdated(WebServerState)` |
| `F-23.2` | `StopWebServer` | `false` | `None` | `false` | `WebServerStatusUpdated(WebServerState)` |
| `F-23.2` | `GetWebServerStatus` | `false` | `None` | `true` | `WebServerStatusUpdated(WebServerState)` |
| `F-23.3` | `FetchHubbleL7Flows(HubbleStreamFilter)` | `false` | `Some(&filter.cluster_id)` | `true` | `HubbleFlowBatchReady(HubbleFlowBatch)` |
| `F-23.3` | `StartHubbleFlowStream(HubbleStreamFilter)` | `false` | `Some(&filter.cluster_id)` | `true` | `HubbleFlowBatchReady(HubbleFlowBatch)` |
| `F-23.3` | `StopHubbleFlowStream { cluster_id }` | `false` | `Some(cluster_id)` | `false` | `WarningToast(String)` / silent stop |
| `F-23.4` | `BuildOptimizationPlan { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `OptimizationPlanReady(OptimizationPlan)` |
| `F-23.4` | `CreateGitOpsPr(GitOpsPrRequest)` | `false` | `Some(&req.cluster_id)` | `false` | `GitOpsPrCompleted(GitOpsPrResult)` |
| `F-23.5` | `ProbeLocalClusterProviders` | `false` | `None` | `true` | `LocalClusterProvidersReady(Vec<LocalClusterProviderStatus>)` |
| `F-23.5` | `RunLocalClusterAction(LocalClusterActionSpec)` | `spec.provider == VCluster && spec.host_cluster_id.is_some()` | `spec.host_cluster_id.as_ref()` | `false` | `LocalClusterActionCompleted(LocalClusterActionResult)` |
| `F-23.5` | `InspectClusterApi { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `ClusterApiReady(CapiInventoryReport)` |
| `F-23.6` | `ProbeTrafficInterceptTools` | `false` | `None` | `true` | `TrafficInterceptToolsReady(Vec<TrafficInterceptToolStatus>)` |
| `F-23.6` | `PreviewTrafficIntercept(TrafficInterceptSpec)` | `false` | `Some(&spec.target.cluster_id)` | `true` | `TrafficInterceptPreviewReady(TrafficInterceptLaunchPreview)` |
| `F-23.6` | `LaunchTrafficIntercept { session_id, spec, size }` | **`true`** | `Some(&spec.target.cluster_id)` | **`false`** | `TerminalFrameUpdated` + `MutationCompleted` |
| `F-23.7` | `InspectPipelines { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `PipelinesReady(PipelineHubReport)` |
| `F-23.8` | `InspectRuntimeSecurity { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `RuntimeSecurityReady(RuntimeSecurityReport)` |
| `F-23.8` | `StartRuntimeSecurityStream { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `RuntimeSecurityAlertsBatch { cluster_id, alerts }` |
| `F-23.8` | `StopRuntimeSecurityStream { cluster_id }` | `false` | `Some(cluster_id)` | `false` | `RuntimeSecurityReady(RuntimeSecurityReport)` |
| `F-23.8` | `StartFalcoWebhookReceiver { port, auth_token }` | `false` | `None` | `false` | `FalcoWebhookStatusUpdated(FalcoWebhookReceiverState)` |
| `F-23.8` | `StopFalcoWebhookReceiver` | `false` | `None` | `false` | `FalcoWebhookStatusUpdated(FalcoWebhookReceiverState)` |
| `F-23.9` | `InspectFederation { cluster_id, namespace }` | `false` | `Some(cluster_id)` | `true` | `FederationReady(FederationReport)` |
| `F-23.10` | `RenderTemplatePreview(TemplatePreviewRequest)` | `false` | `req.cluster_id.as_ref()` | `true` | `TemplatePreviewReady(TemplatePreviewReport)` |
| `F-23.10` | `InstallWasmExtension(WasmExtensionInstallSpec)` | `false` | `None` | `false` | `WasmExtensionsListed { extensions }` |
| `F-23.10` | `SetWasmExtensionEnabled { extension_id, enabled }` | `false` | `None` | `false` | `WasmExtensionsListed { extensions }` |
| `F-23.10` | `RemoveWasmExtension { extension_id }` | `false` | `None` | `false` | `WasmExtensionsListed { extensions }` |
| `F-23.10` | `DispatchWasmExtensionReadOnly(WasmHostDispatchRequest)` | `false` | `req.cluster_id.as_ref()` | `true` | `WasmHostDispatchReady(WasmHostDispatchResult)` |

### 3.4 `DaemonTopicSet` Compatibility (`crates/clustivo-core/src/daemon/protocol.rs`)

`DaemonTopic::ALL` currently uses 7 bits (`0..=6`) inside `DaemonTopicSet(u8)`. Because `DaemonTopicSet` serializes on the wire as `Vec<DaemonTopic>`, widen its internal bitmask cleanly from `u8` to `u16` (`DaemonTopicSet(u16)`, `bit() -> u16`) — **100% wire-compatible with `DAEMON_PROTOCOL_VERSION = 1`** — and add two topics:
- `DaemonTopic::WebServerStatus` (index `7`, retained)
- `DaemonTopic::RuntimeSecurity` (index `8`, non-retained live alert fan-out)

---

## 4. Layer 0.5 Contracts (`crates/clustivo-platform`)

Zero new external crates. Reuses existing `Sha256Hasher`, `sha256_hex`, `encode_base64`/`decode_base64`, `fill_os_random`, `zeroize`, `ureq`, `command_no_window`, and `write_export_file_atomic`.

### 4.1 Authenticated Sync Encryption (`crates/clustivo-platform/src/sync_crypto.rs`)

Standard RFC-specified pure-Rust primitives with **zero unsafe code** and **zero S-box table lookups** (constant-time ARX):

- `pub const DEFAULT_SYNC_KDF_ITERATIONS: u32 = 600_000;` (OWASP 2023+ PBKDF2-HMAC-SHA256 baseline)
- `pub const MIN_SYNC_KDF_ITERATIONS: u32 = 100_000;` (hard fail-closed floor on decrypt; test helper accepts lower iterations only under `#[cfg(test)]`)
- `pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32]` (RFC 2104 over `Sha256Hasher`)
- `pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]>` (RFC 8018)
- `pub fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]>` (RFC 5869)
- `pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, input: &[u8]) -> Vec<u8>` (RFC 8439 §2.4 pure ARX quarter-round)
- `pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool`
- `pub fn seal_sync_envelope(space_id: &str, revision: u64, updated_at_epoch_ms: i64, plaintext_json: &[u8], passphrase: &str, iterations: u32) -> Result<EncryptedSyncEnvelope, AppError>`
  - Generates fresh 16-byte `salt` and 12-byte `nonce` via `fill_os_random`.
  - Derives independent `enc_key` (`info = b"clustivo-sync-v1-enc"`) and `mac_key` (`info = b"clustivo-sync-v1-mac"`).
  - Binds `aad = format!("clustivo-sync:v1:{space_id}:{revision}")`.
  - Encrypts with ChaCha20 (`counter = 1`) and computes Encrypt-then-MAC `HMAC-SHA256(mac_key, magic || u32_be(iterations) || salt || nonce || u32_be(aad.len()) || aad || ciphertext)`.
- `pub fn open_sync_envelope(envelope: &EncryptedSyncEnvelope, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, AppError>`
  - Validates `magic == "CLVSYNC1"`, `kdf == "pbkdf2-hmac-sha256"`, `cipher == "chacha20-hmac-sha256-etm"`, `kdf_iterations >= MIN_SYNC_KDF_ITERATIONS`, exact `salt` (16B) / `nonce` (12B) / `mac` (32B) lengths, and `aad` format.
  - Verifies MAC in constant time **BEFORE** decrypting; rejects tampered ciphertext, swapped `space_id`/`revision`, or wrong passphrase with `ErrorKind::Auth`.
- `pub fn sign_aws_sigv4_headers(method: &str, host: &str, canonical_uri: &str, region: &str, access_key: &str, secret_key: &str, payload_sha256: &str, amz_date: &str) -> Vec<(String, String)>` (pure-Rust AWS SigV4 for S3-compatible sync in `F-23.1`).
- **Mandatory RFC Test Vectors:** Unit tests verify RFC 2104 (HMAC-SHA256), RFC 6070 (PBKDF2-HMAC-SHA256), RFC 5869 (HKDF-SHA256), RFC 8439 §2.4.2 (ChaCha20), AWS SigV4 test vector, bit-flip MAC rejection, AAD swap rejection, and unique-nonce non-determinism.

### 4.2 Sync Transports & Argv Guards (`crates/clustivo-platform/src/sync_transport.rs`)

- `pub fn validate_sync_space_id(space_id: &str) -> Result<(), AppError>` (`^[a-z0-9][a-z0-9_-]{0,62}$`, rejects path traversal and leading `-`).
- `pub fn read_local_sync_envelope(dir: &Path, space_id: &str) -> Result<Option<EncryptedSyncEnvelope>, AppError>` (canonical containment + symlink refusal + 8 MiB file size cap).
- `pub fn write_local_sync_envelope(dir: &Path, envelope: &EncryptedSyncEnvelope) -> Result<PathBuf, AppError>` (`0o600` atomic write via `write_export_file_atomic`).
- `pub async fn git_sync_pull_and_read(repo_path: &Path, remote: &str, branch: &str, subdir: &str, space_id: &str) -> Result<Option<EncryptedSyncEnvelope>, AppError>` and `git_sync_write_and_push(...)` — invokes `git` via `command_no_window` with `--` guards and strict ref regex validation.
- `pub fn webdav_get_envelope(...)` / `webdav_put_envelope(...)` and `s3_get_envelope(...)` / `s3_put_envelope(...)` — built on `ureq` + `rustls` + `platform-verifier` (reusing `updater::http` TLS / corporate CA setup; refuses non-loopback `http://` unless `allow_insecure_http == true`, enforces 8 MiB response cap).

---

## 5. Layer 1 Pure Analysis (`crates/clustivo-analysis`, Zero `tokio`/I/O)

Every new module operates strictly on in-memory slices/JSON/snapshots (`clustivo-types`, `petgraph`, `serde_json` ONLY).

| Module | Feature | Exact Public Signatures | Semantics & Bounds |
| :--- | :---: | :--- | :--- |
| `src/hubble_flows.rs` | `F-23.3` | `pub const MAX_HUBBLE_FLOWS: usize = 5_000;`<br>`pub fn parse_hubble_flow_json_line(line: &str) -> Option<HubbleFlowRecord>`<br>`pub fn parse_hubble_flow_ndjson(raw: &str) -> Vec<HubbleFlowRecord>`<br>`pub fn aggregate_hubble_l7_summaries(flows: &[HubbleFlowRecord]) -> Vec<HubbleServiceLatencySummary>`<br>`pub fn hubble_summaries_to_traffic_edges(summaries: &[HubbleServiceLatencySummary]) -> Vec<TrafficEdgeMetric>` | Parses Hubble JSON (`verdict`, `drop_reason_desc`, `source`/`destination` pod/ns/workload, `l4`, `l7.{http,dns,grpc}`, `latency_ns`). Computes sorted-quantile p50/p95/p99 latencies and converts into `TrafficEdgeMetric` for Topology L7 edge overlay. |
| `src/optimizer.rs` | `F-23.4` | `pub fn build_optimization_plan(snapshot: &ClusterSnapshot, rightsizing: &[RightsizingRecommendation], orphans: &OrphanSweepReport, sanitizer: &SanitizerReport, policy_reports: Option<&PolicyReportSummary>, attack_paths: Option<&AttackPathReport>, now_ms: i64) -> OptimizationPlan`<br>`pub fn render_minimal_unified_diff(path: &str, before: &str, after: &str) -> String` | Unifies Rightsizing (`F-14.1`), PDB Guardrails (`F-14.3` — skips unsafe shrinks / emits missing PDB manifests), Orphan Sweeper (`F-20.2` — respects `kor/used` & `clustivo.dev/keep`), and Security/Policy findings (`F-13.1`/`F-20.3`/`F-20.4`) into clean minimal strategic-merge patches, deterministic unified diffs, and PR Markdown summary. |
| `src/capi.rs` | `F-23.5` | `pub fn inspect_cluster_api(snapshot: &ClusterSnapshot, now_ms: i64) -> CapiInventoryReport` | Parses `cluster.x-k8s.io/*` (`Cluster`, `MachineDeployment`, `MachineSet`, `Machine`, `ClusterClass`) and `controlplane.cluster.x-k8s.io/*` (`KubeadmControlPlane`), grouping machines under parent `Cluster` with phase, version, node ref, and failure messages. |
| `src/pipelines.rs` | `F-23.7` | `pub fn inspect_pipelines(snapshot: &ClusterSnapshot, now_ms: i64) -> PipelineHubReport`<br>`pub fn extract_workload_idp_cards(snapshot: &ClusterSnapshot) -> Vec<IdpDeepLinkCard>` | Parses Tekton (`tekton.dev/v1`/`v1beta1`: `Pipeline`, `PipelineRun`, `TaskRun` step timeline) and Argo Workflows (`argoproj.io/v1alpha1`: `Workflow`, `CronWorkflow` DAG nodes). Extracts workload CI/CD annotation deep links, accepting strictly `https://` URLs with zero userinfo/control chars (re-verified via `validate_external_url` in Layer 2/3). |
| `src/runtime_security.rs` | `F-23.8` | `pub const MAX_RUNTIME_ALERTS: usize = 2_000;`<br>`pub fn parse_tetragon_tracing_policies(snapshot: &ClusterSnapshot) -> Vec<TetragonPolicySummary>`<br>`pub fn parse_tetragon_event_json(cluster_id: &ClusterId, raw_line: &str) -> Option<RuntimeSecurityAlert>`<br>`pub fn parse_falco_event_json(cluster_id: &ClusterId, source: RuntimeSecuritySource, raw_json: &str) -> Option<RuntimeSecurityAlert>`<br>`pub fn dedup_runtime_alerts(alerts: Vec<RuntimeSecurityAlert>, window_ms: i64) -> Vec<RuntimeSecurityAlert>` | Parses Tetragon `TracingPolicy`/`TracingPolicyNamespaced` CRDs + `process_exec`/`process_kprobe` JSON events, and Falco/Falcosidekick JSON alerts. Classifies `UnexpectedShell`, `SensitiveFileRead` (`/etc/shadow`, `/var/run/secrets`), `PrivilegeEscalation`, and `KernelProbeEnforcement`. |
| `src/attack_paths.rs` | `F-23.8` | `pub fn analyze_attack_paths_with_runtime(snapshot: &ClusterSnapshot, topology: &TopologyGraph, reachability: &ReachabilityMatrix, rbac: &RbacSubjectTree, cloud_iam: &CloudIamReport, security: &[SecurityReportSummary], runtime_alerts: &[RuntimeSecurityAlert], now_ms: i64) -> AttackPathReport` | Keeps existing `analyze_attack_paths` signature 100% intact (delegating with `&[]`). Matches active `RuntimeSecurityAlert`s by `(namespace, pod_name)` (and owner workload), tagging `AttackPathRiskTag::ActiveRuntimeAlert` and boosting chain risk score (`+25` Critical/High, `+10` Medium, clamped `<= 100`). |
| `src/federation.rs` | `F-23.9` | `pub fn inspect_federation(snapshot: &ClusterSnapshot, now_ms: i64) -> FederationReport` | Parses Karmada (`Cluster`, `PropagationPolicy`, `ClusterPropagationPolicy`, `ResourceBinding`, `ClusterResourceBinding`), OCM (`ManagedCluster`, `ManifestWork`, `Placement`, `PlacementDecision`), and Rancher Fleet (`GitRepo`, `Bundle`, `BundleDeployment`), stripping credentials from GitRepo URLs. |
| `src/template_lint.rs` | `F-23.10` | `pub fn lint_helm_template_sources(files: &[(String, String)], target_k8s_version: Option<&str>) -> Vec<TemplateDiagnostic>`<br>`pub fn lint_kustomization_yaml(file_path: &str, raw_yaml: &str, existing_files: &[String]) -> Vec<TemplateDiagnostic>`<br>`pub fn lint_rendered_manifests(docs: &[RenderedTemplateDoc], target_k8s_version: Option<&str>) -> Vec<TemplateDiagnostic>` | Pure-Rust static diagnostics: unbalanced `{{`/`}}`, `toYaml` without `indent`/`nindent`, deprecated `apiVersion` (reusing `upgrade::lookup_deprecation_rule`), `:latest` tags, duplicate `(GVK, ns, name)`, deprecated Kustomize `bases:`/`patchesStrategicMerge:`, missing files, and `..` path escapes. |

---

## 6. Layer 1 Kubernetes & Helm Helpers (`crates/clustivo-k8s` & `crates/clustivo-helm`)

### 6.1 `crates/clustivo-k8s`
- **`src/metrics.rs` (`F-23.3`):**
  - Extend `HubbleIstioPromqlQueries` and `promql_hubble_istio_edges` with Hubble L7 queries:
    - `hubble_http_requests_total` (RPS & 5xx error ratio)
    - `histogram_quantile(0.95, sum(rate(hubble_http_request_duration_seconds_bucket[5m])) by (le, source_workload, destination_workload))`
    - `hubble_dns_queries_total` / `hubble_dns_responses_total` (`rcode != "No Error"`)
    - `hubble_drop_total` (by `reason`, `source_workload`, `destination_workload`)
    - Tetragon `tetragon_policy_events_total` (optional counter when Prometheus scrapes Tetragon)
- **`src/discovery.rs` (`F-23.5`, `F-23.7`, `F-23.8`, `F-23.9`):**
  - Add well-known optional CRD group discovery helpers (graceful `403`/`404` degradation, never failing connect):
    - CAPI: `cluster.x-k8s.io/*`, `controlplane.cluster.x-k8s.io/*`
    - Pipelines: `tekton.dev/v1` (fallback `v1beta1`), `argoproj.io/v1alpha1` (`workflows`, `cronworkflows`)
    - Runtime Security: `cilium.io/v1alpha1` (`tracingpolicies`, `tracingpoliciesnamespaced`) + Falco/Tetragon DaemonSet pod lookup (`app.kubernetes.io/name in (falco, tetragon)`)
    - Federation: `cluster.karmada.io/v1alpha1`, `policy.karmada.io/v1alpha1`, `work.karmada.io/v1alpha2`, `cluster.open-cluster-management.io/v1`, `cluster.open-cluster-management.io/v1beta1`, `work.open-cluster-management.io/v1`, `fleet.cattle.io/v1alpha1`
- **`src/fakekube.rs`:** Add deterministic fixtures for CAPI, Tekton, Argo Workflows, Tetragon `TracingPolicy`, Falco JSON pod logs, Karmada/OCM/Fleet CRDs, and Hubble L7 PromQL responses for offline CI integration tests.

### 6.2 `crates/clustivo-helm`
- **`src/template_preview.rs` (`F-23.10`):**
  - Builds directly on existing `local_drift.rs` (`render_local_manifests`, `compute_local_drift`, `parse_yaml_documents`) and `cli.rs` (`HelmCli`, `build_kustomize_args`, `--` option-injection guards):
  - `pub async fn render_template_preview(req: &TemplatePreviewRequest, live_manifests: &[Value], opts: &LocalDriftOptions) -> Result<TemplatePreviewOutput, HelmCliError>`
    - Validates `values_files` stay inside canonical chart root (refusing `..` / symlinks escaping root) and validates `set_overrides` keys (`^[a-zA-Z0-9._\[\]-]+$`, no leading `-`).
    - Collects raw template source files (`.yaml`/`.yml`/`.tpl`, capped at `MAX_LOCAL_DRIFT_YAML_BYTES = 16 MiB`) for static linting in `clustivo-core` via `clustivo-analysis::template_lint`.
    - Returns structured `Vec<RenderedTemplateDoc>`, optional `Vec<LocalDriftEntry>` live diff, and CLI warnings.

---

## 7. Layer 2 Core, `SafetyGuard` & `--web-server` Architecture (`crates/clustivo-core`)

### 7.1 `SafetyGuard` Extensions (`crates/clustivo-core/src/safety.rs`)

Add two `MutationAction` variants:
- `TrafficInterceptLaunch { steal: bool }` (`"traffic_intercept_launch"`) — blocked in `global_read_only` and per-cluster `read_only`; `is_high_risk_in(is_production)` returns **`true` whenever `is_production || steal`** (requires typed confirmation on Production for all intercept tools, and warns explicitly on `--steal` everywhere!).
- `LocalVClusterAction` (`"local_vcluster_action"`) — applies when `RunLocalClusterAction` targets a live host `ClusterId` via `vcluster`; blocked under Read-Only locks and requires typed cluster name confirmation on `Delete`/`Reset`.

Every GitOps PR creation (`CreateGitOpsPr`), Traffic Intercept launch (`LaunchTrafficIntercept`), and `vcluster` action records a redacted entry into SQLite `audit_log` (reusing existing `SCHEMA_VERSION = 3`, zero schema migration!).

### 7.2 Self-Hosted Multi-Tenant Web Mode (`crates/clustivo-core/src/web_server.rs` & `web_assets.rs`)

Mirrors `crates/clustivo-core/src/mcp.rs` hardening and works identically in **both default GUI and `--no-default-features` headless builds**:

1. **Bind & Fail-Closed Auth Contract:**
   - Default bind: `127.0.0.1:8787`, `allow_remote: false`, `read_only: true`.
   - Non-loopback bind (e.g. `0.0.0.0:8787`) is **rejected unless `allow_remote == true`**.
   - When `allow_remote == true`, startup **FAILS CLOSED** unless at least one authentication mechanism is explicitly configured:
     - `BearerToken`: non-empty token (min 24 chars) read from OS Keychain or `--web-auth-token-env <VAR>` (never passed as raw CLI flag value!).
     - `OidcProxyHeader`: non-empty `oidc_user_header` AND non-empty `trusted_proxy_cidrs`.
   - On loopback without explicit token, generates a 256-bit OS-CSPRNG session token printed once to `stderr` (never written to `clustivo.log`!).
2. **Optional Native TLS (Zero New External Crates):**
   - When `tls_cert_path` + `tls_key_path` are configured, loads PEM cert chain & private key via `rustls_pki_types::pem::PemObject` into `Arc<rustls::ServerConfig>` (TLS 1.2 + TLS 1.3 via already-installed `aws_lc_rs` provider) and wraps each accepted `TcpStream` in a compact `RustlsServerStream` adapter driving `rustls::ServerConnection::{read_tls, process_new_packets, write_tls}` over Tokio async I/O.
3. **DNS-Rebinding, CSRF & Security Headers:**
   - Validates `Host` header against `{127.0.0.1, localhost, [::1]} ∪ allowed_hosts` (returns `403 Forbidden` on mismatch).
   - Rejects cross-site `Origin` or `Sec-Fetch-Site: cross-site` on all `/api/*` endpoints; all `POST`/`DELETE` requests require `X-Clustivo-CSRF: 1` or `Authorization: Bearer <token>`.
   - Constant-time bearer comparison (`clustivo_platform::sync_crypto::constant_time_eq`).
   - Emits strict security headers on every response: `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API responses.
   - Resource bounds: `Semaphore(128)` concurrent connections, `15s` I/O timeout, `1 MiB` request body cap (`413 Payload Too Large`), graceful `CancellationToken` shutdown.
4. **Multi-Tenant Identity, RBAC Pass-Through & Read-Only Enforcement:**
   - Only extracts `oidc_user_header` / `oidc_groups_header` / `oidc_token_header` when `peer_addr.ip()` matches `trusted_proxy_cidrs` (prevents header spoofing!).
   - Enforces `allowed_clusters` & `allowed_namespaces` filters on every query, unconditionally redacts `Secret` payloads via `SafetyGuard::redact_value`, and enforces `effective_read_only = web_cfg.read_only || SafetyGuard::is_effective_read_only(...)`.
5. **Backed by `Arc<dyn CoreBackend>` (Real or `F-19` Daemon):**
   - Dispatches standard `CoreCommand`s directly against the shared backend (`RealCoreBackend` or `DaemonCoreBackend`), so `--web-server` inherits warm cluster pools, reflectors, RBAC caches, Pulse/Incidents, Logs, and `F-18` Error Logs with zero duplicate K8s client logic!
6. **Self-Contained Embedded Web Console (`web_assets.rs`, Zero External CDN):**
   - Pure embedded `INDEX_HTML`, `APP_CSS`, `APP_JS` static assets (`< 45 KiB` total, zero external scripts/fonts/CDNs).
   - Provides: Cluster Switcher + Read-Only/Prod status banner, Live Resource Browser (search + namespace filter + virtualized pagination), YAML Inspector (secret-redacted + Blame metadata), Live Pod Logs via SSE (`GET /api/v1/clusters/{id}/logs/{ns}/{pod}`), Cluster Pulse & Incidents dashboard, and `F-18` Application Error Logs triage table!

### 7.3 Dedicated Layer 2 Subsystem Modules (`crates/clustivo-core/src/`)

| Module | Feature | Key Responsibilities |
| :--- | :---: | :--- |
| `src/team_sync.rs` | `F-23.1` | Composes `presets::export_workspace_preset` + `AppConfig.cluster_workspaces` → pre-seal sanitization check → `sync_crypto::{seal,open}_sync_envelope` → `sync_transport` (Local/Git/WebDAV/S3). Detects revision/SHA-256 conflicts and enforces `allow_import_plugins = false` default (`SEC-06`). |
| `src/web_server.rs` + `src/web_assets.rs` | `F-23.2` | Hardened `WebConsoleServer` (`start`/`stop`/`status`), `RustlsServerStream` adapter, HTTP/1.1 + SSE router, tenant identity & CSRF/Host guards, embedded console assets. |
| `src/hubble_bridge.rs` | `F-23.3` | Spawns opt-in `hubble observe --output json --follow` via `command_no_window` with strict argv validation (no leading `-` values, no shell metacharacters), parses NDJSON through `clustivo_analysis::hubble_flows`, batches every `200ms` into `CoreEvent::HubbleFlowBatchReady`, and reaps child on `CancellationToken`. |
| `src/gitops_pr.rs` | `F-23.4` | Orchestrates `clustivo_analysis::optimizer::build_optimization_plan`, validates target Git repo containment & branch ref regex, refuses `main`/`master`/`production`, renders dry-run previews, and on explicit confirm writes patches atomically + invokes `git` + optional `gh pr create --draft` / `glab mr create --draft` via `command_no_window` + SQLite audit log. |
| `src/local_clusters.rs` | `F-23.5` | Detects `k3d`/`kind`/`minikube`/`vcluster` via `which`, validates RFC 1123 cluster names & bounded worker counts (`0..=8`), executes lifecycle actions via `command_no_window`, writes Clustivo-managed kubeconfigs under `<config_dir>/kubeconfigs/` without mutating `~/.kube/config`, enforces `SafetyGuard` for `vcluster` on live clusters and typed confirm on Delete/Reset. |
| `src/traffic_intercept.rs` | `F-23.6` | Detects `MirrorD` (lowercase CLI binary), `telepresence`, and `kubectl-sniff`, generates `0o600` temp JSON intercept config (`--config-file` with HTTP header/path & queue-split filters), validates headers/ports/BPF filter allowlist, checks `SafetyGuard` (`TrafficInterceptLaunch`, blocked in Read-Only, Prod typed confirmation, SQLite audit), and launches inside `TerminalManager` (`LocalContextShell` with isolated temp kubeconfig). |
| `src/runtime_sec.rs` | `F-23.8` | Streams JSON logs from discovered Falco/Tetragon DaemonSet pods via `clustivo-k8s` logs API AND hosts optional `FalcoWebhookReceiver` strictly bound to `127.0.0.1` (Bearer token, `256 KiB` cap, 32-conn semaphore, 5s I/O timeout). Maintains bounded 2,000-entry `RuntimeAlertRing` per cluster feeding Pod Inspector Drawers & `analyze_attack_paths_with_runtime`. |
| `src/wasm_registry.rs` (+ `src/wasm_abi.rs`) | `F-23.10` | Computes SHA-256 (`clustivo_platform::updater::crypto::sha256_hex`) and verifies optional `.minisig` (`ed25519-dalek`), handles atomic local extension install (directory or zip-slip-safe `.tar.gz`/`.zip`), enable/disable/remove, and executes bounded read-only ABI v1 host dispatch (`dispatch_wasm_extension_readonly`: verifies enabled + valid + capability + 64 KiB input / 256 KiB output caps + `SafetyGuard` secret redaction + evaluates verified WASM custom section `"clustivo.abi.v1"` declarative column/sanitizer/view descriptors with zero Node.js/Electron/`wasmtime` bloat). |
| `src/mock_seed.rs` + `src/mock_ops.rs` | All 10 | Seeds deterministic offline data for every `F-23.1`–`F-23.10` surface (mock Hubble L7 flows, optimization proposals, CAPI clusters, Tekton & Argo Workflow runs + IDP cards, Falco/Tetragon runtime alerts feeding Attack Paths, Karmada/OCM/Fleet federation clusters, template preview docs & lints, sample WASM extension) so headless GUI audits and `--demo` work 100% offline. |

---

## 8. Layer 2.5 Localization (`crates/clustivo-i18n/src/tables.rs`)

Add strongly-typed `MsgKey` variants with **100% EN + VI key and placeholder parity**:

| Group | Dot-Key Prefix | Representative English / Vietnamese Labels |
| :--- | :--- | :--- |
| Team Sync (`F-23.1`) | `sync.{nav,title,backend,space_id,passphrase,pull,push,preview,conflict_title,accept_remote,keep_local,merge,allow_plugins_warn,encrypted_badge}` | `Encrypted Team Sync` / `Đồng Bộ Nhóm Mã Hóa`, `Conflict Detected` / `Phát Hiện Xung Đột` |
| Web Mode (`F-23.2`) | `web_server.{card_title,status_running,status_stopped,bind_addr,allow_remote,read_only,tls_badge,auth_mode,start_btn,stop_btn,remote_auth_required}` | `Self-Hosted Web Server` / `Máy Chủ Web Tự Lưu Trữ`, `Remote bind requires auth` / `Mở từ xa cần xác thực` |
| Hubble L7 (`F-23.3`) | `hubble.{nav,title,start_stream,stop_stream,verdict_forwarded,verdict_dropped,verdict_audit,p50,p95,p99,error_rate,l7_overlay}` | `Hubble L7 Flows` / `Luồng L7 Hubble`, `Dropped` / `Bị Chặn` |
| GitOps PR (`F-23.4`) | `gitops_pr.{nav,title,generate_plan,monthly_savings,repo_path,branch,draft_pr,dry_run_btn,create_pr_btn,protected_branch_err}` | `GitOps PR Optimizer` / `Tối Ưu & Tạo PR GitOps`, `Draft PR` / `PR Nháp` |
| Local K8s & CAPI (`F-23.5`) | `local_clusters.{nav,title,providers,create,start,stop,reset,delete,import_kubeconfig,confirm_delete}`, `capi.{section_title,control_plane,machines,phase}` | `Local Clusters & CAPI` / `Cụm Cục Bộ & CAPI`, `Import Kubeconfig` / `Nhập Kubeconfig` |
| Intercept (`F-23.6`) | `intercept.{btn,dialog_title,tool,mode_mirror,mode_steal,steal_warning,header_filter,path_filter,queue_split,bpf_filter,launch_btn,prod_confirm}` | `Traffic Intercept` / `Chặn & Phản Chiếu Lưu Lượng`, `Steal Mode Warning` / `Cảnh Báo Chế Độ Chặn` |
| Pipelines (`F-23.7`) | `pipelines.{nav,title,tekton,argo_workflows,steps,duration,open_step_logs,idp_links,https_only_note}` | `CI/CD Pipelines` / `Quy Trình CI/CD`, `IDP Deep Links` / `Liên Kết Nhanh IDP` |
| Runtime Sec (`F-23.8`) | `runtime_sec.{nav,title,falco,tetragon,tracing_policies,webhook_start,webhook_stop,active_alert_badge,attack_path_boost}` | `Runtime Security` / `Bảo Mật Thời Gian Thực`, `Active Runtime Alert` / `Cảnh Báo Thời Gian Thực` |
| Federation (`F-23.9`) | `federation.{nav,title,karmada,ocm,rancher_fleet,member_clusters,bindings,ready_clusters}` | `Multi-Cluster Federation` / `Liên Kết Đa Cụm`, `Member Clusters` / `Cụm Thành Viên` |
| Templates & WASM (`F-23.10`) | `templates_preview.{nav,title,source_path,render_btn,diff_live,diagnostics,values_file}`, `wasm.{registry_title,install_btn,enable,disable,remove,sha256_verified,abi_v1_dispatch}` | `Template Preview` / `Xem Trước Mẫu`, `WASM Extension Registry` / `Kho Tiện Ích WASM` |

---

## 9. Layer 3 GUI & CLI Contracts (`crates/clustivo-gui`)

### 9.1 CLI Flags (`crates/clustivo-gui/src/cli.rs` & `src/main.rs`)

Extend `CliArgs` (compiling identically in **both** default `rune-ui` AND `--no-default-features` headless builds):
- `--web-server`
- `--bind <HOST:PORT>` (default `127.0.0.1:8787`)
- `--allow-remote`
- `--web-auth-token-env <ENV_VAR>`
- `--web-oidc-header <HEADER>`
- `--web-oidc-groups-header <HEADER>`
- `--web-oidc-token-header <HEADER>`
- `--web-trusted-proxy-cidr <CIDR>` (repeatable; defaults to `127.0.0.1/32`, `::1/128`)
- `--web-public-host <HOST>` (repeatable)
- `--web-tls-cert <PATH>` & `--web-tls-key <PATH>`
- `--web-read-only` (default `true`) / `--web-allow-mutations`

In `main.rs`, handle `--web-server` **before** `rune::single_instance` and GPU/AppKit initialization (right alongside `--daemon` and headless `--snapshot`/`--sanitize`), connecting to a warm `F-19` daemon when enabled or creating a `RealCoreBackend` / `MockCoreBackend` (`--demo`), and serving until `Ctrl+C` / `SIGTERM`.

### 9.2 `ActiveView`, `TaskSlot`, Views & k9s Shortcuts (`crates/clustivo-gui/src/`)

- **New `ActiveView` variants** (updating `ActiveView::ALL`, string round-trip, sidebar Developer/Operator personas, and `views/mod.rs`):
  - `ActiveView::Pipelines` (`nav.pipelines`, `"pipelines"`) — Tekton + Argo Workflows + IDP Cards (`F-23.7`)
  - `ActiveView::RuntimeSecurity` (`nav.runtime_sec`, `"runtime_sec"`) — Falco/Tetragon live stream + TracingPolicies + loopback webhook control (`F-23.8`)
  - `ActiveView::Federation` (`nav.federation`, `"federation"`) — Karmada/OCM/Rancher Fleet hub view, also surfaced as a card strip inside `ActiveView::Fleet` (`F-23.9`)
  - `ActiveView::GitOpsPr` (`nav.gitops_pr`, `"gitops_pr"`) — Optimization planner + unified diff viewer + draft GitOps PR launcher (`F-23.4`)
  - `ActiveView::TemplatesPreview` (`nav.templates_preview`, `"templates_preview"`) — Local `helm template`/`kubectl kustomize` renderer, live drift diff, & static diagnostics (`F-23.10`)
  - `ActiveView::TeamSync` (`nav.team_sync`, `"sync"`) — Encrypted Team Sync & Shared Spaces config/diff/conflict resolver (`F-23.1`)
  - `ActiveView::LocalClusters` (`nav.local_clusters`, `"local_clusters"`) — Local `k3d`/`kind`/`minikube`/`vcluster` lifecycle wizard + Cluster API (`CAPI`) inventory (`F-23.5`)
- **Inline / Existing-View Surfaces (Zero Sidebar Bloat):**
  - `F-23.2` Self-Hosted Web Mode status & start/stop card → Settings → General (`views/settings.rs`)
  - `F-23.3` Hubble L7 Flows → L7 Flow Inspector sub-tab & Topology L7 edge overlay inside `views/topology.rs`
  - `F-23.6` Traffic Intercept (`MirrorD`/`telepresence`/`kubectl-sniff`) → modal launched from Pod/Workload Inspector Drawer (`views/inspector.rs`) opening into Bottom Dock Terminal (`views/terminal.rs`)
  - `F-23.8` Active Runtime Alerts banner → Pod Inspector Drawer (`views/inspector.rs`) + DevSec Overlay badge on `views/topology.rs`
  - `F-23.10` WASM Extension Registry Manager → Settings → Extensions card (`views/settings.rs`)
- **New `TaskSlot` variants:**
  `TeamSync`, `WebServer`, `HubbleFlows`, `OptimizationPlan`, `GitOpsPr`, `LocalClusters`, `ClusterApi`, `TrafficIntercept`, `PipelinesInspect`, `RuntimeSecurityInspect`, `RuntimeSecurityStream`, `FalcoWebhook`, `FederationInspect`, `TemplatesPreview`, `WasmDispatch`.
- **k9s Command Aliases (`execute_k9s_command` in `state.rs` & `?` Cheat Sheet in `views/palette.rs`):**
  - `:pipelines` / `:tekton` / `:workflows` → `ActiveView::Pipelines`
  - `:runtime-sec` / `:falco` / `:tetragon` → `ActiveView::RuntimeSecurity`
  - `:federation` / `:karmada` / `:ocm` / `:rancher-fleet` → `ActiveView::Federation`
  - `:gitops-pr` / `:optimize` → `ActiveView::GitOpsPr`
  - `:templates-preview` / `:kustomize` / `:helm-preview` → `ActiveView::TemplatesPreview`
  - `:sync` / `:spaces` → `ActiveView::TeamSync`
  - `:local-clusters` / `:capi` → `ActiveView::LocalClusters`
  - `:hubble` / `:flows` → `ActiveView::Topology` (L7 Flow Inspector mode)
  - `:intercept` → opens Traffic Intercept modal for selected Workload/Pod
  - `:wasm` / `:extensions` → `ActiveView::Settings` (WASM Registry section)
- **Narrow-Pane `960x620` & Accessibility Compliance (`AGENTS.md`):**
  - Every wrapping label uses `.wrap().w_full().min_w(0.0)`; single-line cells use `.truncate().shrink().min_w(0.0)`; all filter/verdict/provider/status pill bars use `.flex_wrap().shrink().min_w(0.0)`.
  - Sharded layout audit tests finish well under `30s` each across `960x620` and `1280x800` in both EN and VI.

---

## 10. Non-Overlapping Parallel Implementation Wave Plan

Strictly disjoint file ownership prevents merge conflicts across parallel swarm workers:

| Wave | Track | Strictly Owned Paths | Dependencies | Verification Gate |
| :---: | :--- | :--- | :---: | :--- |
| **Wave 1** | **Track A: L0 Types & L2.5 i18n** | `crates/clustivo-types/src/{expansion.rs,config.rs,ecosystem.rs,intelligence.rs,command.rs,lib.rs}`<br>`crates/clustivo-i18n/src/tables.rs` | None | `nextest -p clustivo-types -p clustivo-i18n`; serde round-trips, `RedactedSecret` Debug redaction, 100% EN/VI parity |
| **Wave 1** | **Track B: L0.5 Sync Crypto & Transport** | `crates/clustivo-platform/src/{sync_crypto.rs,sync_transport.rs,lib.rs}` | Wave 1 Track A (for `EncryptedSyncEnvelope` or pure byte API) | RFC 2104 / 6070 / 5869 / 8439 / AWS SigV4 vectors, tamper & AAD-swap rejection, symlink-safe local sync |
| **Wave 2** | **Track C: L1 Pure Analysis** | `crates/clustivo-analysis/src/{hubble_flows,optimizer,capi,pipelines,runtime_security,federation,template_lint,attack_paths,lib}.rs`<br>`crates/clustivo-analysis/tests/f23_analysis_suite.rs` | Wave 1 Track A | 100% pure unit tests (`<5s`, zero `tokio`/I/O, zero new deps) |
| **Wave 2** | **Track D: L1 K8s & Helm Helpers** | `crates/clustivo-k8s/src/{metrics,discovery,fakekube,lib}.rs`<br>`crates/clustivo-helm/src/{template_preview,lib}.rs`<br>`crates/clustivo-k8s/tests/f23_k8s_integration.rs` | Wave 1 Track A | `fakekube` CRD/Hubble/Falco tests + `helm template`/`kustomize` option-injection & preview tests |
| **Wave 3** | **Track E: L2 Core — Sync, Web Server & WASM** | `crates/clustivo-core/Cargo.toml`<br>`crates/clustivo-core/src/{team_sync,web_server,web_assets,wasm_abi,wasm_registry}.rs`<br>`crates/clustivo-core/tests/f23_web_sync_wasm.rs` | Wave 1 + Wave 2 | Fail-closed `--allow-remote` auth, DNS-rebinding/CSRF rejection, TLS test, EtM round-trip, WASM SHA-256 + bounded dispatch |
| **Wave 3** | **Track F: L2 Core — Ops Bridges, SafetyGuard & Wiring** | `crates/clustivo-core/src/{safety,hubble_bridge,gitops_pr,local_clusters,traffic_intercept,runtime_sec,real,real_ops,mock,mock_ops,mock_seed,lib}.rs`<br>`crates/clustivo-core/src/daemon/{protocol,client,pubsub,server}.rs`<br>`crates/clustivo-core/tests/f23_ops_safety.rs` | Wave 1 + Wave 2 + Track E exports | `SafetyGuard` Read-Only/Prod/audit matrix, Falco loopback webhook auth, protected-branch refusal, `DaemonTopicSet(u16)` compatibility |
| **Wave 4** | **Track G: L3 CLI, State & Inline GUI Wiring** | `crates/clustivo-gui/src/{cli,main,state,state_models,task_manager,shell}.rs`<br>`crates/clustivo-gui/src/views/{mod,palette,inspector,topology,fleet,settings}.rs` | Wave 3 | Both default (`rune-ui`) AND `--no-default-features` builds green; `--web-server` CLI parser tests; k9s alias tests |
| **Wave 4** | **Track H: L3 New Dedicated Views & Sharded Audits** | `crates/clustivo-gui/src/views/{pipelines,runtime_security,federation,gitops_pr,templates_preview,team_sync,local_clusters}.rs`<br>`crates/clustivo-gui/tests/f23_views_audit.rs` | Wave 3 + Track G `ActiveView` | Sharded `960x620` & `1280x800` EN/VI layout audits (`<15s` per shard) |
| **Wave 5** | **Track I: Security Audit & Full Workspace Verification** | Read-only adversarial review + all 5 `AGENTS.md` gates | Wave 4 | Zero new crates in `Cargo.lock`, zero clippy warnings, all unit/integration/headless/audit suites green |

---

## 11. Verification & Security Gate Checklist

Before marking Pillar `3.21` (`F-23.1`–`F-23.10`) complete:

1. **All 5 `AGENTS.md` Workspace Gates Green:**
   ```bash
   mise exec -- cargo fmt --all -- --check
   mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
   mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings
   mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler
   mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler
   ```
2. **Zero-Bloat Dependency Gate:** `git diff Cargo.lock` contains **0 new external crates**.
3. **Adversarial Security Verification:**
   - `F-23.1`: Tampered MAC / wrong passphrase / swapped `space_id` fails closed before decryption; forbidden secret keys rejected pre-seal; `plugins.toml` never overwritten without explicit opt-in.
   - `F-23.2`: `--web-server --allow-remote` without auth refuses startup; forged `Host` / cross-site `Origin` / untrusted OIDC proxy IP rejected (`403`); Secret values redacted; Read-Only enforced end-to-end.
   - `F-23.4`: `CreateGitOpsPr` refuses pushing to `main`/`master`/`production` and rejects path escapes outside canonical `.git` root.
   - `F-23.5` / `F-23.6`: Invalid cluster names, option-injection `-` values, and shell metacharacters rejected; `LaunchTrafficIntercept` blocked in Read-Only and demands typed Prod confirmation + SQLite audit entry.
   - `F-23.7` / `F-23.8`: Non-`https://` IDP links rejected; Falcosidekick webhook refuses non-loopback bind and missing Bearer token.
   - `F-23.10`: Invalid WASM magic/version/SHA-256/privileged capability/symlink escape fails closed; bounded read-only host dispatch enforces size caps and redacts Secrets.

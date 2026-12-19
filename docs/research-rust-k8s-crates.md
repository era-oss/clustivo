# Rust Kubernetes Crate Ecosystem & Architecture Research (Clustivo)

> Research baseline aligned with `/home/oo00spy00oo/Work/Sources/broomie` (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` — read-only).
> Crate versions verified via crates.io / docs.rs as of **December 2026**. Before pinning in production, confirm exact transitive feature compatibility with `cargo tree -d` and `cargo deny` once scaffolded.

---

## 0. Alignment with Broomie Baseline

Clustivo should inherit Broomie's workspace posture so shared patterns, build flags, and developer ergonomics stay consistent:

| Setting | Broomie Value | Clustivo Recommendation |
|---|---|---|
| Cargo resolver | `resolver = "3"` | Keep `resolver = "3"` |
| Rust edition | `edition = "2024"` | Keep `edition = "2024"` |
| MSRV / Toolchain | `rust-version = "1.100"`, channel `1.100.1` (`clippy`, `rustfmt`) | Keep `1.100.1` |
| Strict lints | `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `clippy::await_holding_lock = "deny"`, `clippy::dbg_macro = "deny"`, `clippy::let_underscore_must_use = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, `unwrap_used`/`expect_used`/`todo = "warn"` | Inherit verbatim |
| Async runtime | `tokio = { version = "1.54.2", default-features = false }` | Keep `default-features = false`; enable only `rt-multi-thread`, `macros`, `sync`, `time`, `io-util`, `net`, `process`, `fs`, `signal` in the runtime crate |
| TLS baseline (`Cargo.lock`) | `rustls = "0.23.49"`, `aws-lc-rs = "1.20.0"`, `ring = "0.17.14"`, `rustls-platform-verifier = "0.7.1"` | Standardize on **`rustls` + `aws-lc-rs`** across `kube` and HTTP clients; add `rustls-platform-verifier` for corporate/OS trust |
| Serialization & config | `serde = "1.0.230"`, `serde_json = "1.0.157"`, `toml = "1.2.3"`, `directories = "6.0.0"` | Reuse exact versions |
| Compression / FS / Regex | `flate2 = "1.1.11"`, `notify = "9.0.0"`, `regex = "1.13.2"`, `aho-corasick = "1.1.5"`, `memchr = "2.8.4"`, `globset = "0.4.22"` | Reuse exact versions |
| Storage & time | `rusqlite = { version = "0.44.0", features = ["bundled"] }`, `chrono = { version = "0.4.46", features = ["serde"] }` | Reuse exact versions |
| Errors & telemetry | `thiserror = "2.0.21"`, `miette = "7.6.0"`, `tracing = "0.1.45"`, `tracing-subscriber = "0.3.24"` | Reuse exact versions |
| Light HTTP client | `ureq = { version = "3.6.0", default-features = false, features = ["rustls", "platform-verifier"] }` | Keep for non-async helpers; avoid pulling OpenSSL |
| Secrets hygiene | `zeroize = "1.9.2"` | Reuse + pair with `secrecy` & `keyring` |
| GUI / platform | `rune` + `rune-kit` (git rev pinned by Broomie), `arboard = "3.7.0"` | Keep domain crates strictly GUI-agnostic (no Rune deps in K8s/Helm/metrics crates) |

---

## 1. Kubernetes API & Authentication

### Recommended Crates

| Crate | Version | Role & Key Features |
|---|---|---|
| `kube` | `5.3.0` | Umbrella crate (`kube-core`, `kube-client`, `kube-runtime`). Recommended over depending on sub-crates individually to prevent version skew. |
| `k8s-openapi` | `0.29.0` | Typed built-in K8s structs. Enable `v1_*` feature **only in binary/top-level crates** (see multi-version strategy below). |
| `schemars` | `1.2.3` | JSON Schema generation when using `kube` `derive` / `k8s-openapi` `schemars` feature. |
| `dashmap` | `6.2.1` | Per-cluster/per-GVK concurrent maps for informer stores and watch handles. |
| `tokio-stream` | `0.1.19` | Stream combinators (`StreamExt`, `SelectAll`) for multiplexing watchers and pod logs. |
| `http` / `url` / `bytes` | `1.5.0` / `2.5.9` / `1.12.1` | Shared types for `kube::Client` raw requests, API proxy URLs, and streaming buffers. |

**Feature posture for `kube`:**
```toml
kube = { version = "5.3.0", default-features = false, features = [
  "client",
  "config",
  "runtime",
  "derive",
  "ws",          # tokio-tungstenite WebSocket backend for exec, attach, portforward
  "rustls-tls",  # pure-Rust TLS (no OpenSSL)
  "aws-lc-rs",   # aligns with Broomie's rustls crypto provider
  "socks5",      # SOCKS5 proxy support via hyper-util
  "oauth",       # GKE legacy/tame-oauth support
  "oidc",        # OIDC helper support
] }
```
> Verify exact optional feature names (e.g., `http-proxy` / `client-proxy` / `ws`) against `kube` 5.3.0's `Cargo.toml` during scaffolding; `kube` 5.x unified several breaking dependency updates (e.g. `tower-http`, `base64`, `syn`).

### Core API & Caching Architecture

1. **Multi-Cluster Client Pool (`kube::Client` + `Config`)**
   - Watch `~/.kube/config` (and `$KUBECONFIG` colon/semicolon-separated paths, splitting properly on Windows `;` vs Unix `:`) using `notify = "9.0.0"`.
   - Load named contexts via `Kubeconfig::read()` / `Config::from_custom_kubeconfig(kc, &KubeConfigOptions { context: Some(ctx), .. })`.
   - Keep one `Arc<ClusterSession>` per connected cluster holding: `Client`, `Discovery` cache, active `watcher`/`reflector` task handles (`CancellationToken` via `tokio-util = "0.7.20"`), `Store<DynamicObject>` registries, and detected server version (`client.apiserver_version()`).
   - Never hold `std::sync::Mutex` across `.await` (`clippy::await_holding_lock = "deny"`).

2. **Discovery & Dynamic Resources (`DynamicObject`)**
   - Use **`Discovery::new(client.clone()).run_aggregated().await?`** on K8s >= 1.26 (with automatic fallback to legacy discovery on older clusters). Aggregated discovery slashes API round-trips when enumerating hundreds of CRDs (ArgoCD, Flux, Cert-Manager, Istio, Prometheus Operator, Crossplane).
   - Resolve `GroupVersionKind` → `(ApiResource, ApiCapabilities)` dynamically; construct `Api<DynamicObject>` using `caps.scope` (Namespaced vs Cluster).
   - Cache discovered `(GVK, ApiResource, ApiCapabilities)` per cluster and refresh on CRD watch events (`apiextensions.k8s.io/v1` `CustomResourceDefinition`).

3. **Multi-Version `k8s-openapi` Strategy (CRITICAL for a Desktop IDE)**
   - **Limitation:** `k8s-openapi` permits **only one** `v1_*` feature flag per dependency graph (`v1_34`, `v1_35`, `v1_36`, or `latest`).
   - **Library crate rule:** Internal crates (`clustivo-k8s`, `clustivo-diagnostics`, etc.) MUST depend on `k8s-openapi = "0.29.0"` **without** any `v1_*` feature flag and guard version-specific fields using `k8s_if_ge_1_34!` / `k8s_if_le_1_33!` macros.
   - **Binary crate rule:** Enable a single baseline feature (e.g. `v1_34` or `latest`) in the final desktop binary crate.
   - **Runtime fallback for older/newer clusters:**
     - **Default table/tree/YAML inspector path uses `DynamicObject`**, never typed `k8s-openapi` structs, so deserialization never fails when a cluster has older/removed fields or newer beta fields (e.g. `Ingress` v1beta1 vs v1, `HorizontalPodAutoscaler` v2 vs v2beta2, sidecar `initContainers` fields).
     - Use typed `k8s-openapi` structs only for well-stabilized helpers (e.g., `Pod`, `Event`, `SelfSubjectAccessReview`, `Node`), or defensively extract optional fields from `serde_json::Value` for version-skewed objects.

4. **Informer Caching (`watcher` / `reflector` / `Store`)**
   - Build a lazy **Subscription-Driven Watch Manager**: only start a `watcher` + `reflector` for `(cluster_id, gvk, namespace_scope)` when a view, topology graph, badge counter, or health check needs it, and tear it down after an idle TTL.
   - Wire `reflector(writer, watcher(api, watcher_config).default_backoff())` and expose read-only `Store<DynamicObject>` snapshots (`reader.state()` / `reader.get(&ObjectRef)`).
   - Emit coalesced diff notifications (e.g. `tokio::sync::watch` or bounded `mpsc` ticking at 16–100 ms) so Rune UI never re-renders on every individual watch frame during a cluster rollout storm.
   - Use **list-watch pagination & `fieldSelector`/`labelSelector`** for massive clusters; fall back to `metadata.only` (`PartialObjectMetadata<DynamicObject>` / `Api::list_metadata`) for overview lists of thousands of Pods/Secrets/ConfigMaps when full specs aren't open.

5. **Logs, Exec, Attach, Port-Forward**
   - **`Api::log_stream(pod, &LogParams)`**: returns async `Bytes` stream (`follow`, `previous`, `tail_lines`, `since_seconds`, `timestamps`, `container`). Pair with `tokio::io::AsyncBufReadExt` / line splitter over `Bytes` (see Section 4).
   - **`Api::exec` & `Api::attach`** (requires `ws` feature): WebSocket upgrade yielding `AttachedProcess` with `stdin()`, `stdout()`, `stderr()`, and `terminal_size()` resize sender (`tty: true`).
     > Note: verify exact `Api::exec` argument signature in `kube` 5.3.0 (`pods.exec(name, command, &ap)` vs `AttachParams` struct field).
   - **`Api::portforward(pod, &[remote_port])`**: returns duplex `tokio::io::AsyncRead + AsyncWrite` stream via `pf.take_stream(remote_port)`. Bind a local `tokio::net::TcpListener` (`127.0.0.1:<local_port>` or `[::1]`) and `tokio::io::copy_bidirectional` per accepted connection.
   - **Service port-forwarding** (like Lens/k9s): K8s API has no direct service portforward subresource; resolve `Service` selector → ready `Pod` (matching `Endpoints`/`EndpointSlice` targetPort) and tunnel to that Pod, transparently rebinding if the Pod terminates.
   - **Node debug shell**: create an ephemeral privileged pod (or `node-debugger` image pod with `hostPID`, `hostNetwork`, host rootfs mount) and `exec` into it; auto-delete on tab close with explicit user confirmation/label (`app.kubernetes.io/managed-by=clustivo`).

6. **Server-Side Apply & Dry-Run**
   - Use `Patch::Apply(&obj)` with `PatchParams::apply("clustivo").force()` (only set `force()` on explicit user conflict resolution).
   - Validate edits before applying using `PatchParams::apply("clustivo").dry_run()` (`dryRun=All`), surfacing admission webhook rejections and schema errors inline before mutating etcd.
   - For multi-document YAML authoring, split on `---` boundaries, resolve each doc's GVK through `Discovery`, and apply in dependency order (Namespaces/CRDs → ConfigMaps/Secrets/RBAC → Workloads/Services).

7. **Exec Credential Plugins & Cloud Auth (EKS / GKE / AKS / OIDC)**
   - `kube-client` natively supports `client.authentication.k8s.io/v1` and `v1beta1` `exec` plugins, client certs (mTLS), bearer tokens, basic auth, and environment `env`/`drop_env` directives.
   - **EKS:** `aws eks get-token` (works via `exec` plugin).
   - **GKE:** `gke-gcloud-auth-plugin` (works via `exec` plugin; keep `oauth` feature for legacy `auth-provider: gcp`).
   - **AKS:** `kubelogin` (Entra ID / OIDC `exec` plugin).
   - **OIDC / Teleport / Rancher / Proxies:** works via `exec` plugins, bearer tokens, or `kube::config` `oidc` support.
   - **CRITICAL Windows GUI Pitfall:** When Clustivo is compiled as a Windows GUI subsystem binary (`#![windows_subsystem = "windows"]`), `kube-client` spawning `aws.exe`, `kubelogin.exe`, `gcloud.cmd`, or `az.exe` can flash a black `conhost.exe` window on every token refresh if `CREATE_NO_WINDOW` (`0x08000000`) is not set on child process creation!
     - **Mitigation:** Test `kube` 5.3.0 on Windows GUI builds immediately. If flicker occurs, intercept/custom-wrap exec token refresh (or patch/upstream `creation_flags(CREATE_NO_WINDOW)` in `kube-client`'s exec runner) and resolve `.cmd`/`.bat` shims properly. Also resolve binaries via `which = "6.0.3"` and inherit the user's login shell `PATH` on macOS GUI launches (macOS Finder launches apps with a stripped `/usr/bin:/bin` `PATH`, breaking `aws`/`kubelogin`/`helm` discovery unless Clustivo resolves the shell PATH once at startup!).

---

## 2. Helm & GitOps

### Recommended Crates

| Crate | Version | Role |
|---|---|---|
| `base64` | `0.23.1` | Double-base64 decoding of Helm v3 release secrets |
| `flate2` | `1.1.11` | Gzip decompression (already in Broomie) |
| `serde_json` | `1.0.157` | Parse Helm release JSON payload (already in Broomie) |
| `serde-saphyr` | `3.1.0` | Parse/serialize Helm values & rendered manifests |
| `which` | `6.0.3` | Locate `helm` / `kubectl` / `argocd` / `flux` CLIs cross-platform |
| `similar` | `3.2.1` | Diff Helm release manifests/values between revisions |

### Native Helm v3 Release Secret Inspection (Zero CLI Latency)

Helm v3 stores releases as Kubernetes `Secret` objects of type `helm.sh/release.v1` named `sh.helm.release.v1.<release>.v<revision>` (with labels `owner=helm`, `name=<release>`, `status=<deployed|superseded|failed|uninstalled|pending-*>`, `version=<rev>`).

**Exact decoding pipeline (pure Rust, instant read-only view):**
1. List/watch Secrets with label selector `owner=helm` (or `type=helm.sh/release.v1`).
   - *Optimization:* For large clusters, watch `metadata` only for the list, and fetch full Secret `.data["release"]` lazily when inspecting a release or revision.
2. **Decode step 1 (Kubernetes Secret layer):** Base64-decode `secret.data["release"]` (note: `k8s-openapi`'s `ByteString` is already base64-decoded once by serde; `DynamicObject` leaves it base64-encoded as a JSON string — be careful not to decode twice or thrice!).
3. **Decode step 2 (Helm layer):** Base64-decode again (`base64::engine::general_purpose::STANDARD`).
4. **Decode step 3 (Compression):** Gzip-decompress with `flate2::read::GzDecoder` (wrap with a bounded `.take(MAX_RELEASE_BYTES)` guard against zip-bomb / malformed secrets, e.g., 64 MiB).
5. **Decode step 4 (JSON):** Deserialize into a lightweight typed `HelmRelease` struct (`name`, `namespace`, `version`, `info { first_deployed, last_deployed, deleted, description, status, notes }`, `chart { metadata, values }`, `config` (user-supplied values), `manifest` (rendered multi-doc YAML), `hooks`).
6. **Note on Helm v3 ConfigMaps driver:** If a cluster uses `--driver=configmap`, read the same field from `ConfigMap.data["release"]` (note: ConfigMaps omit the K8s base64 wrapper, so only **single** base64 decode + gzip + JSON!).
7. **Revision Diffing:** Decode rev `N-1` and rev `N` in memory and feed `manifest` / `config` strings into `similar` (`TextDiff::from_lines`) — instant, offline, zero subprocess spawns.

### Mutating Helm Operations (CLI Orchestration)

For **repo add/search/update, chart pull, `helm template`, install, upgrade, rollback, uninstall, test**, shell out to the user's `helm` binary using `tokio::process::Command`:
- Always pass `--kubeconfig` / `--kube-context` / `--namespace` explicitly (never rely on global current-context mutation).
- Stream `stdout`/`stderr` live into a task drawer; support cancellation.
- On Windows GUI builds, set `CREATE_NO_WINDOW` via `CommandExt::creation_flags(0x0800_0000)`.
- On macOS, pass the hydrated login-shell `PATH` (e.g. Homebrew `/opt/homebrew/bin`).
- For `install`/`upgrade`, support `--dry-run=server` preview + manifest diff before executing live mutation.

### Dynamic ArgoCD & Flux GitOps Inspection

Watch these CRDs dynamically via `Discovery` + `Api<DynamicObject>` (gracefully skip groups not installed on the cluster):

| Platform | Group / Version | Kind | Key Status Fields to Surface |
|---|---|---|---|
| **Argo CD** | `argoproj.io/v1alpha1` | `Application` | `status.sync.status`, `status.health.status`, `status.operationState`, `status.resources[]`, `status.sync.revision`, `spec.source(s)` |
| **Argo CD** | `argoproj.io/v1alpha1` | `ApplicationSet` | `status.conditions[]`, generated child Applications |
| **Argo CD** | `argoproj.io/v1alpha1` | `AppProject` | Permitted repos/destinations/cluster resources |
| **Flux CD** | `source.toolkit.fluxcd.io/v1` | `GitRepository` | `status.conditions[]`, `status.artifact.revision` |
| **Flux CD** | `source.toolkit.fluxcd.io/v1` | `OCIRepository` | `status.conditions[]`, `status.artifact.digest` |
| **Flux CD** | `source.toolkit.fluxcd.io/v1` | `HelmRepository` / `HelmChart` | `status.conditions[]`, `status.artifact` (check `v1` / `v1beta2`) |
| **Flux CD** | `kustomize.toolkit.fluxcd.io/v1` | `Kustomization` | `status.conditions[]`, `status.lastAppliedRevision`, `status.inventory.entries[]` |
| **Flux CD** | `helm.toolkit.fluxcd.io/v2` | `HelmRelease` | `status.conditions[]`, `status.history[]`, `status.lastAttemptedRevision` |

*Fallback:* Support both `v1` and legacy `v1beta2` / `v2beta2` / `v2beta1` by picking `group.recommended_version()` from `Discovery`.
*Quick Actions:* Patch annotations natively to trigger reconcile/sync without needing `argocd`/`flux` CLIs (e.g., Flux `reconcile.fluxcd.io/requestedAt`, ArgoCD `argocd.argoproj.io/refresh: hard` / `normal`, suspend/resume toggle on `spec.suspend`).

---

## 3. Metrics, Diagnostics, RBAC & Topology Graph

### Recommended Crates

| Crate | Version | Role |
|---|---|---|
| `k8s-metrics` | `0.29.0` | Typed `metrics.k8s.io/v1beta1` `PodMetrics` & `NodeMetrics` aligned with `k8s-openapi 0.29`. |
| `prometheus-http-query` | `0.9.0` | Optional high-level PromQL client **for external direct Prometheus URLs only**. |
| `reqwest` | `0.13.5` | Optional HTTP client (`default-features = false`, `rustls`, `json`) if connecting to external Prometheus directly outside `kube::Client`. |
| `petgraph` | `0.8.3` | Directed graph for `ownerReferences` + selector topology, Helm/GitOps ownership, and RBAC effective-permission graphs. |
| `lru` | `0.19.0` | TTL/bounded caches for `SelfSubjectAccessReview` results and short-window metric series. |

### Metrics Server (`metrics.k8s.io/v1beta1`)
- Detect availability via `Discovery` (`metrics.k8s.io`).
- Query `Api::<k8s_metrics::v1beta1::PodMetrics>::all(client)` and `NodeMetrics::all(client)` on a configurable polling interval (default 10–15 s, paused when window is unfocused/minimized).
- Normalize Kubernetes CPU quantities (`m`, `n`, cores) and memory quantities (`Ki`, `Mi`, `Gi`, `Ti`, base-10 vs base-2) in a dedicated pure-Rust `quantity.rs` parser so CPU/mem tables, Goldilocks-style **requests vs limits vs actual usage** bars, and sort orders are exact.

### Prometheus Auto-Discovery & K8s API Proxy (Lens-style)
**Key Architectural Decision:** Do **not** route in-cluster Prometheus queries through `reqwest`! Instead, proxy them through **`kube::Client`** using the Kubernetes API server's service proxy subresource:
```
GET /api/v1/namespaces/{ns}/services/{scheme}:{service_name}:{port}/proxy/api/v1/query
GET /api/v1/namespaces/{ns}/services/{scheme}:{service_name}:{port}/proxy/api/v1/query_range
```
- **Why this wins:** Automatically inherits **all** kubeconfig authentication (EKS/GKE/AKS exec plugins, client certs, OIDC), corporate HTTP/SOCKS5 proxies, and cluster CA verification with zero extra TLS config or `portforward` setup!
- **Auto-discovery heuristic (run once on connect, cached, user-overridable):**
  1. Check user override in local SQLite (`cluster_settings.prometheus_url` or explicit `service_ref`).
  2. Scan discovered `Service` objects for well-known label/name patterns in priority order:
     - `prometheus-k8s` (`monitoring`), `prometheus-operated` (`monitoring` / `observability`), `kube-prometheus-stack-prometheus`, `prometheus-server`, `victoria-metrics` / `vmselect`, `thanos-querier`.
     - Labels `app.kubernetes.io/name=prometheus`, `app=prometheus`, `app=kube-prometheus-stack-prometheus`.
     - Open port named `http-web`, `web`, `http`, or port `9090` / `8481` / `10902`.
  3. Probe `/api/v1/status/buildinfo` or `/api/v1/query?query=up` through the proxy to confirm reachability and detect metric flavor (standard `kube-state-metrics` + `cadvisor` / `node_exporter` vs OpenShift vs GKE managed).
- **Minimal shared PromQL response structs:** Deserialize Prometheus's tiny `{ status, data: { resultType, result: [{ metric, value | values }] } }` directly with `serde_json` over `kube::Client::send(req)` — avoids pulling `reqwest` if external Prometheus URLs aren't configured.
- Keep `prometheus-http-query = "0.9.0"` + `reqwest = "0.13.5"` as an optional feature (`external-prometheus`) only for direct external URLs/Grafana/Thanos outside the cluster API proxy.

### Cluster Health & Linting Engine (Popeye-like, Pure Rust)
Implement as a pure-Rust trait-based rules crate (`clustivo-linter`) operating directly on `Store<DynamicObject>` snapshots (zero extra API calls once caches are warm):
- Each rule implements `fn check(&self, ctx: &ClusterSnapshot) -> Vec<Finding>` returning `{ severity: Ok | Info | Warn | Error, rule_id, gvk, namespace, name, message, remediation }`.
- Categories: Workloads (missing resource requests/limits, `:latest` tag, missing liveness/readiness probes, single-replica Deployments, deprecated `apiVersion`, root/privileged containers, `CrashLoopBackOff` / high restarts), Networking (Services with zero matching endpoints, orphaned Endpoints, Ingress pointing to missing Service/Secret/TLS), Storage (unbound/unused PVCs, `hostPath` volumes), Config/Secrets (unused ConfigMaps/Secrets, missing Secret refs), RBAC (wildcard `*` verbs/resources, `cluster-admin` bindings to default `ServiceAccount`).
- Emit a weighted 0–100 health score per category and cluster-wide (just like Popeye).
- Support ignore rules / per-cluster suppressions stored in SQLite/TOML.

### RBAC Permissions & `SelfSubjectAccessReview`
- Use `k8s_openapi::api::authorization::v1::SelfSubjectAccessReview` (and `SubjectAccessReview` for "impersonate/inspect user or ServiceAccount") to check exact UI action enablement (can edit/delete/exec/logs/scale/view secrets?) so buttons disable cleanly with tooltips instead of throwing 403 errors.
- Cache SSAR results in an `lru` map keyed by `(cluster_id, group, resource, subresource, verb, namespace)` with short TTL (e.g., 60 s) and invalidate on RBAC watch events.
- Build an **effective permissions graph** (`petgraph::DiGraph`) connecting `User` / `Group` / `ServiceAccount` → `RoleBinding` / `ClusterRoleBinding` → `Role` / `ClusterRole` → expanded `PolicyRule` edges (supporting "who can read Secrets in prod?" and "what can Pod X's SA do?" reverse lookups).

### Topology / XRay Graph Builder (`petgraph = "0.8.3"`)
Build a typed `StableGraph<ResourceNode, RelationEdge>` in `clustivo-graph` from `Store<DynamicObject>` snapshots:
- **Deterministic edges:** `metadata.ownerReferences` (`Deployment → ReplicaSet → Pod`, `StatefulSet → Pod`, `Job → Pod`, `CronJob → Job`, `Application → child`).
- **Selector edges:** `Service.spec.selector` → `Pod.metadata.labels`, `NetworkPolicy.spec.podSelector` → `Pod`, `PodDisruptionBudget` → `Pod`, `HPA.spec.scaleTargetRef` → workload, `ServiceMonitor` → `Service`.
- **Reference edges:** `Pod.spec.volumes` → `ConfigMap`/`Secret`/`PVC` → `PV` → `StorageClass`, `envFrom`/`valueFrom` → `ConfigMap`/`Secret`, `serviceAccountName` → `ServiceAccount`, `Ingress` → `Service` + TLS `Secret`, `Gateway`/`HTTPRoute` (Gateway API) → `Service`.
- Run layout algorithms (layered Dagre/Sugiyama-like column ranking by resource tier) inside the pure-Rust graph crate, returning `(x, y)` coordinates + edges for Rune canvas rendering.

---

## 4. Embedded Terminal, PTY & High-Throughput Log Viewer

### Recommended Crates

| Crate | Version | Role |
|---|---|---|
| `portable-pty` | `0.9.0` | Cross-platform PTY spawning (Unix `openpty`/`forkpty`, Windows **ConPTY**) for local context-scoped shells (`kubectl`, `helm`, `k9s`, bash/zsh/PowerShell). |
| `alacritty_terminal` | `0.26.0` | Full-featured battle-tested VT/xterm terminal grid, reflow, scrollback, selection, search, bracketed paste, alternate screen (`vim`, `htop`, `less` work accurately). |
| `vt100` | `0.18.1` | Lighter alternative if minimal dependencies / simple pod `exec` grid is preferred. |
| `vte` | `0.15.0` | Low-level ANSI/VT state machine (used by `alacritty_terminal`). |
| `anstyle-parse` / `strip-ansi-escapes` | `1.0.1` / `0.2.1` | Fast ANSI SGR span parsing for log coloring (far lighter than a full VT emulator) and stripping ANSI codes before regex/fuzzy search or clipboard copy. |
| `ringbuf` | `0.6.0` | Lock-free SPSC ring buffer for bounded byte/line streaming between async reader tasks and UI thread. |

### `alacritty_terminal` vs `vt100` Decision
- **Recommend `alacritty_terminal = "0.26.0"`** for Clustivo's embedded terminal tabs (local shell + pod `exec` + node debug shell). It accurately handles alternate screen buffers, truecolor, mouse reporting, bracketed paste, Unicode wide characters, URL detection, and fast damage tracking (rendering only changed rows in Rune).
- **Keep `vt100 = "0.18.1"`** only as a fallback if `alacritty_terminal`'s dependency footprint or API churn complicates a minimal MVP spike.

### Cross-Platform PTY Architecture & Pitfalls
1. **Two distinct terminal transports behind one `TerminalBackend` trait:**
   - **Local Shell Backend:** `portable_pty::native_pty_system().openpty(size)` spawning `$SHELL` / `pwsh.exe` / `powershell.exe` / `cmd.exe` with `KUBECONFIG` and a **per-tab isolated kubeconfig context** (or temporary merged kubeconfig file so switching contexts inside Clustivo doesn't clobber the user's global `~/.kube/config`!).
   - **Remote Exec / Node Shell Backend:** `kube::Api::exec` WebSocket streams (`stdin`, `stdout`, `stderr`, `terminal_size`) bridged directly into `alacritty_terminal`'s parser — **zero local `kubectl` binary or ConPTY needed** for remote pod shells!
2. **Windows ConPTY Caveats (`portable-pty = "0.9.0"`):**
   - **Hang on child exit:** Unlike Unix PTYs where closing the slave side sends EOF, Windows ConPTY may fail to emit EOF on the reader pipe after the child exits. Always `tokio::select!` / race reader shutdown against `child.wait()`, explicitly drop the master writer handle, and cancel reader threads on tab close to avoid zombie `conhost.exe` processes.
   - **Resize latency & artifacts:** ConPTY processes `ResizePseudoConsole` asynchronously. Debounce UI drag-resize events (e.g., 50 ms) before calling `master.resize(...)`.
   - **Line endings:** Explicitly handle `\r\n` vs `\n` and `ENABLE_VIRTUAL_TERMINAL_PROCESSING`.
3. **macOS / Linux:**
   - Pass `TERM=xterm-256color`, `COLORTERM=truecolor`.
   - Hydrate `PATH` from login shell on macOS GUI launches.

### High-Throughput Streaming Multi-Pod Log Viewer (Stern-like)
- **Never** feed log streams through `alacritty_terminal` — use a dedicated virtualized line buffer:
  - Fixed-capacity ring buffer (`VecDeque<LogLine>` bounded by e.g. 50,000–200,000 lines or byte budget, e.g. 64 MiB per viewer) + `ringbuf` / bounded `tokio::sync::mpsc` channel for backpressure.
  - Each `LogLine` stores: `timestamp` (parsed RFC3339 when `timestamps: true`), `pod_idx` (interned u16 with deterministic color palette), `container_idx` (interned u16), `raw_text: Box<str>` (or arena/compact chunk), `plain_offset`/stripped text lazily computed for search, and `is_match` / ANSI style spans (parsed with `anstyle-parse = "1.0.1"` / `strip-ansi-escapes = "0.2.1"`).
- **Multi-pod fan-in:** Watch Pods matching deployment/service/label selector; automatically attach `log_stream` for newly created Pods and detach terminated Pods (keep final tail lines visible with a dimmed `[terminated]` marker).
- **Search & filtering:**
  - Plain substring / literal match: `memchr = "2.8.4"` / `aho-corasick = "1.1.5"` (already in Broomie) — ultra-fast SIMD scanning.
  - Regex mode: `regex = "1.13.2"` (already in Broomie).
  - Fuzzy mode: `nucleo-matcher = "0.3.1"`.
  - JSON log auto-detection: pretty-print selected JSON log line in a side inspector, extract `level`/`severity`/`msg` badges when present.
- **UI batching:** Drain incoming log lines on a 16–33 ms UI tick, never triggering a layout pass per line. Pause/auto-scroll toggle ("follow tail") with instant jump-to-bottom.

---

## 5. YAML, JSON, Diff, Search, Syntax Highlighting & Local Storage

### Recommended Crates

| Crate | Version | Role & Notes |
|---|---|---|
| `serde-saphyr` | `3.1.0` | **Primary YAML crate.** Safe-Rust (no unsafe), panic-free, merge-key support, input budget guards against billion-laughs DoS, MSRV 1.89+, good `miette` diagnostics. Replaces deprecated `serde_yaml`. |
| `serde_yaml_ng` | `0.10.0` | Fallback only if a specific round-trip/formatting quirk requires libyaml compatibility. **Do NOT use `serde_yml`** (archived/deprecated, `RUSTSEC-2025-0068`). |
| `similar` | `3.2.1` | Unified & side-by-side inline diffing (Helm revisions, live vs edited YAML, GitOps drift, secret comparison). |
| `syntect` | `5.3.0` | Syntax highlighting for YAML, JSON, TOML, logs, Dockerfile, shell scripts. Load syntax/theme sets once via `OnceLock`; map theme tokens to active Rune theme palette. |
| `jsonpath-rust` | `1.0.0` | Full RFC 9535 JSONPath querying & filtering against `DynamicObject` / `serde_json::Value`. |
| `serde_json_path` | `0.7.2` | Alternative stricter JSONPath crate (good if preferring typed error reporting). |
| `json-patch` | `5.0.0` | RFC 6902 JSON Patch & RFC 7386 Merge Patch computation for generating minimal patches & client-side 3-way merge previews. |
| `nucleo-matcher` | `0.3.1` | Helix-grade fuzzy matcher for command palette (`Cmd/Ctrl+K`, k9s `:po` mode), resource jump, and log fuzzy filtering. |
| `nucleo` | `0.5.0` | Optional multi-threaded background matcher wrapper if indexing 100k+ cluster objects interactively. |
| `indexmap` | `2.15.0` | Preserve YAML key insertion order when inspecting/editing manifests (`metadata`, `spec`, `status`). |
| `rusqlite` | `0.44.0` (`bundled`) | Local SQLite DB (already in Broomie) for state that needs indexing/transactions. |
| `toml` | `1.2.3` | Human-editable config & themes/keybindings/hotkeys (already in Broomie). |
| `directories` | `6.0.0` | Cross-platform XDG / `%APPDATA%` / `~/Library/Application Support` paths (already in Broomie). |
| `uuid` | `1.29.3` | Stable IDs for saved clusters, workspaces, port-forwards, bookmarks, terminal tabs. |
| `keyring` | `4.2.0` | OS secure store (macOS Keychain, Windows Credential Manager, Linux Secret Service) for user-entered tokens / external Prometheus passwords. |
| `secrecy` | `0.10.3` | `SecretString` wrapper so kubeconfig tokens, decoded Secret values, and credentials never leak into `Debug` logs or `tracing`. |

### Practical Patterns
- **`managedFields` stripping:** Provide a non-destructive toggle ("Hide `managedFields`") that clones the `serde_json::Value` and removes `metadata.managedFields` (plus optionally `kubectl.kubernetes.io/last-applied-configuration` and read-only `status` when exporting clean manifests). Never strip silently on raw edit-submit unless using Server-Side Apply!
- **3-way merge / conflict diff:** Keep `(base_snapshot, user_edited, latest_live)` in the editor state. Compute line diffs with `similar = "3.2.1"` and structured JSON patches with `json-patch = "5.0.0"` so when a concurrent update bumps `resourceVersion`, Clustivo shows an actionable side-by-side merge dialog instead of silently overwriting.
- **Decoded Secret UX:** Store decoded Secret entries wrapped in `secrecy::SecretString` / `zeroize` buffers, masked by default with per-key reveal + auto-clear clipboard timer.
- **Local persistence split (SQLite vs TOML):**
  - **TOML (`config.toml`, `keymaps.toml`, `aliases.toml`, `themes/*.toml`):** user-editable preferences, k9s-style resource aliases, hotkeys, custom PromQL snippets, skins.
  - **SQLite (`clustivo.db` via `rusqlite` `bundled`, WAL mode):** saved cluster metadata (display name, icon, group/folder, color accent, pinned Prometheus service ref, kubeconfig source path), workspaces & open tab layouts, saved port-forward profiles, bookmarks, hotbar items, command history, Popeye rule suppressions.
  - **OS Keyring (`keyring = "4.2.0"`):** external Prometheus basic/bearer credentials, custom OIDC client secrets (never plaintext in SQLite/TOML).

---

## 6. TLS & Cross-Platform Pitfalls (`rustls` vs `native-tls`)

### Recommendation: Pure **`rustls` + `aws-lc-rs`** (NO `native-tls` / OpenSSL)

| Dimension | `rustls` + `aws-lc-rs` (Recommended) | `rustls` + `ring` | `native-tls` / OpenSSL |
|---|---|---|---|
| Alignment with Broomie | **Matches Broomie** (`rustls 0.23.49`, `aws-lc-rs 1.20.0`, `rustls-platform-verifier 0.7.1`) | Also in Broomie's lockfile transitively | Breaks Broomie's pure-Rust HTTP posture |
| Cross-compile & packaging (Win/macOS/Linux) | Easy static link; no OpenSSL DLL/dylib shipping hell on Windows or musl/AppImage | Slightly lighter build footprint | Painful OpenSSL linking/version skew across Linux distros & Windows |
| Windows build requirements | **No CMake required** for non-FIPS builds; falls back to prebuilt NASM objects automatically (`AWS_LC_SYS_PREBUILT_NASM=1`). Needs standard MSVC Build Tools. | No CMake/NASM | Requires vcpkg/OpenSSL or vendored Perl+NASM |
| FIPS / modern algorithms | Yes (FIPS-ready AWS-LC, active BoringSSL fork) | No FIPS certification | Dependent on system OpenSSL |
| OS trust store / corporate CAs | Opt-in via `rustls-platform-verifier` (Windows Schannel store, macOS Security.framework, Linux `/etc/ssl`) | Same | Automatic via OS, but misses custom `rustls` ergonomics |

### Critical TLS & Kubeconfig Pitfalls & Mitigations

1. **Corporate Proxy / MITM CAs (Zscaler, Netskope, Internal PKI)**
   - **Pitfall:** Kubeconfig carries the cluster CA (`certificate-authority-data`), *not* the corporate proxy's TLS interception CA. Standard `rustls` (`webpki-roots`) fails with `UnknownIssuer`.
   - **Mitigation:**
     - Support explicit `SSL_CERT_FILE` / `SSL_CERT_DIR` env vars + optional per-cluster CA bundle override (`config.root_cert_file` — `kube` periodically re-reads it for rotation).
     - For external HTTPS calls (external Prometheus, Helm/OCI metadata, update checks), use **`rustls-platform-verifier = "0.7.1"`** (already used by Broomie's `ureq`), which delegates directly to **Windows CryptoAPI/Schannel**, **macOS Security.framework**, and **Linux system CA store**.
     - Expose an explicit, visibly badged per-cluster "Insecure Skip TLS Verify" toggle **only** matching `insecure-skip-tls-verify: true` in kubeconfig or explicit user opt-in (never default).

2. **`rustls` Global `CryptoProvider` Panic**
   - **Pitfall:** `rustls 0.23+` panics at runtime if both `aws-lc-rs` and `ring` features get pulled in transitively and no default process-wide provider is installed before the first TLS handshake.
   - **Mitigation:** Install `rustls::crypto::aws_lc_rs::default_provider().install_default()` once at startup in `main()` before initializing any `kube::Client` or HTTP client. Audit with `cargo tree -i ring` to avoid unnecessary duplicate crypto backends where possible.

3. **PEM Parsing (`rustls-pemfile` is DEPRECATED!)**
   - **Advisory:** `RUSTSEC-2025-0134` marks `rustls-pemfile` archived/unmaintained.
   - **Mitigation:** Use **`rustls-pki-types = "1.16"`** (`PemObject` trait: `CertificateDer::pem_file_iter`, `PrivateKeyDer::from_pem_file`) for any custom PEM handling in Clustivo. Do **not** add `rustls-pemfile` directly.

4. **Client Certificates (PKCS#1, PKCS#8, SEC1 ECDSA)**
   - **Pitfall:** Clusters built with `kubeadm`, k3s, kind, minikube, or older OpenSSL issue client private keys in mixed formats (`BEGIN RSA PRIVATE KEY` PKCS#1, `BEGIN EC PRIVATE KEY` SEC1, or `BEGIN PRIVATE KEY` PKCS#8). Historically, older `rustls` parsers rejected SEC1 ECDSA or CRLF-terminated PEMs copied from Windows editors.
   - **Mitigation:** `rustls-pki-types::PrivateKeyDer` supports all three (`Pkcs8`, `Pkcs1`, `Sec1`). Add unit tests covering RSA PKCS#1, RSA PKCS#8, EC P-256 SEC1, EC P-256 PKCS#8, encrypted-key clear error messaging (prompt user instead of opaque `BadDER`), and CRLF line endings.

5. **Windows & macOS Desktop Process Pitfalls Checklist**
   - **Windows `KUBECONFIG` separator:** `;` (not `:`) — handle cross-platform splitting when loading multiple kubeconfig files.
   - **Windows console window flicker:** Pass `CREATE_NO_WINDOW` (`0x0800_0000`) when spawning `helm`, `kubectl`, or kubeconfig `exec` credential plugins from a GUI subsystem binary.
   - **Windows ConPTY lifecycle:** Race reader threads against `child.wait()` and debounce resizes.
   - **macOS GUI `PATH`:** Resolve login-shell `PATH` asynchronously at startup (`$SHELL -lc 'printf %s "$PATH"'` with short timeout) so Homebrew-installed `aws`, `gcloud`, `kubelogin`, `helm`, `kubectl` work when launched from Finder/Spotlight.
   - **Linux Wayland / Secret Service:** `arboard` already enables `wayland-data-control` (matching Broomie); handle missing Secret Service daemon gracefully when using `keyring` (fall back to in-memory session storage with warning banner, never crash).

---

## 7. Recommended `[workspace.dependencies]` Snippet

```toml
# --- Kubernetes & Metrics ---
kube = { version = "5.3.0", default-features = false, features = [
  "client", "config", "runtime", "derive", "ws",
  "rustls-tls", "aws-lc-rs", "socks5", "oauth", "oidc",
] }
k8s-openapi = "0.29.0" # Enable ONE v1_* feature (e.g. "v1_34" or "latest") ONLY in binary crate
k8s-metrics = "0.29.0"
schemars = "1.2.3"
# Optional direct external Prometheus (in-cluster uses kube::Client API proxy instead)
prometheus-http-query = { version = "0.9.0", default-features = false }
reqwest = { version = "0.13.5", default-features = false, features = ["json", "rustls"] }

# --- TLS / Crypto / Secrets (aligned with Broomie) ---
rustls = "0.23.49"
rustls-pki-types = { version = "1.16", features = ["std", "alloc"] }
rustls-platform-verifier = "0.7.1"
aws-lc-rs = "1.20.0"
secrecy = "0.10.3"
keyring = "4.2.0"
zeroize = "1.9.2"

# --- Async / Concurrency / HTTP ---
tokio = { version = "1.54.2", default-features = false }
tokio-util = "0.7.20"
tokio-stream = "0.1.19"
futures-util = "0.3.34"
http = "1.5.0"
url = "2.5.9"
bytes = "1.12.1"
dashmap = "6.2.1"
lru = "0.19.0"

# --- Helm / YAML / JSON / Diff / Search / Graph ---
base64 = "0.23.1"
flate2 = "1.1.11"
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
serde-saphyr = "3.1.0"
json-patch = "5.0.0"
jsonpath-rust = "1.0.0"
similar = "3.2.1"
syntect = "5.3.0"
nucleo-matcher = "0.3.1"
petgraph = "0.8.3"
indexmap = "2.15.0"

# --- Terminal / PTY / Logs ---
portable-pty = "0.9.0"
alacritty_terminal = "0.26.0"
anstyle-parse = "1.0.1"
strip-ansi-escapes = "0.2.1"
ringbuf = "0.6.0"
memchr = "2.8.4"
aho-corasick = "1.1.5"
regex = "1.13.2"

# --- Local State & OS ---
rusqlite = { version = "0.44.0", features = ["bundled"] }
toml = "1.2.3"
directories = "6.0.0"
notify = "9.0.0"
chrono = { version = "0.4.46", features = ["serde"] }
uuid = { version = "1.29.3", features = ["v4", "serde"] }
which = "6.0.3"
```

---

## 8. Suggested Domain Crate Split (GUI-Agnostic)

Mirroring Broomie's separation between headless logic crates and Rune GUI:

1. `clustivo-core` — shared IDs, error types, quantity parser (CPU/mem), kubeconfig watching, TOML config, SQLite state, keyring helpers.
2. `clustivo-k8s` — `kube` client pool, `Discovery` + `DynamicObject` watch/reflector `Store` manager, logs/exec/attach/portforward, SSA & dry-run, exec-plugin Windows/macOS shims.
3. `clustivo-helm` — pure-Rust Helm v3 Secret/ConfigMap decoder, revision diffing, `helm` CLI orchestrator, ArgoCD/Flux CRD adapters.
4. `clustivo-metrics` — `metrics.k8s.io`, Prometheus auto-discovery & K8s API service proxy client, optional direct PromQL client.
5. `clustivo-diagnostics` — Popeye-style rules engine, RBAC SSAR cache & permissions graph, `petgraph` ownerReferences/selector topology builder.
6. `clustivo-terminal` — `TerminalBackend` trait, `portable-pty` local shell, `kube` exec bridge, `alacritty_terminal` state wrapper, streaming log ring buffer + ANSI/search pipeline.
7. `clustivo-gui` — Rune + `rune-kit` desktop app (the **only** crate that enables `k8s-openapi`'s `v1_*` feature and calls `rustls::crypto::aws_lc_rs::default_provider().install_default()`).

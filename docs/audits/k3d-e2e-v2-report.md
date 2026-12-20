# Clustivo — Extended Live 2-Node `k3d` (`v1.35.5+k3s1`) E2E Report (`k3d-e2e-v2`)

> **Target Cluster:** Ephemeral 2-node `k3d` v5.9.0 (`1 server + 1 agent`, Kubernetes `v1.35.5+k3s1`, isolated `/var/tmp/clustivo-k3d-e2e-v2/kubeconfig.yaml` & `CLUSTIVO_HOME` — `~/.kube/config` untouched)
> **Host Toolchain:** Docker `29.10.1`, `k3d v5.9.0`, `kubectl v1.37.2`, `helm v4.3.2`, `openssl`
> **Base Commit:** `220600b`
> **Test Suite:** `crates/clustivo-core/tests/live_k3d_e2e.rs` (`live_k3d_full_stack_e2e` + `live_k3d_f18_f19_f20_f23_e2e`, `#[ignore]`) + compiled `target/debug/clustivo` binary (`--daemon`, `daemon status|stop`, `--snapshot`, `--sanitize`, `--web-server`)

---

## 1. Extended Live 2-Node `k3d` (`v1.35.5+k3s1`) E2E Matrix Results

| Area | Feature / Capability Verified Live on K8s `1.35.5+k3s1` | Result |
| :--- | :--- | :---: |
| **Core Full-Stack Suite** | `live_k3d_full_stack_e2e` Sections `[1]`–`[13]`: catalog/connect (`v1.35.5+k3s1`, `94` kinds), dynamic CRD `Widget` with `additionalPrinterColumns`, live watch deltas, Neat YAML/SSA/Dry-Run/Diff, SafetyGuard read-only lock, Secret redaction & audit check, Logs (+`previous`), interactive `PodExec` WebSocket, Service Port-Forward (`200 OK`), Scale/Restart/Delete/Drain, RBAC/ControlPlane, native Helm 4.3.2 decode/diff, Sanitizer (`score 88%, 18 findings`), TLS (`e2e-tls`, `19` days), Topology (4 layouts), Reachability (`7` workloads / `49` cells), Config Snapshots diff, JSONPath, `SweepAllResources` (`63` kinds, `286` records) | **PASS** |
| **`F-20.1` YAML Blame** | `ComputeYamlBlame` on live `Deployment/e2e-http` (`90` lines, `3` managers: `kubectl-client-side-apply`, `k3s`, `unknown`) and running `Pod/e2e-http-*` (`169` lines, `1` manager: `k3s`) | **PASS** |
| **`F-20.2` Orphan Sweep & Backup-Before-Delete** | Created unused `ConfigMap/orphan-cm-e2e`, detected via `ScanOrphanedResources`, deleted via `DeleteOrphanedResources`; verified `0o600` local YAML backup bundle on disk containing live ConfigMap data + verified `NotFound` deletion on live `k3d` | **PASS** |
| **`F-20.5` Live K8s 1.35 `pods/resize`** | Created live `Pod/e2e-resize-pod` (`cpu: 50m/100m`, `memory: 32Mi/64Mi`, `resizePolicy: NotRequired`); `PreviewResizePodInPlace` returned `supported == true` with `--dry-run=server` diff and zero-restart impact; `ResizePodInPlace` (`cpu: 75m/150m`) updated live Pod spec & `status` allocated CPU to `75m` with `restartCount == 0` | **PASS** |
| **`F-20.6` Startup Waterfall & Incidents** | `ComputePodStartupWaterfall` on live `e2e-http` pod (`5` phases, `ready == true`) + `BuildIncidents` (`6` correlated incidents in `clustivo-e2e` including `e2e-crashloop`) | **PASS** |
| **`F-20.7` PVC Disk Usage** | Created live `PVC/e2e-disk-pvc` + consumer `Pod/e2e-pvc-consumer`; `ComputePvcDiskUsage` completed cleanly with `2` live PVC rows (`e2e-pvc` `64Mi`, `e2e-disk-pvc` `32Mi`) and graceful fallback when kubelet volume stats are absent | **PASS** |
| **`F-20.8` Global Search & Break-Glass** | `GlobalSearchAcrossClusters` (`image:busybox` -> `11` hits, `label.app=e2e-http` -> `8` hits); per-cluster `read_only` blocked `ApplyYaml` -> `UnlockClusterTemporarily` allowed live `ApplyYaml` -> `RelockCluster` re-blocked `ApplyYaml`; dual SQLite `audit_log` entries (`break_glass_unlock` + `break_glass_revoke`) verified; `global_read_only = true` refused Break-Glass unlock (`ErrorKind::ReadOnlyBlocked`) | **PASS** |
| **`F-19` Daemon CLI & Warm Headless Ops** | Compiled `clustivo --daemon --daemon-socket .../d.sock`; `daemon status --json` -> `running: true`, valid `pid`; warm headless `--snapshot` (`26` live resources) & `--sanitize` JSON (`score 78%, 59 findings`) & SARIF 2.1.0 (`62` results); `daemon stop --force --json` -> clean exit, socket removed, `daemon status --json` reports `running: false` | **PASS** |
| **`F-19` Port-Forward Survival** | Live `DaemonServer` + `Service/e2e-http:80` port-forward served HTTP `200 OK` (`CLUSTIVO_K3D_HTTP_OK`) before `client1` disconnect, continued serving `200 OK` **after** `client1` disconnected, tracked `active_port_forwards >= 1` upon `client2` reconnect, and stopped cleanly via `client2` | **PASS** |
| **`F-18` Error Logs & Redaction** | Verified `clustivo.log` in isolated `CLUSTIVO_HOME` created with `0o600` (`-rw-------`) permissions and zero raw Bearer tokens/secrets; verified SQLite `PRAGMA user_version == 3` with `app_error_logs` table initialized and `ListAppErrorLogs` healthy | **PASS** |
| **`F-23.2` Self-Hosted `--web-server`** | Launched compiled `clustivo --web-server --bind 127.0.0.1:<port> --web-auth-token-env CLUSTIVO_TEST_WEB_TOKEN` against live `k3d`: unauth `GET /api/v1/clusters` -> `401`; forged `Host: evil.example` -> `403`; auth `GET /` -> `200` (`4525` B embedded HTML, zero external CDN URLs); auth `GET /api/v1/clusters` -> `200` (lists `k3d-clustivo-e2e-v2`); auth `GET /api/v1/clusters/{id}/resources/Pod` -> `200` (`3` live pods); auth `GET /api/v1/clusters/{id}/yaml/Secret/clustivo-e2e/e2e-secret` -> `200` with `[REDACTED]` data and zero plaintext secrets; auth `POST .../actions/scale` while read-only -> `403`; `SIGTERM` -> clean exit `0`; `clustivo.log` `0o600` with zero token leakage | **PASS** |
| **`F-23.5` Local Cluster Provider Probe** | `ProbeLocalClusterProviders` detected host `k3d` (`k3d version v5.9.0`, `available == true`) and listed live cluster `clustivo-e2e-v2` | **PASS** |
| **`F-23.10` Live Helm Template Preview** | `RenderTemplatePreview` executed live `helm template` + static `lint_rendered_manifests` on a temporary Helm chart (`1` rendered Deployment doc, `1` static lint diagnostic) | **PASS** |
| **Clean Ephemeral Teardown** | Deleted `clustivo-e2e-v2` container/network/volume and `/var/tmp/clustivo-k3d-e2e-v2`; verified `k3d cluster list` and `docker ps -a --filter name=clustivo` have **ZERO** `clustivo-*` clusters or containers | **PASS** |

---

## 2. Production Bugs Discovered & Fixed During Live `k3d` Testing

### Bug 1: `F-23.2` Self-Hosted Web Console (`--web-server`) Returned `HTTP 500: cluster is not connected` on All Live Cluster Endpoints
- **Symptom on Live `k3d`:** After starting `clustivo --web-server` against live `clustivo-e2e-v2`, `GET /api/v1/clusters` returned `200` with the cluster ID, but `GET /api/v1/clusters/{id}/resources/Pod` and `GET /api/v1/clusters/{id}/yaml/Secret/...` immediately failed with `HTTP 500 {"error":"cluster `k3d-clustivo-e2e-v2-...` is not connected"}`.
- **Root Cause:** `crates/clustivo-core/src/web_server.rs` only ran `CoreCommand::ReloadKubeconfigs` on `GET /api/v1/clusters` and never established a live `ClusterSession` (`CoreCommand::ConnectCluster`) before invoking `SweepAllResources`, `FetchResourceFull`, `ProbeControlPlane`, `StartLogStream`, or mutation actions. Unit tests masked this because `MockCoreBackend` pre-connects mock clusters at construction time. Additionally, `run_backend_collect_events` used a fixed `64`-slot channel drained only after `execute` returned.
- **Fix:**
  - Added `ensure_cluster_connected` (with serialized first-connect deduplication + lazy `ReloadKubeconfigs` fallback and `404`/`401`/`403`/`502` error status mapping) to `crates/clustivo-core/src/web_server.rs`, called before `/resources/{kind}`, `/yaml/{kind}/{ns}/{name}`, `/pulse`, `/logs/{ns}/{pod}`, and `/actions/{action}`.
  - Upgraded `run_backend_collect_events` to drain `CoreEvent`s concurrently on a collector task so commands emitting `>64` events cannot deadlock.
  - Added regression test `web_server_auto_connects_disconnected_cluster_before_resource_and_yaml_queries` in `crates/clustivo-core/src/web_server.rs`.

### Bug 2: `F-23.5` `ProbeLocalClusterProviders` Silently Dropped Existing `k3d` Clusters Under Docker Load (`3s` Timeout)
- **Symptom on Live `k3d`:** `ProbeLocalClusterProviders` detected `k3d` (`available: true`) but returned `existing_clusters: []` while `clustivo-e2e-v2` was running.
- **Root Cause:** `crates/clustivo-core/src/local_clusters.rs` applied a single `3s` timeout (`PROBE_CLI_TIMEOUT`) to both `--version` and Docker-backed cluster list queries (`k3d cluster list -o json`). Under concurrent Docker daemon load, `k3d cluster list -o json` can take `4s`–`15s`, causing `probe_single_provider` to kill the child process and fall back to an empty list.
- **Fix:** Split probe timeouts in `crates/clustivo-core/src/local_clusters.rs` into `PROBE_VERSION_TIMEOUT` (`5s`) and `PROBE_LIST_TIMEOUT` (`20s`) so Docker-backed provider list queries succeed reliably under load while remaining strictly bounded.

### Bug 3: `RealCoreBackend::execute_inner` Oversized Debug Stack Frame Overflowed Default 2 MiB Thread Stacks
- **Symptom on Live `k3d`:** Running `live_k3d_e2e` in debug builds hit `fatal runtime error: stack overflow, aborting` on standard 2 MiB Linux test threads.
- **Root Cause:** Growing `CoreCommand` to 120+ variants inside a single unboxed `async fn execute_inner` (`crates/clustivo-core/src/real.rs`) combined all match-arm futures into one oversized generator frame in unoptimized debug builds.
- **Fix:** Factored the F-20 and F-23 dispatch arms in `crates/clustivo-core/src/real.rs` into a non-inlined synchronous `execute_f20_f23_command` dispatcher returning per-arm `Box::pin(async move { ... })` futures, keeping `execute_inner`'s stack footprint compact.

### Harness Improvement (`scripts/k3d_smoke.sh` & `crates/clustivo-core/tests/live_k3d_e2e.rs`)
- Parameterized `live_k3d_e2e.rs` via `CLUSTIVO_LIVE_K3D_CLUSTER` / `CLUSTIVO_LIVE_K3D_IMAGE`, serialized the two live integration tests via `LIVE_CLUSTER_LOCK`, and updated `scripts/k3d_smoke.sh` to forward `CLUSTIVO_LIVE_K3D_CLUSTER` and set `imagePullPolicy: IfNotPresent` on fixture containers.

---

## 3. Final Verification Gates

| Gate | Command | Result |
| :--- | :--- | :---: |
| Format | `mise exec -- cargo fmt --all -- --check` | **PASS** |
| Typos | `mise exec -- typos` | **PASS** |
| Clippy (Workspace) | `TMPDIR=/var/tmp mise exec -- cargo clippy --locked --workspace --all-targets -- -D warnings` | **PASS** |
| Clippy (Headless) | `TMPDIR=/var/tmp mise exec -- cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings` | **PASS** |
| Nextest (Workspace) | `TMPDIR=/var/tmp mise exec -- cargo nextest run --workspace --locked --profile ci --no-input-handler` | **PASS (`772 passed, 0 failed, 2 skipped`)** |
| Nextest (Headless) | `TMPDIR=/var/tmp mise exec -- cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler` | **PASS (`55 passed, 0 failed, 0 skipped`)** |
| Live 2-Node `k3d` Suite | `CLUSTIVO_LIVE_K3D_KUBECONFIG=... cargo test --locked -p clustivo-core --test live_k3d_e2e -- --ignored` | **PASS (`2 passed, 0 failed`)** |

# Clustivo — Stage C Live 2-Node `k3d` Full-Stack E2E Report

> **Target Cluster:** Ephemeral 2-node `k3d` v5.9.0 (`1 server + 1 agent`, Kubernetes `v1.35.5+k3s1`, isolated temp kubeconfig — `~/.kube/config` untouched)
> **Host Toolchain:** `kubectl v1.37.2`, `helm v4.3.2`, `openssl`, `xvfb-run` + Lavapipe Vulkan ICD
> **Base Commit:** `bdfa33c`
> **Test Suite:** `crates/clustivo-core/tests/live_k3d_e2e.rs` (`#[ignore]`, opt-in via `CLUSTIVO_LIVE_K3D_KUBECONFIG`) + `scripts/k3d_smoke.sh --full-e2e`

---

## 1. Live 2-Node `k3d` E2E Test Matrix Results

| Area | Command / Capability Exercised Against Live `k3d` | Result |
| :--- | :--- | :---: |
| **Catalog & Connect** | `ReloadKubeconfigs`, `ListLocalDevClusters` (`LocalDevClusterKind::K3d`), `ConnectCluster` (`v1.35.5+k3s1`), `NamespacesUpdated`, `ControlPlaneUpdated` | **PASS** |
| **Discovery & Dynamic CRD** | Aggregated API discovery (`93` kinds) + `widgets.e2e.clustivo.dev/v1alpha1` (`Widget`) with `additionalPrinterColumns` (`Tier=gold`, `Replicas=3`, `Phase=Ready`) | **PASS** |
| **Watch & Live Deltas** | 2-node `Node` reset (`server-0`, `agent-0`), live `ConfigMap` create/update/delete deltas via `WatchResourceKind` | **PASS** |
| **Inspect, Neat YAML, Apply, Diff** | `FetchResourceFull { strip_managed_fields: true }`, `export_resource(NeatYaml)`, `DryRunApplyYaml` (non-persisting), Server-Side `ApplyYaml`, `DiffResources { strip_volatile: true }` | **PASS** |
| **SafetyGuard Live Lock** | Per-cluster `read_only = true` blocks `ScaleWorkload`, `ApplyYaml`, `DeleteResource`, and `OpenTerminal(PodExec)` with `ErrorKind::ReadOnlyBlocked` | **PASS** |
| **Secrets & Audit Redaction** | Redacted `FetchResourceFull`, `RevealSecret`, `PatchSecretData`, verified plaintext never written to SQLite audit log | **PASS** |
| **Logs** | `StartLogStream` reading real stdout (`CLUSTIVO_K3D_LOG_BOOT_OK`) from `e2e-http` and `CLUSTIVO_K3D_CRASH_LOG` + `previous: true` path on `e2e-crashloop` | **PASS** |
| **Interactive Pod Exec** | `OpenTerminal(PodExec)` WebSocket stream into live `e2e-http` container, `TerminalInput("echo CLUSTIVO_K3D_EXEC_OK\n")`, marker observed in `TerminalFrameUpdated`, clean `CloseTerminal` | **PASS** |
| **Service Port-Forward** | `StartPortForward` to `Service/e2e-http:80` -> real TCP/HTTP `GET /` on `127.0.0.1:<ephemeral>` returning `HTTP/1.0 200 OK` + `CLUSTIVO_K3D_HTTP_OK` -> `StopPortForward` | **PASS** |
| **Workload & Node Ops** | `ScaleWorkload` (`1 -> 2 -> 1`), `RolloutRestart`, `DeleteResource(Pod)`, `CordonNode` -> `DrainNode` (evicted 3 pods on `k3d-clustivo-e2e-agent-0`, skipped DaemonSets/Completed Jobs) -> `UncordonNode` | **PASS** |
| **RBAC & Control Plane** | `EvaluateRbac` (SSAR/SSRR admin summary), `ProbeControlPlane` (`/livez` & `/readyz` healthy) | **PASS** |
| **Native Helm 4.3.2 Decode** | Zero-CLI `ListHelmReleases` decoding live `helm 4.3.2` `sh.helm.release.v1.clustivo-demo.v1/v2` secrets + `DiffHelmRevisions` (`v1` <-> `v2`, values & manifest deltas) | **PASS** |
| **Live Analysis Engines** | `RunSanitizer` (`:popeye`), `InspectTlsCerts` (parsed real OpenSSL `e2e-tls`, `CN=e2e.clustivo.local`, `19` days remaining, `ExpiringSoon`), `BuildTopology` (all 4 layouts), `BuildXRayTree`, `ComputeReachability` (`allow-client-to-http` `NetworkPolicy` evaluated across `9` workloads / `81` cells), `ComputeCapacityMatrix`, `InspectWebhooks`, `InspectOperators`, `RunUpgradeReadinessScan`, `SaveConfigSnapshot` + `DiffConfigSnapshots`, `RunJsonPathQuery`, `SweepAllResources` (`62` kinds, `170+` records) | **PASS** |
| **Compiled CLI Companion** | `clustivo --snapshot` (`v1.35.5+k3s1`, 2 nodes, `clustivo-e2e` workloads), `clustivo --sanitize` JSON (`score 80%`, `52` findings including `e2e-crashloop` & `e2e-pvc`) and SARIF 2.1.0 (`59` results) | **PASS** |
| **Compiled GUI Under Xvfb** | `clustivo --kubeconfig ... --read-only` under `xvfb-run` + Lavapipe Vulkan ICD (6s-8s live connect smoke, zero crash/panic) | **PASS** |
| **Shutdown & Teardown** | `RealCoreBackend::shutdown()` clean; `k3d cluster delete clustivo-e2e` verified clean (`k3d cluster list` has zero `clustivo-*` clusters) | **PASS** |

---

## 2. Production Bugs Uncovered & Fixed During Live `k3d` Testing

### Bug 1: `NeatYaml` Export & YAML Secret Redaction Broke Valid YAML on `kubectl apply` Block-Scalar Annotations
- **Symptom on Live `k3d`:** `RealCoreBackend::export_resource(&svc_key, ExportFormat::NeatYaml)` failed with `AppError(Validation): "invalid YAML document: while parsing a block mapping, did not find expected key"` on real `Service/e2e-http`.
- **Root Cause:**
  1. Real Kubernetes objects applied via `kubectl apply` serialize `metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]` with a trailing newline, causing `json_to_yaml` to emit a YAML block scalar (`|`).
  2. `SafetyGuard::redact_yaml_secrets` (`crates/clustivo-core/src/safety.rs`) replaced the block-scalar indicator (`|`) with inline `[REDACTED]` and then emitted indented continuation lines (`      [REDACTED]`) — producing syntactically invalid YAML. Additionally, `is_pem_private_key_begin` ran before `redacted_scalar_indent`, producing the same broken continuation lines for multiline `tls.key: |` PEM blocks.
  3. `format_resource_export` (`crates/clustivo-core/src/real_helpers.rs`) unnecessarily passed the raw YAML string through `redact_yaml_secrets` and re-parsed it in `strip_neat_gitops_yaml` even when structured `raw_json` had already been redacted via `SafetyGuard::redact_json_secrets`.
- **Fix:**
  - Updated `redact_yaml_doc_lines` in `crates/clustivo-core/src/safety.rs` to check `redacted_scalar_indent` first, omit indented continuation lines of already-redacted block scalars, and emit quoted `"[REDACTED]"` string scalars so redacted YAML stays 100% parseable.
  - Updated `format_resource_export` in `crates/clustivo-core/src/real_helpers.rs` to apply `strip_neat_gitops_fields_in_place` directly to the structurally redacted `safe_val` when `raw_json` is available.
  - Added regression test `redact_yaml_secrets_preserves_valid_yaml_for_multiline_block_scalar_last_applied_and_neat_export` in `crates/clustivo-core/tests/safety_and_mock.rs`.

### Bug 2: Headless CLI `clustivo --sanitize` Reported False-Clean `100% / 0 Findings` on Live Clusters
- **Symptom on Live `k3d`:** `target/debug/clustivo --sanitize san.json --kubeconfig ...` and `--sanitize san.sarif` reported `score 100%, grade A, 0 findings` (`0` SARIF results) even while `e2e-crashloop`, pending `e2e-pvc`, wildcard k3s `ClusterRole`s, and missing readiness probes were live in the cluster.
- **Root Cause:** `run_headless_sanitize_with_backend` (`crates/clustivo-gui/src/cli.rs`) called `ConnectCluster` followed immediately by `RunSanitizer` without hydrating any cluster resources into `RealCoreBackend`'s snapshot cache (a bug masked in unit tests because `MockCoreBackend` pre-seeds its snapshot at construction time).
- **Fix:**
  - Updated `run_headless_sanitize_with_backend` (and added `run_headless_sanitize_with_backend_timeout`) in `crates/clustivo-gui/src/cli.rs` to hydrate all Popeye sanitizer kinds (`Node`, `Pod`, workloads, `Service`, `Ingress`, `ConfigMap`, `Secret`, `PersistentVolumeClaim`, `PodDisruptionBudget`, `HorizontalPodAutoscaler`, `ServiceAccount`, and RBAC roles/bindings) via bounded per-kind child-cancelled `WatchResourceKind` batches before running `RunSanitizer` and `ExportSarif`, skipping `Forbidden`/`NotFound` kinds gracefully for partial-RBAC clusters.
  - Added `rt.block_on(backend.shutdown())` in `execute_headless_cli` for clean shutdown.
  - Verified live on `k3d`: `--sanitize` now produces `score 80% (Grade B), 52 real findings` in JSON and `59` results in SARIF 2.1.0.
  - Strengthened `gui01_headless_sanitize_does_not_deadlock_on_more_than_512_events` in `crates/clustivo-gui/tests/round4_state_cli.rs` to assert sanitizer kind hydration before scan.

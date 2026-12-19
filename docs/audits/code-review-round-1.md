# Clustivo Security & Systems Code Review — Round 1

**Scope:** All 9 workspace crates (`crates/clustivo-{types,platform,k8s,helm,analysis,terminal,core,i18n,gui}`), `.github/workflows/**`, and `scripts/**`.  
**Focus Tracks:**
1. `SafetyGuard` & Read-Only / Production Confirmation Gate Bypasses
2. Secret & Credential Leakage (`Debug`, logs, SQLite, exports, AI/MCP, clipboard, subprocesses)
3. Command / Argument Injection, Path Traversal, Symlink Escapes & Unsafe Temp Files
4. TLS, Auth, SSRF, Auto-Updater Cryptography (`F-17`), Trampoline & Local Servers
5. Verification Gate Blockers (`typos` base64 test fixture hits)

---

## Executive Summary

| Severity | Count | Finding IDs |
| :--- | :---: | :--- |
| **CRITICAL** | 5 | `SEC-01`, `SEC-02`, `SEC-03`, `SEC-04`, `SEC-05` |
| **HIGH** | 10 | `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09`, `SEC-10`, `SEC-11`, `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15` |
| **MEDIUM** | 7 | `SEC-16`, `SEC-17`, `SEC-18`, `SEC-19`, `SEC-20`, `SEC-21`, `SEC-22` |
| **LOW** | 2 | `SEC-23`, `SEC-24` |
| **Total** | **24** | |

### Verified Strong Controls (Audited — No Defect Found)
- **Ed25519 Signature Primitive:** `crates/clustivo-platform/src/updater/crypto.rs:108-113` uses `ed25519_dalek::VerifyingKey::verify_strict` (RFC 8032 strict validation rejecting non-canonical/small-order encodings) and validates Minisign `key_id` before signature verification (`crypto.rs:403-409`).
- **Kubeconfig Read-Only Posture:** `crates/clustivo-k8s/src/kubeconfig.rs` never mutates `~/.kube/config`; cloud imports target isolated `<config_dir>/cloud-kubeconfigs/` files; ephemeral AI kubeconfigs use `0o600` + `create_new(true)`.
- **Windows `CREATE_NO_WINDOW`:** Subprocess spawns consistently route through `clustivo_platform::process::{command_no_window, std_command_no_window}` (`0x0800_0000`).
- **SQLite Parameterized Queries:** `crates/clustivo-platform/src/store.rs` uses `rusqlite::params![]` consistently with zero string-interpolated SQL.
- **Smoke Scripts (`scripts/{gui_smoke,k3d_smoke,verify}.sh`):** Properly use `set -euo pipefail`, `mktemp -d`, quoted variables, and isolated kubeconfigs.

---

## CRITICAL Findings

### SEC-01 — `NodeDebugShell` Creates a Privileged Host-Root Pod Completely Bypassing `SafetyGuard`, RBAC, and Audit Logging

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-types/src/command.rs:479-509` (`is_cluster_mutation` omits `CoreCommand::OpenTerminal`)
  - `crates/clustivo-core/src/safety.rs:77-119` (`MutationAction::from_command` returns `None` for `OpenTerminal`)
  - `crates/clustivo-core/src/real.rs:1166-1208` (`handle_open_terminal` creates privileged Pod with no `SafetyGuard` or audit)
  - `crates/clustivo-k8s/src/exec.rs:297-330` (`NodeDebugPodSpec::to_pod_json` sets `privileged: true`, `hostPID/hostNetwork/hostIPC: true`, `hostPath: /`)
  - `crates/clustivo-gui/src/host.rs:1209-1231` (`GuiAction::OpenNodeDebugShell` skips `is_read_only()`, RBAC, and confirmation)

```rust
// crates/clustivo-core/src/real.rs:1166-1179
TerminalTarget::NodeDebugShell {
    cluster_id,
    node_name,
    image,
} => {
    let spec = NodeDebugPodSpec::for_node(node_name, image);
    let (ns, pod_name) = self.pool.create_node_debug_pod(&cluster_id, &spec).await?;
```

```rust
// crates/clustivo-gui/src/host.rs:1209-1226
GuiAction::OpenNodeDebugShell { node_name } => {
    if let Some(cid) = gui.active_cluster.clone() {
        let session_id = TerminalSessionId::new(format!("debug:{cid}:{node_name}"));
        ...
        cmds.push((
            TaskSlot::Terminal(session_id.clone()),
            SpawnPolicy::ReplacePrevious,
            CoreCommand::OpenTerminal {
                session_id,
                target: TerminalTarget::NodeDebugShell { ... },
```

- **Concrete Exploit / Failure Scenario:**
  1. When `global_read_only = true` or per-cluster Production `read_only = true` is active, invoking `OpenNodeDebugShell` from the UI (or sending `CoreCommand::OpenTerminal { target: TerminalTarget::NodeDebugShell { .. } }`) bypasses `SafetyGuard::check_command` completely and creates a cluster-admin-equivalent Pod (`privileged: true`, `hostPID/hostNetwork/hostIPC: true`, host `/` mounted at `/host`, `tolerations: [{ operator: "Exists" }]`) in `kube-system` on a Production node—with zero typed-name confirmation and zero `audit_log` entry.
  2. Furthermore, if `self.pool.exec_pod` fails after `create_node_debug_pod` succeeds (`real.rs:1182-1208`), the error returns early without deleting the created privileged Pod, leaving an orphaned root-access Pod running in `kube-system`.
- **Exact Recommended Fix:**
  1. Add `MutationAction::NodeDebugShell` in `crates/clustivo-core/src/safety.rs`, classify `is_high_risk_in(is_prod)` as `true` in Production (and consider requiring confirmation everywhere), and map `CoreCommand::OpenTerminal { target: TerminalTarget::NodeDebugShell { .. }, .. }` in both `CoreCommand::is_cluster_mutation` (`command.rs`), `CoreCommand::target_cluster_id` (`command.rs`), `MutationAction::from_command` (`safety.rs`), and `SafetyGuard::record_mutation_audit` (`safety.rs`).
  2. Add `confirmation_name: Option<String>` to `TerminalTarget::NodeDebugShell` (or gate via a dedicated `CoreCommand::OpenNodeDebugShell` / `ConfirmActionKind::OpenNodeDebugShell`), enforce typed node-name confirmation in `SafetyGuard::check_command` / `check_mutation_action` for Production clusters, and log the Pod creation via `SafetyGuard::record_mutation_audit`.
  3. In `crates/clustivo-core/src/real.rs:1166-1208`, wrap post-create `exec_pod` / stream setup so any failure calls `delete_node_debug_pod` and removes the `debug_pods` entry before returning the error.
  4. In `crates/clustivo-gui/src/host.rs:1209`, enforce `gui.action_gate_reason(Some(&cid), RbacPerm::MutateWorkloads, true)` (and `ExecPods`) and route through `ConfirmModalState`.
- **Required Regression Tests:**
  - `clustivo-core`: `node_debug_shell_blocked_in_global_and_cluster_read_only` (verifies `SafetyGuard::check_command` and `MockCoreBackend::execute` reject `NodeDebugShell` with `ErrorKind::ReadOnlyBlocked` when `global_read_only` or auto-prod `read_only` is active).
  - `clustivo-core`: `node_debug_shell_requires_typed_confirmation_in_production_and_writes_audit_log`.
  - `clustivo-gui`: `gui_open_node_debug_shell_blocked_in_read_only_and_prompts_confirm_in_prod`.

---

### SEC-02 — `cluster_overrides.entry(cid).or_default()` Silently Disables Auto-Production Read-Only Locks & Strips Production Confirmation Gates (Plus `:ro` Desync)

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-core/src/safety.rs:161-182` (`is_effective_production` / `is_effective_read_only`)
  - `crates/clustivo-core/src/real_ops.rs:1355` (`handle_configure_external_prometheus`)
  - `crates/clustivo-core/src/mock_ops.rs:1314` (`mock_configure_external_prometheus`)
  - `crates/clustivo-gui/src/host.rs:1805-1809` (`GuiAction::ToggleClusterReadOnly`)
  - `crates/clustivo-gui/src/host.rs:3766` (`GuiAction::AssignClusterNetworkProfile`)
  - `crates/clustivo-gui/src/host.rs:3782` (`GuiAction::SetClusterCaBundlePath`)
  - `crates/clustivo-gui/src/state.rs:2190-2207` (`GuiState::is_read_only` / `is_production`)
  - `crates/clustivo-gui/src/state.rs:2950-2958` (`:ro` / `:readonly` command never dispatches `SaveConfig`)

```rust
// crates/clustivo-core/src/safety.rs:161-182
pub fn is_effective_production(cluster_id: &ClusterId, config: &AppConfig) -> bool {
    if let Some(ov) = config.cluster_overrides.get(cluster_id) {
        ov.environment == ClusterEnvironment::Production
    } else {
        Self::is_production_cluster_name(cluster_id.as_str())
    }
}
pub fn is_effective_read_only(cluster_id: &ClusterId, config: &AppConfig) -> bool {
    if config.global_read_only { return true; }
    if let Some(ov) = config.cluster_overrides.get(cluster_id) {
        ov.read_only
    } else {
        Self::is_production_cluster_name(cluster_id.as_str())
    }
}
```

```rust
// crates/clustivo-core/src/real_ops.rs:1354-1356 (same pattern in host.rs:1806, 3766, 3782; mock_ops.rs:1314)
let mut cfg = self.config();
let entry = cfg.cluster_overrides.entry(cluster_id.clone()).or_default();
entry.prometheus = Some(...);
```

```rust
// crates/clustivo-gui/src/state.rs:2950-2958
"ro" | "readonly" => {
    self.config.global_read_only = !self.config.global_read_only;
    ...
    self.push_toast(GuiToastLevel::Info, "SafetyGuard", status);
}
```

- **Concrete Exploit / Failure Scenario:**
  1. An operator connects to a Production cluster named `prod-us-east-1` (no manual `cluster_overrides` entry yet; protected by auto-prod defaults). They configure a corporate CA bundle (`SetClusterCaBundlePath`), assign a proxy (`AssignClusterNetworkProfile`), or configure external Prometheus (`ConfigureExternalPrometheus`). Calling `.entry(cid).or_default()` inserts `ClusterUserSettings { environment: ClusterEnvironment::Development, read_only: false, ... }` into `cluster_overrides` and saves `config.toml`. Immediately, `is_effective_read_only` flips from `true` to `false` AND `is_effective_production` flips from `true` to `false`, silently unlocking all destructive mutations and permanently stripping Production typed-name confirmation gates.
  2. Clicking `ToggleClusterReadOnly` on an unconfigured auto-prod cluster (`host.rs:1806`) also calls `.or_default()`, downgrading `environment` to `Development` and inverting `false -> true` (so the first click keeps it locked while erasing Production status; the second click unlocks it with no Production confirmation gates).
  3. Typing `:ro` in the k9s command bar (`state.rs:2950`) flips `self.config.global_read_only` ONLY in local GUI memory and never pushes `CoreCommand::SaveConfig(self.config.clone())`. The GUI claims `"Global Read-Only mode enabled"`, while `RealCoreBackend` remains unlocked (`global_read_only = false`) for plugins, AI approvals, and restarts.
  4. `GuiState::is_read_only` and `GuiState::is_production` (`state.rs:2190-2207`) query `AppConfig::is_cluster_read_only` instead of `SafetyGuard::is_effective_read_only` / `is_effective_production`, causing GUI/backend drift when no explicit override exists.
- **Exact Recommended Fix:**
  1. Add a helper `AppConfig::cluster_override_or_inferred_mut(&mut self, cluster_id: &ClusterId) -> &mut ClusterUserSettings` (or `SafetyGuard::default_settings_for_cluster(cluster_id)`) that initializes missing entries with `environment: Production, read_only: true` whenever `SafetyGuard::is_production_cluster_name(cluster_id.as_str())` (or matching catalog entry name) is `true`. Replace ALL `.cluster_overrides.entry(...).or_default()` calls across `real_ops.rs`, `mock_ops.rs`, and `host.rs` with this helper.
  2. Update `GuiState::is_read_only` / `GuiState::is_production` (`state.rs:2190-2207`) to mirror `SafetyGuard::is_effective_read_only` / `is_effective_production`.
  3. In `state.rs:2950-2958` (`:ro` / `:readonly`), push `CoreCommand::SaveConfig(self.config.clone())` to `cmds`.
- **Required Regression Tests:**
  - `clustivo-core`: `configuring_external_prometheus_preserves_auto_prod_read_only_and_environment` (verifies `prod-payments` remains `is_effective_read_only == true` and `is_effective_production == true` after `ConfigureExternalPrometheus`).
  - `clustivo-gui`: `assigning_network_profile_or_ca_bundle_preserves_prod_read_only_lock`.
  - `clustivo-gui`: `toggle_cluster_read_only_on_auto_prod_preserves_production_environment`.
  - `clustivo-gui`: `k9s_ro_command_emits_save_config_command`.

---

### SEC-03 — Subprocess Argument / Option Injection (`ssh`, `helm`, `trivy`, `gcloud`/`aws`/`az`) Enabling Arbitrary Local Command Execution

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-k8s/src/network.rs:325-346` (`SshTunnelSpec::ssh_args`)
  - `crates/clustivo-helm/src/cli.rs:254-360, 637-715` (`build_repo_add_args`, `build_install_args`, `build_upgrade_args`, `build_rollback_args`, `build_uninstall_args`, `build_template_args`, `search_repo`, `repo_update`)
  - `crates/clustivo-core/src/security.rs:53-62` (`run_trivy_cli_scan` image scan)
  - `crates/clustivo-core/src/cloud_wizards.rs:226-280` (`build_import_command_args`)

```rust
// crates/clustivo-k8s/src/network.rs:339-346
if let Some(cfg) = &self.ssh_config_path
    && !cfg.trim().is_empty()
{
    args.push("-F".to_owned());
    args.push(cfg.clone());
}
args.push(self.host_alias.clone()); // Missing `--` and leading-`-` validation
```

```rust
// crates/clustivo-helm/src/cli.rs:652-661 (same in build_upgrade_args, build_template_args, etc.)
pub fn build_install_args(
    scope: &HelmCliScope,
    release: &str,
    chart: &str,
    opts: &HelmChartOptions,
) -> Vec<String> {
    let mut args = vec!["install".to_owned(), release.to_owned(), chart.to_owned()];
```

```rust
// crates/clustivo-core/src/security.rs:53-60
let args = vec![
    "image".to_owned(),
    "--format".to_owned(),
    format.to_owned(),
    "--quiet".to_owned(),
    img.to_owned(), // Cluster-controlled pod image string; no `--` or leading `-` check
];
```

- **Concrete Exploit / Failure Scenario:**
  - **`ssh` (`network.rs:345`):** Because `host_alias` is appended without `--` and without rejecting leading `-`, a crafted SSH profile/host alias (e.g., imported config or `~/.ssh/config` `Host -oProxyCommand=...`) is interpreted by OpenSSH as an option flag (`-oProxyCommand=...`), executing arbitrary local commands.
  - **`helm` (`cli.rs:637-715`):** Positional parameters (`release`, `chart`, `name`, `url`, `query`) are placed before/without `--` and without rejecting leading `-`. A crafted chart/release string such as `--post-renderer=<executable>` (accepted by Go `pflag` in `helm template`, `helm install`, and `helm upgrade`) causes Helm to execute an arbitrary local binary—even during a read-only `HelmTemplateDryRun`.
  - **`trivy` (`security.rs:53-60`):** `target_image` originates from untrusted Kubernetes Pod manifests (`spec.containers[].image`). An image string starting with `-` (e.g., `--output=...` or `--module-dir=...`) is parsed by `trivy` as a CLI flag rather than an image reference, enabling arbitrary file overwrite or module loading when scanning a hostile cluster's pods.
  - **`aws`/`az`/`gcloud` (`cloud_wizards.rs:226-280`):** `cluster.name`, `cluster.region`, and `cluster.account_or_project` are passed without rejecting leading `-`; `gcloud container clusters get-credentials <name>` accepts `--flags-file=...` in positional slots.
- **Exact Recommended Fix:**
  1. **`ssh` (`network.rs`):** Reject `host_alias` starting with `-`, containing whitespace/control chars, or empty in `SshTunnelSpec::validate()` / `ssh_args()`, AND insert `"--"` immediately before `self.host_alias`.
  2. **`helm` (`cli.rs`):** Add strict input validation (`validate_positional_arg` rejecting empty strings, leading `-`, NUL/CR/LF) for `release`, `chart`, `name`, `url`, `query`, `kube_context`, `namespace`, and `version`, AND place all flags BEFORE `"--"` followed by positional arguments (`helm install [flags...] -- <release> <chart>`).
  3. **`trivy` (`security.rs`):** Reject `img` starting with `-` or containing whitespace/control characters, AND insert `"--"` before `img` (and before `tmp_path` in `trivy config`).
  4. **Cloud CLIs (`cloud_wizards.rs`):** Validate `cluster.name`, `cluster.region`, and `cluster.account_or_project` against a strict allowlist (non-empty, must not start with `-`, only `[A-Za-z0-9._:/-]`), and pass `"--"` before positional `cluster.name` in `gcloud`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `ssh_args_rejects_leading_dash_host_alias_and_includes_double_dash_separator`.
  - `clustivo-helm`: `helm_cli_rejects_flag_injection_in_release_chart_repo_and_query`.
  - `clustivo-core`: `trivy_scan_rejects_leading_dash_image_reference` and `cloud_import_rejects_leading_dash_cluster_name`.

---

### SEC-04 — Auto-Updater (`F-17`): Remote Path Traversal + `remove_dir_all` via Release `tag_name`, Fail-Open Missing Minisign Pubkey, and Unbound `trusted comment`

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-core/src/updater.rs:64-86` (`split_semver_parts` allows arbitrary characters in prerelease/build metadata)
  - `crates/clustivo-core/src/updater.rs:1405-1416` (`stage_dir` interpolates raw `info.latest_version` then calls `remove_dir_all`)
  - `crates/clustivo-core/src/updater.rs:1384-1403` & `crates/clustivo-platform/src/updater/crypto.rs:41` (`DEFAULT_RELEASE_MINISIGN_PUBKEY = None`, silently skips Minisign when unset)
  - `.github/workflows/release.yml:40, 100` (`CLUSTIVO_SIGNING_POLICY` defaults to `optional`)
  - `crates/clustivo-platform/src/updater/crypto.rs:384-432, 466-477` (`verify_minisign_signature` does not bind `trusted_comment` to filename/version)

```rust
// crates/clustivo-core/src/updater.rs:64-73
fn split_semver_parts(raw: &str) -> Option<ParsedSemver<'_>> {
    let without_v = strip_v_prefix(raw);
    let without_build = without_v.split('+').next().unwrap_or(without_v);
    let (core, prerelease) = match without_build.split_once('-') { ... };
```

```rust
// crates/clustivo-core/src/updater.rs:1407-1415
let stage_dir = staging_root.join(format!(
    "clustivo-update-{}-{}",
    info.latest_version,
    std::process::id()
));
if stage_dir.exists() {
    drop(std::fs::remove_dir_all(&stage_dir));
}
```

```rust
// crates/clustivo-core/src/updater.rs:1384-1386
let compiled_pk = compiled_release_minisign_pubkey()?;
if let Some(ref pubkey) = compiled_pk {
    // Entire Minisign verification skipped when compiled_pk is None!
```

- **Concrete Exploit / Failure Scenario:**
  1. **Remote Path Traversal & Arbitrary Directory Deletion:** `split_semver_parts` discards everything after `+` and never validates character sets in prerelease or build metadata. A malicious or compromised release feed returning a `tag_name` containing path traversal segments (e.g., `v99.0.0+/../../important-dir/..` or `v99.0.0-alpha/../../../target`) passes semver comparison as a valid newer version, escapes `<cache_dir>/updates/` when joined into `stage_dir`, and triggers `std::fs::remove_dir_all(&stage_dir)` on an attacker-controlled directory outside the update cache.
  2. **Fail-Open Signature Verification:** Because `DEFAULT_RELEASE_MINISIGN_PUBKEY` is `None` (`crypto.rs:41`) and `release.yml` defaults `CLUSTIVO_SIGNING_POLICY` to `optional`, production release builds built without explicitly passing `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` silently accept unsigned `SHA256SUMS` manifests (`updater.rs:1385`), allowing any MITM/compromised GitHub release or custom `release_api_base` to serve arbitrary binaries.
  3. **Unbound Minisign `trusted comment`:** `verify_minisign_signature` validates the cryptographic signature over `trusted_comment` (`crypto.rs:419-428`), but neither `verify_minisign_signature` nor `verify_sha256sums_minisig` checks that `trusted_comment` contains the expected `file:SHA256SUMS` (or release version/tag), enabling cross-file or stale-release signature replay if an older valid `.minisig` is served alongside a matching signed payload.
- **Exact Recommended Fix:**
  1. Strictly validate `parse_semver` / `split_semver_parts` per SemVer 2.0.0 grammar (`core` digits + optional `-` prerelease and `+` build containing ONLY `[0-9A-Za-z.-]`, rejecting `/`, `\`, `..`, whitespace, control chars, and bounding total length `<= 64`). Additionally, sanitize `stage_dir` using `tempfile::Builder::new().prefix("clustivo-update-").tempdir_in(&staging_root)` (unique random directory with `0o700`, eliminating both `latest_version` path interpolation and `remove_dir_all` on pre-existing paths).
  2. Fail closed in `download_and_stage` whenever `compiled_release_minisign_pubkey()` returns `None` in non-test/release builds (require an explicit compiled pubkey or refuse self-update with a clear validation error), and flip `.github/workflows/release.yml` default `CLUSTIVO_SIGNING_POLICY` to `required` for tagged releases.
  3. In `verify_sha256sums_minisig`, assert that `verified.trusted_comment` binds the expected checksum filename (`file:SHA256SUMS` or matching asset manifest token) and optionally the target release tag/version when signed by `release.yml`.
- **Required Regression Tests:**
  - `clustivo-core`: `semver_parser_rejects_path_traversal_in_prerelease_and_build_metadata`.
  - `clustivo-core`: `updater_refuses_staging_when_minisign_pubkey_missing_in_strict_mode`.
  - `clustivo-platform`: `verify_sha256sums_minisig_rejects_mismatched_trusted_comment_filename`.

---

### SEC-05 — macOS Code-Signing Anti-Downgrade Bypass & Trampoline TOCTOU / PID-1 Kill / Rollback / AppImage Target Defects

- **Severity:** `CRITICAL`
- **Locations:**
  - `crates/clustivo-platform/src/updater/macos_signing.rs:591-605` (`classify_signing_kind` skips Apple CA chain verification)
  - `crates/clustivo-platform/src/updater/macos_signing.rs:259-297, 340-360` (`plan_update_signing_action` accepts empty `inc_team` as `KeepIncoming` and allows `OtherSigned` -> `AdHoc`)
  - `crates/clustivo-platform/src/updater/trampoline.rs:321-378` (no SHA-256 re-verification before swap/install — TOCTOU)
  - `crates/clustivo-platform/src/updater/trampoline.rs:836-869` (`wait_and_stop_parent_pid` allows `pid == 1`)
  - `crates/clustivo-platform/src/updater/trampoline.rs:417-436, 697-700` (`.old` `.app` backup deleted before 3s watchdog; rollback calls file-only `atomic_swap_file_from_path` on `.app` directory)
  - `crates/clustivo-platform/src/updater/trampoline.rs:897-944, 1015-1035, 1068-1079` (`osascript` privileged shell commands, `hdiutil`, `codesign` omit `--`; Windows `msiexec.exe` unqualified PATH lookup + no `ensure_regular_non_symlink` + `\\?\` prefix breakage)
  - `crates/clustivo-core/src/updater.rs:1463-1491` (`InstallOrigin::LinuxAppImage` targets FUSE mount `current_exe()` instead of `appimage_path`)

```rust
// crates/clustivo-platform/src/updater/macos_signing.rs:591-604
fn classify_signing_kind(
    authorities: &[String],
    team_identifier: Option<&str>,
    saw_adhoc: bool,
) -> MacosSigningKind {
    if let Some(dev_auth) = authorities
        .iter()
        .find(|a| a.starts_with("Developer ID Application:"))
    {
        return MacosSigningKind::AppleDeveloperId {
            team_id: team_identifier.unwrap_or_default().to_owned(),
            authority: dev_auth.clone(),
        };
    }
```

```rust
// crates/clustivo-platform/src/updater/macos_signing.rs:264-281
MacosSigningKind::AppleDeveloperId {
    team_id: inc_team,
    authority: inc_auth,
} => {
    if !cur_team.is_empty() && !inc_team.is_empty() && cur_team != inc_team {
        UpdateSigningPlan::RefuseDowngrade { ... }
    } else {
        UpdateSigningPlan::KeepIncoming { ... } // Empty inc_team bypasses check!
    }
}
```

```rust
// crates/clustivo-platform/src/updater/trampoline.rs:836-864
fn wait_and_stop_parent_pid(pid: u32, timeout: Duration) -> Result<(), AppError> {
    let Ok(raw_pid) = i32::try_from(pid) else { return Ok(()); };
    // Missing `raw_pid <= 1` guard -> can SIGTERM/SIGKILL PID 1 (init) or process groups!
```

- **Concrete Exploit / Failure Scenario:**
  1. **macOS Anti-Downgrade Bypass:** A self-signed/local certificate whose Subject CN starts with `"Developer ID Application:"` (and has no `TeamIdentifier`) is misclassified by `classify_signing_kind` as `MacosSigningKind::AppleDeveloperId { team_id: "", .. }` because the function never checks for `"Developer ID Certification Authority"` and `"Apple Root CA"` in `authorities`. Then `plan_update_signing_action` checks `!cur_team.is_empty() && !inc_team.is_empty() && cur_team != inc_team`, which evaluates to `false` when `inc_team` is empty and returns **`KeepIncoming`**, completely defeating the Apple Developer ID anti-downgrade guard. Similarly, `OtherSigned` permits silent downgrade to `AdHoc`.
  2. **Trampoline TOCTOU Payload Swap:** `run_staged_update_trampoline_with_options` checks `ensure_regular_non_symlink(&staged_path)` but **never re-hashes** `staged_binary`, `pending_dmg`, or `pending_msi` against `manifest.sha256_verified` prior to installation/execution (and never even calls `ensure_regular_non_symlink` on `pending_msi`). Any local modification to the cached payload between staging and trampoline execution is installed (potentially with macOS admin privileges or Windows MSI elevation).
  3. **Unsafe Signal Target (`pid == 1`):** A corrupted or tampered handoff manifest with `parent_pid: 1` causes `wait_and_stop_parent_pid` to invoke `libc::kill(1, SIGTERM)` and `libc::kill(1, SIGKILL)` (or `-1` if unchecked on cast).
  4. **Broken macOS Rollback & Unhardened Privileged Commands:** `swap_app_bundle_with` deletes `.old` at line 697 before the 3s post-launch crash watchdog runs, and if a backup remained, `trampoline.rs:423` attempts file-only `atomic_swap_file_from_path` on a `.app` directory bundle. Meanwhile, `swap_app_bundle_privileged` runs root `/usr/bin/ditto`, `/bin/mv`, and `/bin/rm -rf` without `--`, and `hdiutil`/`codesign`/`xattr`/`lsregister` omit `--`.
  5. **Windows MSI PATH Hijacking & UNC Prefix:** `run_windows_msi_direct` spawns unqualified `"msiexec.exe"` (susceptible to current-directory/PATH hijacking instead of `%SystemRoot%\System32\msiexec.exe`) and does not strip `\\?\` extended-length prefixes (which `msiexec.exe /i` rejects).
  6. **Linux AppImage Self-Update Target Bug:** `updater.rs:1463` sets `target_exe = std::env::current_exe()` even for `InstallOrigin::LinuxAppImage { appimage_path }`, which resolves inside the read-only FUSE mount `/tmp/.mount_clustivo.../usr/bin/clustivo` instead of `appimage_path`.
- **Exact Recommended Fix:**
  1. In `macos_signing.rs`: require `authorities` to contain BOTH `"Developer ID Certification Authority"` and `"Apple Root CA"` (and non-empty `team_identifier`) before classifying as `AppleDeveloperId`. In `plan_update_signing_action`, require `!cur_team.is_empty() && cur_team == inc_team` (fail closed whenever `inc_team.is_empty()`), and refuse `OtherSigned` -> `AdHoc`/`Unsigned` downgrades.
  2. In `trampoline.rs`: store and re-verify `sha256_verified` against the on-disk `staged_binary` / `pending_dmg` / `pending_msi` (via opened `File` handle after `O_NOFOLLOW`/symlink check) immediately before applying the swap/install.
  3. In `wait_and_stop_parent_pid`: reject `pid <= 1` (return validation error immediately).
  4. Preserve `.app` `.old` backup until `confirm_post_update_boot` and implement directory-aware rollback for `MacAppBundle`; add `--` to all `ditto`, `mv`, `rm -rf`, `hdiutil`, `codesign`, `xattr`, and `lsregister` invocations.
  5. In `run_windows_msi_direct`: call `ensure_regular_non_symlink(msi, "pending_msi")`, strip any `\\?\` prefix (rejecting `\\?\UNC\`), and resolve `%SystemRoot%\System32\msiexec.exe`.
  6. In `updater.rs:1463`: use `PathBuf::from(appimage_path)` as `target_binary` when `self.origin` is `InstallOrigin::LinuxAppImage { appimage_path }`.
- **Required Regression Tests:**
  - `clustivo-platform`: `macos_signing_rejects_forged_developer_id_without_apple_root_ca_and_empty_team_id`.
  - `clustivo-platform`: `trampoline_rejects_tampered_staged_binary_sha256_mismatch` and `trampoline_rejects_parent_pid_one`.
  - `clustivo-platform`: `macos_bundle_watchdog_crash_rolls_back_app_directory`.
  - `clustivo-core`: `linux_appimage_handoff_manifest_targets_appimage_path_not_fuse_mount`.

---

## HIGH Findings

### SEC-06 — `RunPluginAction` Bypasses `SafetyGuard` Read-Only & Prod Confirmation, Has Trivial Shell-Wrapper Bypass, Double Expansion, and Untrusted Preset Import

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/plugins.rs:95-119` (`validate_plugin`)
  - `crates/clustivo-core/src/plugins.rs:124-137` (`expand_plugin_arg`)
  - `crates/clustivo-core/src/plugins.rs:146-163` (`execute_plugin_action` `SafetyGuard` bypass)
  - `crates/clustivo-core/src/plugins.rs:235-242` (`String::truncate` UTF-8 panic + unbounded `wait_with_output`)
  - `crates/clustivo-core/src/presets.rs:219-231` (`import_workspace_preset` overwrites `plugins.toml` silently)

```rust
// crates/clustivo-core/src/plugins.rs:148-163
if def.confirm {
    if let Some(cid) = cluster_id {
        SafetyGuard::check_mutation_action(
            MutationAction::ApplyYaml { force_conflicts: false },
            cid,
            ctx.name.as_deref(),
            ctx.name.as_deref(), // Self-confirming: passes resource_name as confirmation_name!
            config,
        )?;
    } ...
}
```

- **Concrete Exploit / Failure Scenario:**
  1. **Read-Only & Confirmation Bypass:** Any plugin in `plugins.toml` with `confirm = false` completely skips `SafetyGuard`, executing arbitrary commands (including `kubectl delete ...`) with full `KUBECONFIG` env even under `global_read_only = true` or Production `read_only = true`. Even when `confirm = true`, passing `ctx.name.as_deref()` as BOTH `resource_name` and `confirmation_name` auto-satisfies confirmation checks.
  2. **Shell-Wrapper Validation Bypass:** `validate_plugin` only blocks exact names (`sh`, `bash`, `zsh`, `dash`, `fish`, `cmd`, `cmd.exe`, `powershell`, `pwsh`) with exact flags (`-c`, `-lc`, `-ic`, `/c`, `/k`, `-command`, `-encodedcommand`). Trivially bypassed via `bash -ec`, `env sh -c`, `sh.exe -c`, `powershell.exe -e`, `pwsh.exe -c`, `cmd /r`, or script interpreters (`python3 -c`, `perl -e`, `node -e`, `ruby -e`).
  3. **Untrusted Preset RCE Escalation:** `import_workspace_preset` (`presets.rs:219-231`) writes imported `bundle.plugins` directly into `plugins.toml` (even overwriting existing plugins with matching `id`) without requiring explicit user opt-in/trust approval for executable definitions.
  4. **Double Placeholder Expansion & UTF-8 Panic:** `expand_plugin_arg` runs sequential `.replace()` loops (so a `$CONTEXT` containing `$NAME` is expanded twice) and does not reject leading `-` injection from untrusted K8s resource names. Additionally, `stdout.truncate(MAX_PLUGIN_OUTPUT_BYTES)` (`plugins.rs:237`) panics if byte offset `MAX_PLUGIN_OUTPUT_BYTES` lands inside a multi-byte UTF-8 character, and occurs only *after* buffering unbounded child output in memory.
- **Exact Recommended Fix:**
  1. Enforce `SafetyGuard::is_effective_read_only` for ALL `RunPluginAction` executions unless an explicit `read_only_safe: bool` allowlist/policy is opted in (default `false`), and require an explicit caller-supplied `confirmation_name` for Production mutating plugins instead of passing `ctx.name` twice.
  2. Strengthen `validate_plugin` to normalize `.exe` suffixes, reject combined short flags containing `c` on shells (`-ec`, `-xc`, etc.) and common wrapper/interpreter binaries (`env`, `xargs`, `python*`, `perl`, `ruby`, `node`, `osascript`), and perform single-pass placeholder expansion in `expand_plugin_arg`.
  3. Never auto-import/overwrite `plugins.toml` during `import_workspace_preset` without an explicit `allow_import_plugins: bool` flag (default `false`) and user review.
  4. Bound stdout/stderr reads incrementally while streaming (instead of unbounded `wait_with_output`) and truncate at `floor_char_boundary` (never raw byte `String::truncate`).
- **Required Regression Tests:**
  - `clustivo-core`: `plugin_action_blocked_in_read_only_even_when_confirm_false`.
  - `clustivo-core`: `validate_plugin_blocks_combined_shell_flags_exe_suffix_and_env_wrappers`.
  - `clustivo-core`: `plugin_output_truncation_handles_multibyte_utf8_without_panic`.
  - `clustivo-core`: `preset_import_does_not_silently_overwrite_plugins_by_default`.

---

### SEC-07 — `SafetyGuard` Gaps on `ForceFinalize`, Force `DeleteResource`, `ApplyYaml(force_conflicts)`, `PodExec`/`AttachPod`, `AttachEphemeralContainer`, and `ExportServiceAccountKubeconfig`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/safety.rs:124-137, 250-325` (`is_high_risk_in` vs `check_mutation_action` mismatch)
  - `crates/clustivo-gui/src/host.rs:1166, 2598, 2706-2735` (`OpenTerminalForPod` / `AttachPodTerminal` pass `requires_write = false`; `AttachDebugContainer` skips `ConfirmModalState`)
  - `crates/clustivo-core/src/real_ops.rs:1424-1450` & `crates/clustivo-k8s/src/mutations.rs:1154-1180` (`ExportServiceAccountKubeconfig` ungated, unaudited, unencoded URL path)

```rust
// crates/clustivo-core/src/safety.rs:124-131 vs 305-321
pub const fn is_high_risk_in(self, is_production: bool) -> bool {
    match self {
        Self::DeleteResource { force: true } | Self::ForceFinalize => true,
        Self::DeleteResource { force: false } | Self::DrainNode | Self::HelmUninstall
            | Self::ApplyYaml { force_conflicts: true } => is_production,
...
if Self::is_effective_production(cluster_id, config) // Never enforced for non-prod ForceFinalize/ForceDelete,
    && matches!(action, DeleteResource { .. } | ForceFinalize | DrainNode | HelmUninstall) // nor ApplyYaml { force_conflicts: true }!
```

```rust
// crates/clustivo-k8s/src/mutations.rs:1171-1172
let clamped_exp = expiration_seconds.clamp(600, 31_536_000);
let uri = format!("/api/v1/namespaces/{namespace}/serviceaccounts/{service_account}/token");
```

- **Concrete Exploit / Failure Scenario:**
  1. **Confirmation Enforcement Drift:** `classify_command` marks `DeleteResource { force: true }` and `ForceFinalize` as `HighRiskConfirmationRequired` in ALL environments, and `ApplyYaml { force_conflicts: true }` in Production—yet `check_mutation_action` only checks `confirmation_name` in Production and never checks it for `ApplyYaml { force_conflicts: true }`.
  2. **Interactive Pod Shell in Read-Only Mode:** `OpenTerminal { target: PodExec | PodAttach }` and `AttachPod` are allowed when `global_read_only` or per-cluster `read_only` is active (`host.rs:1166, 2598` pass `requires_write = false`, and `SafetyGuard` permits them), allowing arbitrary state mutation inside Production containers while the UI displays a Read-Only lock.
  3. **Direct Ephemeral Container Dispatch:** `GuiAction::AttachDebugContainer` (`host.rs:2706`) dispatches `CoreCommand::AttachEphemeralContainer` immediately without routing through `ConfirmModalState` (bypassing confirmation in Production).
  4. **Ungated 1-Year SA Token Minting & K8s API Path Injection:** `ExportServiceAccountKubeconfig` performs a mutating `POST .../token` call minting bearer tokens valid for up to 1 year (`31_536_000`s) with NO `SafetyGuard` check (allowed in Read-Only mode), NO `audit_log` entry, and raw interpolation of `namespace` and `service_account` into the Kubernetes API URI (allowing `/`, `..`, `?`, `#` path manipulation).
- **Exact Recommended Fix:**
  1. Align `SafetyGuard::check_mutation_action` with `action.is_high_risk_in(is_prod)` so `DeleteResource { force: true }` and `ForceFinalize` enforce `confirmation_name` everywhere, and `ApplyYaml { force_conflicts: true }` requires explicit confirmation in Production (add `confirmation_name: Option<String>` to `ApplyYaml`).
  2. Block `PodExec`, `PodAttach`, and `AttachPod` in `SafetyGuard` when Read-Only mode is active (unless an explicit non-default setting permits read-only exec) and pass `requires_write = true` in `host.rs:1166, 2598`. Route `GuiAction::AttachDebugContainer` through `ConfirmModalState`.
  3. Gate `ExportServiceAccountKubeconfig` in `SafetyGuard` (blocking under Read-Only lock and recording an `audit_log` entry with SA name + expiration, never the token), cap default max expiration (or require confirmation above 24h), and validate/percent-encode `namespace` and `service_account` as strict RFC 1123 DNS subdomain labels (`[a-z0-9.-]`, no `/`, `..`, `?`, `#`).
- **Required Regression Tests:**
  - `clustivo-core`: `force_delete_and_force_finalize_require_confirmation_even_in_dev`.
  - `clustivo-core`: `apply_yaml_force_conflicts_requires_confirmation_in_production`.
  - `clustivo-core`: `pod_exec_attach_and_sa_token_export_blocked_in_read_only_mode`.
  - `clustivo-k8s`: `export_sa_kubeconfig_rejects_path_traversal_in_namespace_or_sa_name`.

---

### SEC-08 — `Secret` `kubectl.kubernetes.io/last-applied-configuration` Persisted Unredacted in `ResourceRecord.annotations` -> SQLite `config_snapshots` -> GUI/MCP

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/projection.rs:44-46, 267-280` (`project_dynamic_object` & `build_thin_summary_json`)
  - `crates/clustivo-core/src/real_helpers.rs:340-352` (`redact_snapshot_for_storage`)

```rust
// crates/clustivo-k8s/src/projection.rs:44-46
let annotations: BTreeMap<String, String> =
    obj.metadata.annotations.clone().unwrap_or_default();
```

```rust
// crates/clustivo-core/src/real_helpers.rs:340-352
pub fn redact_snapshot_for_storage(snapshot: &ClusterSnapshot) -> ClusterSnapshot {
    let mut copy = snapshot.clone();
    for records in copy.resources_by_kind.values_mut() {
        for rec in records.iter_mut() {
            if let Some(ref json_val) = rec.summary_json {
                rec.summary_json = Some(SafetyGuard::redact_json_secrets(json_val));
            }
            // BUG: `rec.annotations` is NEVER redacted!
        }
    }
    copy
}
```

- **Concrete Exploit / Failure Scenario:**
  `build_thin_summary_json` strips `data` and `stringData` from `Secret` `summary_json`, but `project_dynamic_object` copies `obj.metadata.annotations` verbatim into `ResourceRecord.annotations`. For every Kubernetes `Secret` deployed with `kubectl apply`, `annotations["kubectl.kubernetes.io/last-applied-configuration"]` contains the complete unredacted JSON manifest including base64-encoded `data`/`stringData`. When snapshots are cached in memory or saved to SQLite `config_snapshots` via `redact_snapshot_for_storage`, those raw Secret values are written to disk in plaintext and exposed to inspector views, snapshot diffs, and analysis pipelines without ever invoking `RevealSecret`.
- **Exact Recommended Fix:**
  1. In `crates/clustivo-k8s/src/projection.rs` (`project_dynamic_object`), strip or redact `kubectl.kubernetes.io/last-applied-configuration` (and any sensitive annotation values) on `Secret` objects before storing into `record.annotations` AND inside `build_thin_summary_json`.
  2. In `crates/clustivo-core/src/real_helpers.rs` (`redact_snapshot_for_storage`), also redact `rec.annotations` (specifically `kubectl.kubernetes.io/last-applied-configuration` via `SafetyGuard::redact_json_secrets` and any sensitive keys) and `rec.extra_columns`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `project_secret_redacts_last_applied_configuration_in_annotations_and_summary`.
  - `clustivo-core`: `redact_snapshot_for_storage_scrubs_secret_last_applied_annotation`.

---

### SEC-09 — `SafetyGuard::redact_yaml_secrets` & `redact_text_secrets` Redaction Bypasses Across AI, MCP, Logs, and Audit

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/safety.rs:379-473` (`redact_yaml_secrets`, `redact_text_secrets`)
  - `crates/clustivo-core/src/safety.rs:667-730` (`is_sensitive_key`, `looks_like_inline_secret_token`)
  - Callers impacted: `crates/clustivo-core/src/mcp.rs:284, 557`, `crates/clustivo-core/src/ai_acp.rs:212-235`, `crates/clustivo-core/src/plugins.rs:235`, `crates/clustivo-core/src/safety.rs:500`

```rust
// crates/clustivo-core/src/safety.rs:400-409
} else if let Some((key_part, _)) = trimmed.split_once(':') {
    let prefix = &line[..indent];
    out.push(format!("{prefix}{key_part}: {REDACTED_MARKER}"));
    continue;
} else {
    out.push(line.to_owned()); // Multi-line block scalar lines (e.g. PEM private keys) pass through verbatim!
    continue;
}
```

```rust
// crates/clustivo-core/src/safety.rs:445-466
let scrubbed_words: Vec<String> = line
    .split(' ') // Fails on JSON ("token":"ghp_..."), KEY=sk-..., ?token=eyJ...
    ...
if let Some(idx) = lower.find("bearer ") { // Only scrubs the FIRST `bearer ` per line!
```

- **Concrete Exploit / Failure Scenario:**
  1. **`redact_yaml_secrets` bypasses:**
     - If `data:` / `stringData:` appears *before* `kind: Secret` in a YAML document, `is_secret_doc` is still `false` and the entire Secret payload leaks unredacted.
     - YAML flow mappings (`data: { password: "secret", key: "value" }`) do not match `trimmed == "data:"` and leak unredacted.
     - Multi-line block scalars inside `data:`/`stringData:` (`tls.key: |\n  -----BEGIN PRIVATE KEY-----\n  MII...`) leak every continuation line lacking `:` verbatim.
     - `kubectl.kubernetes.io/last-applied-configuration` inside a YAML string is NOT redacted by `redact_yaml_secrets` (only by `redact_json_secrets`).
     - `is_sensitive_key` misses common Kubernetes/credential keys (`tls.key`, `client-key-data`, `ssh-privatekey`, `.dockerconfigjson`, `.dockercfg`, `db_password`, `database_url`, `kubeconfig`, `privatekey`, `secretkey`, `signing_key`, `master_key`, `x-api-key`).
  2. **`redact_text_secrets` bypasses:**
     - Splitting strictly on `' '` fails whenever tokens are adjacent to `=`, `:`, `"`, `&`, `?`, or JSON punctuation—e.g. `API_KEY=sk-proj-...`, `{"token":"ghp_..."}`, or `https://host/?token=eyJ...`. In `mcp.rs:284`, compact JSON serialized via `safe_payload.to_string()` has NO spaces around string values, so `redact_text_secrets` misses embedded tokens in JSON fields!
     - Only the first `"bearer "` substring per line is scrubbed; a second `Bearer <jwt>` on the same log/JSON line leaks verbatim.
- **Exact Recommended Fix:**
  1. For `redact_yaml_secrets`: split multi-document YAML on `---`, parse each document with `serde_yaml_ng` into `serde_json::Value` (falling back to improved line-based redaction only on unparseable/diff text), run `redact_json_secrets`, and re-serialize—OR in the line-based fallback, pre-scan each document for `kind: Secret`, redact flow-mapping lines (`data: {...}`), redact ALL continuation lines while inside `secret_block_indent`, and redact `kubectl.kubernetes.io/last-applied-configuration` lines.
  2. Expand `is_sensitive_key` to match normalized/substring credential patterns (`*password*`, `*passwd*`, `*secret*`, `*private*key*`, `*token*`, `tls.key`, `client-key-data`, `.dockerconfigjson`, `kubeconfig`, `authorization`, `cookie`, `set-cookie`, `connection_string`, `database_url`).
  3. Rewrite `redact_text_secrets` to tokenize/scan across all non-token delimiters (`=`, `:`, `"`, `'`, `&`, `?`, `,`, `;`, whitespace, brackets), scrub ALL case-insensitive `Bearer <tok>` / `Basic <b64>` occurrences in a loop per line, and redact PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` through `-----END ... PRIVATE KEY-----`).
- **Required Regression Tests:**
  - `clustivo-core`: `redact_yaml_secrets_handles_data_before_kind_flow_maps_multiline_pem_and_last_applied`.
  - `clustivo-core`: `redact_text_secrets_scrubs_compact_json_env_assignments_query_params_and_multiple_bearers`.

---

### SEC-10 — Unredacted `Secret` Payloads Exposed in Helm Release Inspection/Diff, `HelmTemplateDryRun`, `DiffLocalManifests`, `RunTrivyScan`, and `format_resource_export`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-helm/src/decoder.rs:226-243` & `crates/clustivo-core/src/real.rs:1930-1980` (`InspectHelmRelease` / `DiffHelmRevisions`)
  - `crates/clustivo-core/src/real_ops.rs:1041` (`handle_helm_template_dry_run`)
  - `crates/clustivo-core/src/real_ops.rs:2160-2185` (`handle_diff_local_manifests`)
  - `crates/clustivo-core/src/real_helpers.rs:541-575` (`format_resource_export`)
  - `crates/clustivo-core/src/security.rs:84` (`run_trivy_cli_scan` temp manifest)

```rust
// crates/clustivo-core/src/real.rs:1930-1952
CoreCommand::InspectHelmRelease { cluster_id, namespace, name, revision } => {
    let map = self.ensure_helm_cache(&cluster_id, Some(&namespace)).await?;
    let detail = map.get(&(namespace.clone(), name.clone(), revision)).cloned()...;
    // Emits raw `detail.manifest_yaml`, `user_values_yaml`, `computed_values_yaml` unredacted!
    drop(events.send(CoreEvent::HelmReleaseDetailLoaded(Box::new(detail))).await);
}
```

```rust
// crates/clustivo-core/src/real_helpers.rs:541-575
let is_secret = json_val.get("kind").and_then(Value::as_str) == Some("Secret");
let mut safe_val = if is_secret {
    SafetyGuard::redact_json_secrets(json_val)
} else {
    json_val.clone() // Skips `kind: List` containing Secrets & `last-applied-configuration`!
};
...
let safe_yaml = if yaml.lines().any(|l| l.trim() == "kind: Secret") { // Misses quoted `kind: "Secret"`!
```

- **Concrete Exploit / Failure Scenario:**
  1. Helm stores full rendered release manifests (including every `kind: Secret` with base64 credentials) and values inside `sh.helm.release.v1.*` Secrets. `InspectHelmRelease` and `DiffHelmRevisions` decode and return `manifest_yaml`, `user_values_yaml`, and `computed_values_yaml` verbatim without redaction, bypassing the `RevealSecret` gate entirely.
  2. `HelmTemplateDryRun` emits unredacted `rendered_yaml` (which frequently renders `kind: Secret` templates) and `DiffLocalManifests` redacts only the live Secret JSON (`real_ops.rs:2166`), leaving local `kind: Secret` data unredacted in the returned `LocalDriftEntry` diff/YAML.
  3. `format_resource_export` only invokes `redact_json_secrets` when top-level `kind == "Secret"`, failing to redact `kind: List` items containing Secrets, inline credential keys on non-Secret resources, or YAML documents with quoted `kind: "Secret"`.
  4. `run_trivy_cli_scan` writes `manifest_yaml` verbatim to `/tmp/clustivo-trivy-*.yaml` without redacting Secret payloads first.
- **Exact Recommended Fix:**
  1. Run `SafetyGuard::redact_yaml_secrets` on `manifest_yaml`, `user_values_yaml`, `default_values_yaml`, `computed_values_yaml` in `InspectHelmRelease` / `DiffHelmRevisions` (both `real.rs` and `mock.rs`), on `res.rendered_yaml` in `handle_helm_template_dry_run`, on local documents before `compute_local_drift` in `handle_diff_local_manifests`, and on `manifest_yaml` before writing temp files in `run_trivy_cli_scan`.
  2. In `format_resource_export`, ALWAYS pass `json_val` through `SafetyGuard::redact_json_secrets` and ALWAYS pass `yaml` through `SafetyGuard::redact_yaml_secrets` unconditionally (removing the brittle `if is_secret` / `l.trim() == "kind: Secret"` short-circuits).
- **Required Regression Tests:**
  - `clustivo-core`: `helm_inspect_diff_and_template_dry_run_redact_secret_manifests_and_values`.
  - `clustivo-core`: `diff_local_manifests_redacts_local_and_live_secret_data`.
  - `clustivo-core`: `format_resource_export_redacts_secret_inside_list_and_quoted_kind_secret`.

---

### SEC-11 — HTTP Benchmark Loopback SSRF Bypass (`host.starts_with("127.")`) & Header/Path Validation Gaps

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-k8s/src/benchmark.rs:221-223` (`is_loopback_host`)
  - `crates/clustivo-k8s/src/benchmark.rs:250-290` (`normalize_path`, `build_http1_request`)

```rust
// crates/clustivo-k8s/src/benchmark.rs:221-223
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") || host.starts_with("127.")
}
```

- **Concrete Exploit / Failure Scenario:**
  1. `host.starts_with("127.")` matches ANY arbitrary domain name beginning with `"127."`—such as `127.example.com` or `127.0.0.1.nip.io` (wildcard DNS resolving to `169.254.169.254` or any external/internal IP). Because `TcpStream::connect` resolves DNS for that hostname, the loopback-only invariant is completely bypassed, turning Clustivo's HTTP benchmark engine into an up-to-10,000-request SSRF / DoS primitive against arbitrary internal or external hosts. Even `"localhost"` is not re-checked post-DNS resolution in case `/etc/hosts` or DNS returns a non-loopback address.
  2. `normalize_path` only checks `'\r'`, `'\n'`, `' '` (missing `'\t'`, `'\0'`, and ASCII control chars `< 0x20` / `0x7f`), and header name validation does not reject `':'` or whitespace.
- **Exact Recommended Fix:**
  1. Parse `host` (stripping optional `[...]` IPv6 brackets) with `IpAddr::from_str` and check `ip.is_loopback()`, OR allow `"localhost"` ONLY after resolving via `tokio::net::lookup_host` and verifying EVERY resolved `SocketAddr::ip().is_loopback()` before connecting directly to that verified `SocketAddr` (eliminating DNS rebinding and `127.*` domain tricks).
  2. Reject any ASCII control character (`b <= 0x20 || b == 0x7f`) in `normalize_path`, and validate header names against RFC 9110 `tchar` tokens (rejecting `:`, whitespace, and controls) and header values against `\r`/`\n`/`\0`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `benchmark_rejects_127_prefixed_non_ip_hostnames_and_non_loopback_ips`.
  - `clustivo-k8s`: `benchmark_rejects_control_chars_in_path_and_colon_in_header_name`.

---

### SEC-12 — CRLF HTTP Request Smuggling, Unhardened `curl` Invocation (`~/.curlrc` / Unbounded Output), and Cleartext Auth Over `http://`

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/http_local.rs:48-86` (`http_plain_request` unvalidated request line & host)
  - `crates/clustivo-core/src/http_local.rs:199-227` (`https_curl_request` missing `-q`, `--globoff`, `--proto`, response cap)
  - `crates/clustivo-core/src/opencost.rs:47` (`window` interpolated directly into URL query string)
  - `crates/clustivo-core/src/ai_acp.rs:430-436` & `crates/clustivo-k8s/src/metrics.rs:490-496` (sending `Authorization` over non-loopback `http://`)

```rust
// crates/clustivo-core/src/http_local.rs:68-70
let mut req = format!(
    "{method} {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: clustivo\r\n"
);
```

```rust
// crates/clustivo-core/src/http_local.rs:199-211
let mut cmd = command_no_window("curl");
cmd.args([
    "--silent", "--show-error", "--max-time", &timeout_secs,
    "--write-out", "\n%{http_code}", "-K", "-",
])
```

- **Concrete Exploit / Failure Scenario:**
  1. **CRLF Request Smuggling (`http_local.rs:68`):** `http_plain_request` strips `\r`/`\n` from headers, but NEVER validates `method`, `path_and_query`, or `authority`. Because `opencost.rs:47` interpolates user/config `window` directly into the URL (`?window={window}`), any `\r\n` or space in `path_and_query` or `authority` injects arbitrary HTTP headers or smuggles a second HTTP/1.1 request over the TCP stream.
  2. **Unhardened `curl` Subprocess (`http_local.rs:199`):** Calling `curl` without `-q` (`--disable`, which MUST be the first argument) causes `curl` to load `~/.curlrc`, which can silently inject `--insecure` (`-k`) or `--location` (`-L`, forwarding `Authorization: Bearer` headers to redirected hosts). Missing `--proto =https` and `--globoff` (`-g`) further permit protocol downgrade/glob expansion, and `wait_with_output()` buffers unbounded response bodies (OOM DoS).
  3. **Cleartext Credential Transmission:** Both `ai_acp.rs:432` and `metrics.rs:490` transmit OS Keychain `Authorization: Bearer` / `Basic` headers over plaintext `http://` when configured with a non-loopback `http://` endpoint, exposing credentials on the network.
- **Exact Recommended Fix:**
  1. Reject `\r`, `\n`, `\0`, and ASCII control characters in `method`, `authority`, and `path_and_query` (and URL-encode `window` in `opencost.rs` via `url::form_urlencoded`).
  2. In `https_curl_request`, pass `"-q"` as the **first** argument, add `"--globoff"`, `"--proto"`, `"=https"`, `"--max-filesize"`, and cap stdout/stderr reading to a fixed maximum (e.g., 16 MiB) instead of unbounded `wait_with_output()`. Better yet, replace `curl` spawning with `ureq` + `rustls` (already in the workspace via `clustivo-platform`).
  3. Refuse sending `Authorization` headers over `http://` for non-loopback hosts unless an explicit `allow_insecure_http` opt-in is enabled.
- **Required Regression Tests:**
  - `clustivo-core`: `http_plain_request_rejects_crlf_in_url_path_and_authority`.
  - `clustivo-core`: `ai_and_prometheus_refuse_sending_bearer_token_over_non_loopback_http`.
  - `clustivo-core`: `opencost_url_encodes_window_parameter`.

---

### SEC-13 — Local MCP Server Vulnerable to DNS Rebinding / Browser CSRF, Slowloris DoS, and `allowed_namespaces` Cluster-Scoped Bypass / Existence Oracle

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/mcp.rs:150-245` (`start` & `handle_connection`)
  - `crates/clustivo-core/src/mcp.rs:456-590` (`list_resources`, `get_resource`, `run_sanitizer`, `get_topology`)
  - `crates/clustivo-types/src/config.rs:342-358` (`McpConfig` lacks `allowed_kinds` and auth token)

```rust
// crates/clustivo-core/src/mcp.rs:159-174
tokio::spawn(async move {
    loop {
        tokio::select! {
            () = token.cancelled() => break,
            accepted = listener.accept() => {
                // No connection cap; handle_connection has NO read/write timeout!
```

```rust
// crates/clustivo-core/src/mcp.rs:475-478, 513-526, 568-571, 598-602
if let Some(ref rec_ns) = rec.key.namespace
    && !namespace_allowed(rec_ns, config)
{
    continue; // BUG: Cluster-scoped resources (namespace == None) bypass allowed_namespaces!
}
```

- **Concrete Exploit / Failure Scenario:**
  1. **DNS Rebinding / Cross-Origin Browser Exfiltration:** Although bound to `127.0.0.1`, `handle_connection` accepts HTTP `POST` / `GET` requests with zero `Host` header validation, zero `Origin` rejection, and zero bearer token authentication. Any malicious website visited in the user's browser can use DNS rebinding (or simple `text/plain` CORS-free POSTs) to invoke `list_clusters`, `list_resources`, `get_resource`, `get_pod_logs`, and `run_sanitizer`, exfiltrating cluster inventory, sanitizer findings, and pod logs.
  2. **Slowloris & Unbounded Connection DoS + Silent Truncation:** There is no per-connection read/write timeout and no semaphore limiting concurrent connections—holding open idle sockets exhausts file descriptors/tasks. Additionally, requests `>= MAX_MCP_REQUEST_BYTES` (512 KiB) simply `break` out of the read loop and parse truncated data instead of rejecting with `413 Payload Too Large`.
  3. **`allowed_namespaces` Bypass & Existence Oracle:** When `config.allowed_namespaces` is configured to restrict an AI agent to specific namespaces (e.g., `["dev"]`), ALL cluster-scoped resources (`namespace == None` — `Node`, `Namespace`, `ClusterRole`, `ClusterRoleBinding`, `PersistentVolume`, `CustomResourceDefinition`) bypass the filter in `list_resources`, `get_resource`, `run_sanitizer`, and `get_topology`. In `get_resource`, omitting `namespace` lets an unauthorized caller probe resource names across restricted namespaces and receive `"namespace <secret-ns> is not in MCP allowed_namespaces"` (leaking restricted namespace names). Additionally, `McpConfig` has no `allowed_kinds` / `denied_kinds` option to block `Secret` metadata enumeration.
- **Exact Recommended Fix:**
  1. Require strict `Host` validation (`127.0.0.1:<port>` or `localhost:<port>`), reject any HTTP request carrying a non-loopback `Origin` header (`403 Forbidden`), and require a locally generated per-session/config bearer token (`Authorization: Bearer <token>`) for HTTP MCP requests (with constant-time comparison).
  2. Add a `tokio::sync::Semaphore` capping concurrent connections (e.g., 64), enforce a strict read/write timeout (e.g., 10s), and return `413 Payload Too Large` (closing the socket) if a request exceeds `MAX_MCP_REQUEST_BYTES`.
  3. When `!config.allowed_namespaces.is_empty()`, exclude cluster-scoped resources by default (unless explicitly opted in via `allow_cluster_scoped: bool`, default `false`). In `get_resource`, filter candidates by `namespace_allowed` BEFORE matching so restricted resources return the same generic `"not found"` error (no existence oracle). Add optional `allowed_kinds` / `denied_kinds` filtering to `McpConfig`.
- **Required Regression Tests:**
  - `clustivo-core`: `mcp_rejects_dns_rebinding_host_and_cross_origin_headers`.
  - `clustivo-core`: `mcp_rejects_oversized_body_with_413_and_times_out_slow_client`.
  - `clustivo-core`: `mcp_allowed_namespaces_blocks_cluster_scoped_resources_and_hides_restricted_ns_oracle`.

---

### SEC-14 — Predictable `/tmp` Symlink-Overwrite Race in `presets.rs` & Path Traversal / Symlink Escape in `wasm_abi.rs`, `read_plain_yaml_directory`, and GUI Export Paths

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-core/src/presets.rs:299-326` (`serialize_bundle_to_toml`, `parse_bundle_from_toml`)
  - `crates/clustivo-core/src/wasm_abi.rs:174-182, 250-275` (`parse_extension_manifest_toml`, `load_wasm_extension_dir`)
  - `crates/clustivo-helm/src/cli.rs:806-847` (`read_plain_yaml_directory`)
  - `crates/clustivo-k8s/src/mutations.rs:1243-1275` (`sanitize_container_path`) & `crates/clustivo-gui/src/host.rs:355-360, 2493-2506` (`default_export_path`, `DownloadContainerFile`)

```rust
// crates/clustivo-core/src/presets.rs:314-326
fn parse_bundle_from_toml(toml_content: &str) -> Result<WorkspacePresetBundle, AppError> {
    let seq = PRESET_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "clustivo-preset-import-{}-{seq}.toml",
        std::process::id()
    ));
    std::fs::write(&tmp_path, toml_content.as_bytes()) // Predictable /tmp path, follows symlinks, 0o644!
```

```rust
// crates/clustivo-core/src/wasm_abi.rs:250-266
let manifest = parse_extension_manifest_toml(&raw)?;
let wasm_path = dir.join(&manifest.entrypoint_wasm);
let wasm_bytes = std::fs::read(&wasm_path)... // No symlink/canonical containment check; unbounded read before MAX_WASM_MODULE_BYTES!
```

```rust
// crates/clustivo-gui/src/host.rs:355-360
fn default_export_path(filename: &str) -> std::path::PathBuf {
    let base = StandardPaths::resolve()
        .map(|p| p.data_dir.join("exports"))
        .unwrap_or_else(|_| std::env::temp_dir().join("clustivo-exports"));
    base.join(filename) // Unsanitized filename; on Windows, `..\` from container filename escapes exports/!
}
```

- **Concrete Exploit / Failure Scenario:**
  1. **`presets.rs` `/tmp` Symlink Overwrite:** `parse_bundle_from_toml` calls `std::fs::write` on a predictable path in world-writable `/tmp` without `create_new(true)` or `0o600`. On multi-user systems, another local user can pre-create a symlink at `/tmp/clustivo-preset-import-<pid>-<seq>.toml` pointing to a victim file (e.g., `~/.bashrc` or `~/.ssh/authorized_keys`) to overwrite it on preset import, or read exported presets written to `/tmp`. Neither function needs disk I/O at all—`toml` serialization/deserialization is pure in-memory!
  2. **`wasm_abi.rs` Symlink Escape & OOM:** `load_wasm_extension_dir` does not reject symlinks or verify `canonical_wasm.starts_with(canonical_dir)`, allows Windows drive-relative/rooted paths (`C:evil.wasm`, `\evil.wasm`), and calls unbounded `std::fs::read(&wasm_path)` *before* checking `MAX_WASM_MODULE_BYTES` (allowing a symlink to `/dev/zero` or a multi-GB file to OOM Clustivo).
  3. **`read_plain_yaml_directory` Symlink & Special-File DoS (`helm/cli.rs:806-847`):** Uses `path.is_file()` (which follows symlinks) and trusts `meta.len()` before `std::fs::read_to_string`, allowing a symlink inside a local manifest repo pointing to `~/.kube/config`, `/etc/passwd`, or `/dev/zero` (where `meta.len() == 0`) to exfiltrate local files into diffs or hang/OOM the process.
  4. **Windows Path Traversal on Container File Download (`mutations.rs:1243`, `host.rs:355, 2493`):** `sanitize_container_path` only splits on `'/'` and permits `'\'`. A pod container containing a file named `..\..\..\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.bat` passes `sanitize_container_path` and `preview.path.rsplit('/').next()`, and `default_export_path(fname)` joins it into `exports/`, traversing out of `exports/` on Windows!
- **Exact Recommended Fix:**
  1. Replace `serialize_bundle_to_toml` and `parse_bundle_from_toml` in `presets.rs` with pure in-memory `toml::to_string_pretty` / `toml::from_str` (or a `clustivo-platform` in-memory TOML helper), eliminating all `/tmp` file creation.
  2. In `wasm_abi.rs`: reject `\` and `:` and `Component::Prefix`/`RootDir`/`ParentDir` in `entrypoint_wasm`; reject symlinks via `symlink_metadata`, confirm `canonicalize(&wasm_path)?.starts_with(canonicalize(dir)?)`, and read via `File::open` + `.take((MAX_WASM_MODULE_BYTES + 1) as u64)`.
  3. In `helm/cli.rs` (`read_plain_yaml_directory`): check `symlink_metadata` to skip/reject symlinks and non-regular files, and read with bounded `File::take` tracking cumulative bytes read.
  4. Reject `\` in `sanitize_container_path`, and sanitize `filename` in `default_export_path` to strip all path separators (`/`, `\`), `..`, drive prefixes, and control characters (allowing only a safe single basename component).
- **Required Regression Tests:**
  - `clustivo-core`: `preset_roundtrip_does_not_create_temp_files`.
  - `clustivo-core`: `wasm_loader_rejects_symlink_escape_windows_prefix_and_oversized_file_without_oom`.
  - `clustivo-helm`: `read_plain_yaml_directory_rejects_symlinks`.
  - `clustivo-k8s` & `clustivo-gui`: `container_path_and_default_export_path_reject_backslash_and_traversal`.

---

### SEC-15 — Updater Archive Extraction & SSRF Policy Hardening Gaps

- **Severity:** `HIGH`
- **Locations:**
  - `crates/clustivo-platform/src/updater/crypto.rs:985, 1062-1071, 1094-1127` (`copy_bounded_entry_to_path`, `extract_tar_binary_to_path`, `extract_zip_binary_reader_to_path`)
  - `crates/clustivo-platform/src/updater/http.rs:84-150, 333-360` (`SsrfPolicy::check_ip`, `SsrfSafeResolver::resolve`)

```rust
// crates/clustivo-platform/src/updater/crypto.rs:985
let mut out = std::fs::File::create(dest_path)?; // Follows pre-existing symlinks; not create_new(true)
```

```rust
// crates/clustivo-platform/src/updater/crypto.rs:1062-1070 (same in zip at 1122-1126)
if !extracted && entry_type.is_file() && entry_matches_binary_name(&path_str, expected_bin_name) {
    copy_bounded_entry_to_path(entry, &path_str, asset_name, dest_path)?;
    extracted = true; // Duplicate matching binary entries are silently ignored instead of failing closed!
}
```

```rust
// crates/clustivo-platform/src/updater/http.rs:116-127
IpAddr::V6(v6) => {
    let segs = v6.segments();
    v6.is_unspecified() || v6.is_multicast()
        || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
    // Missing NAT64 (64:ff9b::/96), 6to4 (2002::/16), Teredo (2001:0000::/32), IPv4-compatible (::a.b.c.d)!
}
```

- **Concrete Exploit / Failure Scenario:**
  1. **Symlink-Following Extraction & Duplicate Binary Ambiguity:** `copy_bounded_entry_to_path` uses `File::create` (truncates/follows symlinks) instead of `OpenOptions::new().write(true).create_new(true)` with `0o700`/`0o600`. Both tar and zip extractors silently take the first matching binary entry instead of rejecting archives containing duplicate matching entries (zip-ambiguity defense), and `extract_zip_binary_reader_to_path` loops over `0..archive.len()` with no maximum entry count cap (allowing a crafted central directory with millions of zero-byte entries to stall CPU/memory).
  2. **Updater SSRF Edge Cases:** `SsrfPolicy::check_ip` unwraps `::ffff:0:0/96` IPv4-mapped IPv6 addresses, but misses NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), and deprecated IPv4-compatible IPv6 (`::/96`, e.g., `::127.0.0.1` / `::169.254.169.254`) which can embed private/loopback/metadata IPv4 targets. In `SsrfSafeResolver::resolve`, redirects are not restricted to port `443` (allowing redirects to `https://objects.githubusercontent.com:8443/...`), and `allowed_redirect_hosts` is skipped on `hop_index == 0`.
- **Exact Recommended Fix:**
  1. In `crypto.rs`: use `OpenOptions::new().write(true).create_new(true)` (with `0o600` on Unix) in `copy_bounded_entry_to_path`; enforce `MAX_ARCHIVE_ENTRIES = 10_000` in both tar and zip loops; reject archives with >1 matching binary entry with `AppError::validation`.
  2. In `http.rs`: extend `is_always_blocked_ip` / `check_ip` to block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), IPv4-compatible (`segs[0..6] == [0; 6]`), discard (`100::/64`), and benchmarking (`2001:2::/48`) prefixes; enforce port `443` (or `None` defaulting to `443`) on HTTPS redirects in `SsrfSafeResolver::resolve`.
- **Required Regression Tests:**
  - `clustivo-platform`: `archive_extraction_rejects_duplicate_binary_entries_excessive_entry_count_and_existing_symlink`.
  - `clustivo-platform`: `ssrf_policy_blocks_nat64_6to4_teredo_ipv4_compatible_and_non_443_redirect`.

---

## MEDIUM Findings

### SEC-16 — Plaintext Secrets Exposed via `#[derive(Debug)]`, Process `argv`, Exec Plugin Errors, and Unexpired GUI Memory / Clipboard Fallback

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-types/src/command.rs:412, 804, 914` (`ConfigureExternalPrometheus { secret_token }`, `SecretRevealed { decoded_keys }`, `ServiceAccountKubeconfigExported { kubeconfig_yaml }`)
  - `crates/clustivo-types/src/ops.rs:84-95` (`SecretPatchEntry { value_utf8, value_base64 }`)
  - `crates/clustivo-k8s/src/network.rs:20` (`ResolvedNetworkEndpoint { proxy_uri }` embeds Keychain password)
  - `crates/clustivo-k8s/src/metrics.rs:395-400` (`ExternalPrometheusClientCert { key_pem }`)
  - `crates/clustivo-k8s/src/kubeconfig.rs:78, 406, 690-725` (`ResolvedKubeContext { exec_env }`, `InteractiveExecOutcome { token }`, `combine_plugin_streams` leaks partial `stdout` `ExecCredential` tokens into `SignInRequired`)
  - `crates/clustivo-core/src/ai_acp.rs:468-475` (passes prompt + context on process `argv`; inherits `~/.kube/config` if `scoped_kubeconfig` is `None`)
  - `crates/clustivo-gui/src/host.rs:367-382` & `crates/clustivo-gui/src/state.rs:2548` (`last_clipboard_text` & `MinimizedDrawerTab.decoded_secrets` retain plaintext secrets; clipboard auto-clear silently skipped outside Tokio runtime while toast claims `"clipboard auto-clears in 30s"`)

- **Concrete Exploit / Failure Scenario:**
  1. Any `tracing::debug!(?cmd)` / `dbg!` / test assertion failure formatting these structs dumps plaintext Prometheus tokens, revealed Secret values, SA bearer kubeconfigs, proxy credentials, or mTLS private keys into logs/panics.
  2. If an exec auth plugin prints a partial `ExecCredential` JSON containing a token on `stdout` before exiting non-zero, `kubeconfig.rs:716` copies `stdout` directly into `SignInRequired` error text surfaced to GUI/logs.
  3. `call_local_acp_cli` (`ai_acp.rs:468`) passes the entire cluster context + prompt as a CLI argument (`--print <combined>`), exposing it to any local user via `/proc/<pid>/cmdline` (or `ps aux`), and when `scoped_kubeconfig` is `None`, inherits the user's real `~/.kube/config` with full cluster credentials.
  4. `perform_clipboard_copy` (`host.rs:367-382`) stores sensitive secrets in `gui.last_clipboard_text` forever (never cleared after 30s) and—if invoked from the GUI main thread where `tokio::runtime::Handle::try_current()` is `Err`—silently falls back to `copy_to_clipboard` WITHOUT auto-clearing while still showing `"clipboard auto-clears in 30s"`. Minimizing a Secret inspector tab (`state.rs:2548`) also retains `decoded_secrets` indefinitely in memory.
- **Exact Recommended Fix:**
  1. Wrap secret fields in `RedactedSecret` or implement manual `fmt::Debug` printing `"[REDACTED]"` on all listed DTOs/structs.
  2. Scrub `stdout` in `kubeconfig.rs:690-725` via token/JSON-credential redaction (or omit `stdout` from `SignInRequired` when it starts with `{`).
  3. In `ai_acp.rs:468`: pass prompt/context via `stdin` (or a `0o600` temp file) when supported, and explicitly set `cmd.env_remove("KUBECONFIG")` (or pass an empty `0o600` temp file) when `scoped_kubeconfig` is `None`.
  4. In `host.rs:367`: do not cache `sensitive` text in `gui.last_clipboard_text` (or clear it on a timer), spawn a background OS thread (`std::thread::spawn` + `std::thread::sleep(30s)`) or pass the app's Tokio `Handle` so 30s clipboard auto-clear works reliably on the UI thread, and clear `decoded_secrets` on tab minimize (`state.rs:2548`).
- **Required Regression Tests:**
  - `clustivo-types` / `clustivo-k8s`: `debug_format_redacts_secret_command_event_and_cert_fields`.
  - `clustivo-gui`: `sensitive_clipboard_copy_does_not_persist_in_state_and_minimizing_inspector_clears_decoded_secrets`.

---

### SEC-17 — PromQL Label Injection & Multi-Cluster `cluster` Label Isolation Bypass

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-k8s/src/metrics.rs:1098-1143` (`escape_promql_label_value`, `promql_node_psi`, `build_selector_filters`)
  - `crates/clustivo-k8s/src/metrics.rs:1145-1208` (`inject_cluster_label_into_promql`)

```rust
// crates/clustivo-k8s/src/metrics.rs:1120-1142
pub fn promql_node_psi(node: Option<&str>) -> String {
    match node.filter(|n| !n.trim().is_empty()) {
        Some(n) => format!(r#"rate(node_pressure_cpu_waiting_seconds_total{{node="{n}"}}[5m]) * 100"#), // Unescaped!
...
fn build_selector_filters(namespace: Option<&str>, pod: Option<&str>, extra: Option<&str>) -> String {
    if let Some(ns) = namespace.filter(|s| !s.trim().is_empty()) {
        parts.push(format!(r#"namespace="{ns}""#)); // Unescaped!
```

- **Concrete Exploit / Failure Scenario:**
  1. `escape_promql_label_value` is defined at line 1098, yet neither `promql_node_psi` nor `build_selector_filters` calls it (and it does not escape `\n`/`\r`). Quotes or backslashes in a filter input break out of the label matcher and alter PromQL semantics.
  2. In multi-cluster Thanos/Mimir/Prometheus deployments, `inject_cluster_label_into_promql` returns the query untouched for any function expression without `{...}` (e.g., `sum(rate(node_cpu_seconds_total[5m]))`) and is bypassed if another label's quoted value contains `"cluster="`, silently querying metrics from OTHER clusters/tenants instead of the active cluster.
- **Exact Recommended Fix:**
  1. Escape `\`, `"`, `\n`, `\r` in `escape_promql_label_value`, and call it in `promql_node_psi`, `build_selector_filters`, and `inject_cluster_label_into_promql`.
  2. Update `inject_cluster_label_into_promql` to check for `cluster` only on unquoted label names inside `{...}`, and inject `{cluster="..."}` onto bare metric identifiers inside function expressions (or warn/fail closed when a query lacks selectable metric matchers).
- **Required Regression Tests:**
  - `clustivo-k8s`: `promql_helpers_escape_quotes_backslashes_and_newlines`.
  - `clustivo-k8s`: `inject_cluster_label_handles_bare_metrics_in_functions_and_ignores_quoted_cluster_eq`.

---

### SEC-18 — Unvalidated Kubernetes API Path Interpolation (`metrics.rs`) & Non-Loopback Port-Forward Binding (`portforward.rs`)

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-k8s/src/metrics.rs:46-57, 260-270` (`api_proxy_base_path`, `fetch_kubelet_node_stats`)
  - `crates/clustivo-k8s/src/portforward.rs:64-75` (`PortForwardManager::start`)

```rust
// crates/clustivo-k8s/src/metrics.rs:46-56 & 266
format!("/api/v1/namespaces/{}/services/{}:{}:{}/proxy{}", self.namespace, self.scheme, self.service_name, self.port, prefix)
let uri = format!("/api/v1/nodes/{node_name}/proxy/stats/summary");
```

```rust
// crates/clustivo-k8s/src/portforward.rs:64-72
let host = if spec.local_host.trim().is_empty() { "127.0.0.1" } else { spec.local_host.trim() };
let bind_addr = format!("{host}:{}", spec.local_port);
let listener = TcpListener::bind(&bind_addr).await...
```

- **Concrete Exploit / Failure Scenario:**
  1. `node_name`, `namespace`, `service_name`, `scheme`, and `path_prefix` are interpolated raw into Kubernetes API URLs; crafted segments containing `..`, `/`, `?`, or `#` can traverse to unintended API server endpoints (e.g., `/api/v1/nodes/../../secrets`).
  2. `PortForwardManager::start` binds any `spec.local_host` (including `0.0.0.0` or LAN IPs) without restriction, allowing a saved preset or misconfiguration to expose internal cluster databases/admin panels over the local network with zero warning or opt-in.
- **Exact Recommended Fix:**
  1. Validate `node_name`, `namespace`, and `service_name` as single safe path segments (rejecting `/`, `\`, `..`, `?`, `#`, whitespace, control chars), restrict `scheme` to `"http" | "https"`, and validate `path_prefix` against `..`, `?`, `#`, and control chars.
  2. Restrict `PortForwardSpec.local_host` to loopback (`127.0.0.1`, `::1`, `localhost`) by default, requiring an explicit `allow_non_loopback: bool` field (default `false`) to bind non-loopback addresses.
- **Required Regression Tests:**
  - `clustivo-k8s`: `metrics_api_proxy_and_kubelet_stats_reject_path_traversal_segments`.
  - `clustivo-k8s`: `port_forward_rejects_non_loopback_bind_host_by_default`.

---

### SEC-19 — Missing Explicit Unix `0o700`/`0o600` Permissions on SQLite DB, TOML Config/Plugins, and Imported Cloud Kubeconfigs

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-platform/src/store.rs:58-68, 943` (`LocalStore::open`, `write_toml_atomic`)
  - `crates/clustivo-core/src/cloud_wizards.rs:41-55` (`cloud_kubeconfig_path` / `import_cloud_cluster`)

- **Concrete Exploit / Failure Scenario:**
  On systems with a permissive `umask` (e.g., `0o022`), `clustivo.db` (containing audit logs, config snapshots, and workspace metadata), `config.toml`, `plugins.toml`, and newly created `cloud-kubeconfigs/*.yaml` files (containing cluster auth configuration/tokens) are created world-readable (`0o644` / `0o755`), allowing other local accounts on shared workstations or jump hosts to read them.
- **Exact Recommended Fix:**
  On `#[cfg(unix)]`, enforce `0o700` on `StandardPaths` directories (`config_dir`, `data_dir`, `state_dir`, `cache_dir`, `cloud-kubeconfigs/`) and `0o600` on `clustivo.db` (and `-wal`/`-shm` if created), atomic temp files in `write_toml_atomic`, and imported cloud kubeconfig files immediately after creation.
- **Required Regression Tests:**
  - `clustivo-platform`: `unix_local_store_and_write_toml_atomic_enforce_0600_permissions`.

---

### SEC-20 — `NO_PROXY` Matching Fails on IPv6 Brackets & CIDR Notation

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-k8s/src/network.rs:485-520` (`matches_no_proxy`)

- **Concrete Exploit / Failure Scenario:**
  `url::Url::host_str()` returns IPv6 hosts wrapped in brackets (`"[::1]"`), whereas standard `NO_PROXY` entries omit brackets (`"::1"`, `"fd00::/8"`), AND `matches_no_proxy` does not parse IPv4/IPv6 CIDR blocks (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.0/8`). Consequently, internal Kubernetes API servers on RFC1918 or IPv6 loopback addresses fail to match corporate `NO_PROXY` lists and have their traffic (including bearer tokens/SNI) misrouted to external HTTP proxies.
- **Exact Recommended Fix:**
  Strip `[...]` brackets from both `host_lower` and `pattern_host` before comparison, and parse `ip/prefix_len` CIDR entries (both IPv4 and IPv6) via bitmask matching when `host_lower` parses as an `IpAddr`.
- **Required Regression Tests:**
  - `clustivo-k8s`: `matches_no_proxy_supports_ipv6_brackets_and_v4_v6_cidr_ranges`.

---

### SEC-21 — Missing Execution Timeouts & Unbounded Subprocess/Exec Output (`helm`, Container File Browser)

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-helm/src/cli.rs:610-622` (`HelmCli::run_binary`)
  - `crates/clustivo-k8s/src/mutations.rs:1280-1390` (`list_container_files`, `read_container_file`)

- **Concrete Exploit / Failure Scenario:**
  1. `HelmCli::run_binary` awaits `child.wait_with_output()` with NO timeout and NO output size cap—a hung `helm` / `kubectl kustomize` process or huge rendered chart leaks a permanent background task and can exhaust host memory.
  2. `list_container_files` and `read_container_file` run container `exec` with no execution timeout—clicking a FIFO, named pipe, or `/dev/random` in a container hangs the exec stream indefinitely.
- **Exact Recommended Fix:**
  1. Wrap `HelmCli::run_binary` with a bounded timeout (e.g., 120s for installs/upgrades, 30s for metadata/template/kustomize), `kill_on_drop(true)`, and capped stdout/stderr buffers (e.g., 32 MiB).
  2. Wrap `list_container_files` and `read_container_file` exec streams in a bounded `tokio::time::timeout` (e.g., 15s).
- **Required Regression Tests:**
  - `clustivo-helm`: `helm_cli_enforces_timeout_and_output_limit`.
  - `clustivo-k8s`: `container_file_browser_enforces_exec_timeout`.

---

### SEC-22 — URL Sanitizer Edge Cases in Preset Export (`presets.rs`)

- **Severity:** `MEDIUM`
- **Locations:**
  - `crates/clustivo-core/src/presets.rs:26-55` (`sanitize_url_template`)

```rust
// crates/clustivo-core/src/presets.rs:29-33
let after_scheme = &trimmed[scheme_end + 3..];
let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
let authority = &after_scheme[..authority_end];
```

- **Concrete Exploit / Failure Scenario:**
  1. For URLs without a `/` before `?` or `#` (e.g., `https://grafana.local?user=ops@example.com`), `authority_end` spans into the query string, so `authority.rfind('@')` corrupts the URL into `https://example.com`.
  2. Sensitive tokens placed in URL `#fragment` parameters (e.g., `#access_token=...` or `#token=...`, common in OAuth/observability deep links) are NOT stripped on preset export.
- **Exact Recommended Fix:**
  Compute `authority_end` as the earliest index of `'/'`, `'?'`, or `'#'` (`after_scheme.find(['/', '?', '#'])`), and strip or scrub sensitive key/value pairs inside the `#fragment` portion as well.
- **Required Regression Tests:**
  - `clustivo-core`: `sanitize_url_template_preserves_query_email_and_strips_fragment_tokens`.

---

## LOW Findings

### SEC-23 — `wasm_abi::decode_leb128_u32` Silent 5th-Byte Overflow Truncation

- **Severity:** `LOW`
- **Locations:**
  - `crates/clustivo-core/src/wasm_abi.rs:362-375` (`decode_leb128_u32`)

```rust
// crates/clustivo-core/src/wasm_abi.rs:362-375
fn decode_leb128_u32(input: &[u8]) -> Result<(u32, usize), AppError> {
    let mut result = 0_u32;
    let mut shift = 0_u32;
    for (idx, &byte) in input.iter().enumerate().take(5) {
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
    }
```

- **Concrete Exploit / Failure Scenario:**
  On the 5th byte (`idx == 4`, `shift == 28`), shifting `u32::from(byte & 0x7f) << 28` silently discards bits 4–6 (`byte & 0x70`), accepting non-canonical/overflowing 35-bit LEB128 section lengths as valid WASM headers (violating the WebAssembly binary spec and potentially disagreeing with strict runtimes).
- **Exact Recommended Fix:**
  Reject `idx == 4 && (byte & 0xf0) != 0` with `AppError::validation("LEB128 u32 overflow in WASM section length")`.
- **Required Regression Test:**
  - `clustivo-core`: `verify_wasm_binary_header_rejects_overflowing_5byte_leb128`.

---

### SEC-24 — Pre-Existing `typos` False-Positive Hits on Base64 Test CA Certificate Constants (Verification Gate Blocker)

- **Severity:** `LOW` (blocks `scripts/verify.sh` / `mise exec -- typos` from exiting `0`)
- **Locations:**
  - `crates/clustivo-k8s/src/kubeconfig.rs:1190` (`UE` at col 11, `OT` at col 57)
  - `crates/clustivo-k8s/src/network.rs:835` (`UE` at col 11, `OT` at col 57)

```rust
// crates/clustivo-k8s/src/kubeconfig.rs:1190 & crates/clustivo-k8s/src/network.rs:835
IDEeMBwGA1UEAwwVY2x1c3Rpdm8tdW5pdC10ZXN0LWNhMCAXDTI2MTIxOTIwNDY0\n\
//        ^^ (col 11: `UE`)                               ^^ (col 57: `OT`)
```

- **Observed `mise exec -- typos` Output:**
  ```text
  error: `UE` should be `USE`, `DUE`  (./crates/clustivo-k8s/src/kubeconfig.rs:1190:11)
  error: `OT` should be `TO`, `OF`, `OR`, `NOT`, `IT`  (./crates/clustivo-k8s/src/kubeconfig.rs:1190:57)
  error: `UE` should be `USE`, `DUE`  (./crates/clustivo-k8s/src/network.rs:835:11)
  error: `OT` should be `TO`, `OF`, `OR`, `NOT`, `IT`  (./crates/clustivo-k8s/src/network.rs:835:57)
  ```
- **Exact Recommended Fix:**
  Break the accidental identifier substrings inside `TEST_CA_PEM` in both files using `concat!(...)` (e.g., splitting `"IDEeMBwGA1U"`, `"EAwwVY2x1c3Rpdm8tdW5pdC10ZXN0LWNhMCAXDTI2MTIxO"`, `"TIwNDY0\n"`) so the runtime PEM string is byte-for-byte identical while `typos` exits `0` cleanly without weakening repo-wide `typos` rules.
- **Required Regression Check:**
  - Run `mise exec -- typos` and confirm exit code `0` alongside `mise exec -- cargo nextest run -p clustivo-k8s`.

---

## Consolidated Fix Priority Checklist for Round 1 Fixer

1. **Immediate `SafetyGuard` Lockdown (`SEC-01`, `SEC-02`, `SEC-06`, `SEC-07`):** Gate `NodeDebugShell`, `RunPluginAction`, `PodExec`/`AttachPod`, `AttachDebugContainer`, `ExportServiceAccountKubeconfig`, `ForceFinalize`/force-`DeleteResource`/`ApplyYaml(force_conflicts)`; replace all `cluster_overrides.entry(...).or_default()` with prod-preserving initializer; sync `:ro` via `SaveConfig`.
2. **Immediate Injection & Updater Hardening (`SEC-03`, `SEC-04`, `SEC-05`, `SEC-14`, `SEC-15`):** Add `--` + leading-`-` validation to `ssh`/`helm`/`trivy`/cloud CLIs/`osascript`/`hdiutil`/`codesign`; strictly validate SemVer + use `tempfile::Builder::tempdir_in` for staging; fail-closed Minisign + `trusted_comment` filename binding; fix macOS Apple Root CA chain + non-empty `inc_team` + trampoline SHA-256 re-verification + PID-1 guard + AppImage `appimage_path` + Windows `System32\msiexec.exe`; remove `/tmp` writes in `presets.rs`; fix symlink/traversal checks in `wasm_abi.rs`, `read_plain_yaml_directory`, `sanitize_container_path`, `default_export_path`, and archive extractors.
3. **Secret Redaction & Network Hardening (`SEC-08`, `SEC-09`, `SEC-10`, `SEC-11`, `SEC-12`, `SEC-13`, `SEC-16`–`SEC-23`):** Redact `last-applied-configuration` in `projection.rs`/`redact_snapshot_for_storage`; harden `redact_yaml_secrets`/`redact_text_secrets`; redact Helm inspect/diff/template, local drift, Trivy temp files, and `format_resource_export`; fix `benchmark.rs` `127.` SSRF; fix `http_local.rs` CRLF & `curl -q` & cleartext auth; harden MCP (`Host`/`Origin`/bearer token/timeouts/413/cluster-scoped filter); fix PromQL escaping/isolation, K8s proxy path validation, loopback port-forward default, `0o700`/`0o600` perms, `NO_PROXY` IPv6/CIDR, `helm`/exec timeouts, URL sanitizer, and LEB128 overflow.
4. **Clear CI Gate (`SEC-24`):** Fix the two `TEST_CA_PEM` `typos` hits in `kubeconfig.rs:1190` and `network.rs:835`.

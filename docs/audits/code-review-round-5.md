# Code Review Round 5 of 5 — Cross-Platform Parity, Silent Errors, CI/Release Preflight & Full 114-Feature Automated Test Coverage Audit

- **Commit:** `8b637f2`
- **Scope:** Final adversarial audit across **all 9 workspace crates** (`clustivo-types`, `clustivo-platform`, `clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`, `clustivo-core`, `clustivo-i18n`, `clustivo-gui`), `.github/workflows/{ci,release}.yml`, `dist-workspace.toml`, `cliff.toml`, `flake.nix`, `snapcraft.yaml`, `packaging/**`, `scripts/*.sh`, and all **465 automated tests** mapped against all **114 features** (`F-01.1`..`F-17.7`) in `docs/FEATURES.md`.
- **Verification Evidence Executed (Read-Only):**
  - `mise exec -- dist plan --tag=v0.1.0 --output-format=json` (reproduced `XPLAT-01` release plan failure)
  - `CC_aarch64_apple_darwin="zig cc -target aarch64-macos" mise exec -- cargo check --locked --target aarch64-apple-darwin ...` (reproduced `XPLAT-02` `aws-lc-sys` / `zig 0.17.1` failure)
  - `mise exec -- cargo check --locked --target x86_64-pc-windows-gnu -p clustivo-types -p clustivo-analysis -p clustivo-i18n -p clustivo-terminal --all-targets` (reproduced `XPLAT-04` Windows unused-import warning)
  - `mise exec -- cargo check --locked --target aarch64-apple-darwin -p clustivo-types -p clustivo-analysis -p clustivo-i18n -p clustivo-terminal --all-targets` (clean: 0 warnings/errors)
  - `bash -n scripts/*.sh`, `mise exec -- shellcheck scripts/*.sh`, `desktop-file-validate`, `appstreamcli validate --no-net`, `mise exec -- cargo audit --no-fetch` (all passed)

---

## Executive Summary

### Part 1 — Cross-Platform Parity, Silent Errors, Dead Code & CI/Release Preflight (`XPLAT-*`)

| Severity | Count | Findings |
|---|---:|---|
| **CRITICAL** | **3** | `XPLAT-01`, `XPLAT-02`, `XPLAT-03` |
| **HIGH** | **6** | `XPLAT-04`, `XPLAT-05`, `XPLAT-06`, `XPLAT-07`, `XPLAT-08`, `XPLAT-09` |
| **MEDIUM** | **5** | `XPLAT-10`, `XPLAT-11`, `XPLAT-12`, `XPLAT-13`, `XPLAT-14` |
| **LOW** | **1** | `XPLAT-15` |
| **Total** | **15** | Partitioned across 3 strictly non-overlapping fix tracks |

### Part 2 — Full 114-Feature Automated Test Coverage Summary (`COV-*`)

| Status | Count | Percentage | Notes |
|---|---:|---:|---|
| **COVERED** | **91** | 79.8% | Exercised by real behavioral unit, integration, FakeKube E2E, or GUI/layout tests |
| **PARTIAL** | **18** | 15.8% | Core engine or visual render tested, but specific user-facing paths/behaviors lack automated tests (`COV-02`..`COV-07`, `COV-10`..`COV-21`) |
| **GAP** | **4** | 3.5% | Zero behavioral automated tests (`F-01.3` / `COV-01`, `F-02.5` / `COV-08`, `F-02.7` / `COV-09`, `F-17.7` / `COV-22`) |
| **DEFERRED** | **1** | 0.9% | `F-02.6` OS window tab tear-out explicitly deferred (M1 per-cluster workspace state persistence IS covered) |
| **Total** | **114** | **100.0%** | **22 concrete `COV-01`..`COV-22` test actions** |

### Verified Strong Controls (No Defect Found)
- **Zero production `Command::new` bypasses:** Every production subprocess spawn across all 9 crates routes through `clustivo_platform::process::{command_no_window, std_command_no_window}` or sets `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` via `configure_detached` (`trampoline.rs:1249-1256`).
- **Strict 9-crate acyclic DAG (`AGENTS.md`):** Verified across all 9 `Cargo.toml` files:
  - `clustivo-types`: pure DTOs (`regex`, `serde`, `serde_json`, `thiserror`; zero `tokio`/`kube`/`rusqlite`/`rune`).
  - `clustivo-platform`: depends only on `clustivo-types` (zero `kube`/`rune*`).
  - `clustivo-analysis`: depends only on `clustivo-types`, `petgraph`, `serde_json` (zero `tokio`, `std::fs`, `std::process`, `std::env`; `std::net` used strictly for pure `Ipv4Addr`/`Ipv6Addr` parsing in `tls.rs`).
  - Layer 1 crates (`clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`) have zero cross-dependencies and never depend on `clustivo-core`.
  - `clustivo-core`: zero `rune`, `rune-kit`, or `clustivo-i18n` dependencies.
  - `clustivo-i18n`: depends solely on `clustivo-types`; 384 keys with 100% `EN`↔`VI` key/placeholder parity.
  - `clustivo-gui`: zero direct Layer 1 crate dependencies; sole binary crate enabling `k8s-openapi/v1_34` in `[dependencies]` and installing `rustls::crypto::aws_lc_rs::default_provider()`.
- **OS `#[cfg]` & FFI static checks:**
  - `windows-sys = "0.101.0"` provides `HANDLE = *mut c_void`, `WAIT_OBJECT_0`, `OpenProcess`, `WaitForSingleObject`, `TerminateProcess`, `CloseHandle`, `PROCESS_SYNCHRONIZE`, and `PROCESS_TERMINATE` matching `trampoline.rs:993-1024`.
  - `keyring = "4.2.0"` defaults to feature `v1`, which enables `apple-native-keyring-store/keychain`, `windows-native-keyring-store`, and `zbus-secret-service-keyring-store`.
  - `KUBECONFIG` splitting uses `clustivo_platform::process::split_kubeconfig_env` (`;` on Windows, `:` on Unix) everywhere; `pty.rs:443` `raw.split(':')` is strictly guarded under `#[cfg(not(windows))]`.
  - `LocalStore` TOML persistence (`store.rs:1110`) and `write_export_file_atomic` (`os_utils.rs:444`) use `tempfile::NamedTempFile::persist`, which uses `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` on Windows.
  - Zero raw `Path::display()` interpolations into JSON/TOML strings in tests (`AGENTS.md` rule clean).
  - Zero orphaned `#[allow(dead_code)]` hiding dead features (only 2 legitimate `#[cfg_attr(not(windows), allow(dead_code))]` in `trampoline.rs:1195,1209` and 1 `#[cfg_attr(not(feature = "rune-ui"), allow(unused_mut))]` in `state.rs:2225`).
  - `scripts/{gui_smoke,k3d_smoke,verify}.sh` pass `bash -n` and `shellcheck` with zero warnings; `dev.clustivo.app.desktop` and `dev.clustivo.app.metainfo.xml` pass `desktop-file-validate` and `appstreamcli validate --no-net`; `cargo audit --no-fetch` exits `0`.
  - Version `0.1.0` is consistent across `Cargo.toml`, `cliff.toml`, `snapcraft.yaml`, `packaging/macos/Info.plist`, `packaging/macos/Casks/clustivo.rb`, `packaging/windows/scoop/clustivo.json`, `packaging/windows/winget/*.yaml`, `packaging/linux/dev.clustivo.app.metainfo.xml`, and `packaging/linux/flatpak/dev.clustivo.app.yml`.

---

## Part 1 — Cross-Platform Parity, Silent Errors & CI/Release Preflight Findings (`XPLAT-01`..`XPLAT-15`)

### CRITICAL Findings

#### XPLAT-01 — `release.yml` fails immediately at `dist plan` on tag `v0.1.0` (`publish = false` without `dist = true` + missing WiX `.wxs` MSI template + ARM64 Windows runner risk)
- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-gui/Cargo.toml:8`, `dist-workspace.toml:1-19`, `.github/workflows/release.yml:178-183, 206-207, 417, 697-698`.
- **Root Cause:**
  1. `crates/clustivo-gui/Cargo.toml` sets `publish = false` with no `[package.metadata.dist] dist = true`. Running `mise exec -- dist plan --tag=v0.1.0 --output-format=json` exits non-zero: `"This workspace doesn't have anything for dist to Release!"`. Tagging `v0.1.0` fails in the very first `plan` job before any artifact builds.
  2. `dist-workspace.toml:7` declares `installers = ["shell", "powershell", "msi"]` and `release.yml:697-698` asserts both `clustivo-gui-x86_64-pc-windows-msvc.msi` and `clustivo-gui-aarch64-pc-windows-msvc.msi` exist in `SHA256SUMS`, yet `crates/clustivo-gui/wix/main.wxs` does not exist in the repository (and `packaging/windows/winget/Clustivo.Clustivo.installer.yaml:21` requires stable `UpgradeCode: "{C1A571F0-2026-4E00-A001-000000000001}"`).
  3. `release.yml:206-207` schedules `aarch64-pc-windows-msvc` on `runner: windows-latest` (x64), where cross-compiling C dependencies (`aws-lc-sys`, `libsqlite3-sys`) and packaging an ARM64 MSI fails unless ARM64 MSVC VC tools are explicitly installed or GitHub's native `windows-11-arm` runner is used.
- **Concrete Fix:** Add `[package.metadata.dist] dist = true` to `crates/clustivo-gui/Cargo.toml`; generate and commit `crates/clustivo-gui/wix/main.wxs` with `UpgradeCode="{C1A571F0-2026-4E00-A001-000000000001}"`; verify `mise exec -- dist plan --tag=v0.1.0` exits `0` and plans every artifact asserted in `release.yml:687-703`; update `aarch64-pc-windows-msvc` in `release.yml` to use `windows-11-arm` (or explicitly verify ARM64 MSVC build tools + `lld-link` paths).

#### XPLAT-02 — `.github/workflows/ci.yml` `macos-typecheck` fails 100% under pinned `zig 0.17.1` + `aws-lc-sys`, permanently blocking `CI Required`
- **Severity:** `CRITICAL`
- **Location:** `.github/workflows/ci.yml:259-310`.
- **Root Cause:** Reproduced live using the exact pinned `zig 0.17.1` and command in `ci.yml:301-306`:
  ```text
  error: unknown architecture: 'arm64'
  "zig" "cc" "-target" "aarch64-macos" ... "--target=arm64-apple-macosx" ...
  ```
  `aws-lc-sys 0.48.0`'s `cc-rs` build script appends `--target=arm64-apple-macosx`, which `zig 0.17.1` rejects. Because `CI Required` (`ci.yml:310`) requires `needs: [check, gui-smoke, windows-typecheck, macos-typecheck]`, every push to `main` and every PR will fail CI immediately.
- **Concrete Fix:** Scope `macos-typecheck` to pure-Rust crates that do not invoke `aws-lc-sys` C cross-compilation (`-p clustivo-types -p clustivo-analysis -p clustivo-i18n -p clustivo-terminal --all-targets`, verified passing in `6.2s`!) — since `check (macos-15)` already builds and runs full clippy + nextest for all 9 crates natively on macOS and is enforced by `CI Required` — or add a tiny wrapper shim translating `--target=arm64-apple-macosx` to `-target aarch64-macos`.

#### XPLAT-03 — Windows crash-rollback in `trampoline.rs` always fails with `ERROR_SHARING_VIOLATION` due to open `src` file handle on `<exe>.old`
- **Severity:** `CRITICAL`
- **Location:** `crates/clustivo-platform/src/updater/trampoline.rs:437-446, 553-641`.
- **Root Cause:** When the 3-second crash watchdog returns `WatchdogVerdict::Crashed`, line `444` calls `atomic_swap_file_from_path(bkp, target)` where `new_file == bkp == <target>.old` and `current_exe == <target>`. Inside `atomic_swap_file_from_path_verified`:
  1. Line `553` opens `let mut src = open_regular_non_symlink(new_file, ...)` — holding an open OS file handle to `<target>.old` until function exit at line `642`.
  2. Line `565` computes `backup_path = append_path_suffix(current_exe, ".old")` — the exact same path as `new_file`!
  3. Line `610` executes `drop(std::fs::remove_file(&backup_path))` — which succeeds on Unix (unlinking an open inode) but **fails on Windows** with `ERROR_SHARING_VIOLATION` (`os error 32`) because `src` is still open.
  4. Line `631` (`#[cfg(not(unix))]`) runs `std::fs::rename(current_exe, &backup_path)?` — which fails on Windows because `<target>.old` still exists and is locked by `src`.
- **Impact:** Every crash-triggered auto-update rollback on Windows fails, leaving the crashing binary installed instead of restoring `<exe>.old`.
- **Concrete Fix:** Explicitly `drop(src);` immediately after the copy/hash loop at line `580`, and implement a dedicated `rollback_binary_from_backup(backup_path, target_exe)` helper for `WatchdogVerdict::Crashed` that moves the crashed `target_exe` to a unique `.failed-*` sibling, renames `backup_path` into `target_exe`, and removes `.failed-*` (plus unit test verifying rollback when `backup_path == <target>.old`).

---

### HIGH Findings

#### XPLAT-04 — Windows CI `cargo clippy --workspace --all-targets -- -D warnings` fails on 10 unused imports in `#[cfg(unix)]` / `#[cfg(not(windows))]` tests
- **Severity:** `HIGH`
- **Location:**
  - `crates/clustivo-terminal/tests/terminal_tests.rs:13` (`hydrate_login_path` — reproduced live via `cargo check --locked --target x86_64-pc-windows-gnu -p clustivo-terminal --all-targets`).
  - `crates/clustivo-core/tests/concurrency_regressions.rs:10, 15, 16, 18, 20, 24, 29, 30` (`PathBuf`, `run_acp_child_with_stdin_timeout`, `run_curl_child_with_stdin_timeout`, `PluginContext`, `execute_plugin_action`, `run_trivy_cli_scan`, `command_no_window`, `PluginActionDef`, `PluginScope` — all 9 used solely inside `#[cfg(unix)]` tests at lines `1293-1455`).
- **Impact:** `.github/workflows/ci.yml:150` runs `cargo clippy --locked --workspace --all-targets -- -D warnings` on `windows-latest` and will fail immediately on first push.
- **Concrete Fix:** Gate `hydrate_login_path` in `terminal_tests.rs` (or add a Windows pass-through assertion for `hydrate_login_path`), and move/gate the 9 Unix-only imports in `crates/clustivo-core/tests/concurrency_regressions.rs` under `#[cfg(unix)]`.

#### XPLAT-05 — `release.yml` AppImage icon mismatch (`clustivo.svg` vs `Icon=dev.clustivo.app`), macOS `.dmg` staging pollution, and non-portable `.dmg.sha256` path prefix
- **Severity:** `HIGH`
- **Location:** `.github/workflows/release.yml:441-443, 464-561`; cross-ref `packaging/linux/dev.clustivo.app.desktop:6`.
- **Root Cause:**
  1. **AppImage icon mismatch (`release.yml:441-443`):** `dev.clustivo.app.desktop` declares `Icon=dev.clustivo.app`, while `release.yml` copies `assets/clustivo.svg` to `$STAGE/AppDir/clustivo.svg` and `$STAGE/AppDir/usr/share/icons/hicolor/scalable/apps/clustivo.svg`. `appimagetool` looks for `dev.clustivo.app.svg` and fails packaging.
  2. **macOS `.dmg` root pollution (`release.yml:473-537`):** Extracts `GUI_ARCHIVE` directly into `$STAGE` and generates temporary icon PNGs in `$STAGE/icon/`, then runs `hdiutil create -srcfolder "$STAGE"`. The published `.dmg` ships raw extracted tarball directories and `icon/` build debris alongside `Clustivo.app`.
  3. **macOS `.dmg.sha256` path prefix (`release.yml:559`):** `shasum -a 256 "$DMG" > "${DMG}.sha256"` writes `target/distrib/clustivo-gui-...dmg` instead of the basename, breaking `shasum -a 256 -c` for end users.
- **Concrete Fix:** Copy `assets/clustivo.svg` to `$STAGE/AppDir/dev.clustivo.app.svg`, `$STAGE/AppDir/.DirIcon`, and `$STAGE/AppDir/usr/share/icons/hicolor/scalable/apps/dev.clustivo.app.svg`; build the macOS DMG from a clean `$STAGE/dmg-root` containing only `Clustivo.app` and the `/Applications` symlink; emit basename-only checksums via `(cd target/distrib && shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256")`.

#### XPLAT-06 — Windows MCP session bearer token generator uses zero OS CSPRNG entropy (`[0u8; 32]`)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-core/src/mcp.rs:360-380` (`generate_session_bearer_token`).
- **Root Cause:** `entropy` (`[0_u8; 32]`) is populated solely inside `#[cfg(unix)]` from `/dev/urandom`. On Windows, `entropy` stays all zeroes, leaving the loopback MCP server's `Authorization: Bearer` token derived only from predictable values (`seq`, `pid`, `SystemTime` nanos, and stack address).
- **Concrete Fix:** Add a cross-platform CSPRNG helper `clustivo_platform::fill_os_random(&mut [u8]) -> Result<(), AppError>` using `BCryptGenRandom` (`windows-sys` feature `Win32_Security_Cryptography` in `crates/clustivo-platform/Cargo.toml`) on Windows and `/dev/urandom` on Unix, and call it in `generate_session_bearer_token()` (failing closed if OS entropy cannot be read).

#### XPLAT-07 — macOS `.app` GUI launches fail to hydrate login-shell `PATH` for `kube::Client` exec plugins, `wait_for_interactive_exec_plugin`, `SshTunnelSpec::spawn`, and `detect_platform_profile()`
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/main.rs:84-215`, `crates/clustivo-k8s/src/kubeconfig.rs:606-614`, `crates/clustivo-k8s/src/network.rs:427-436`, `crates/clustivo-platform/src/process.rs:59-105`.
- **Root Cause:** macOS `.app` bundles launched from Finder/Spotlight receive only `/usr/bin:/bin:/usr/sbin:/sbin` in `PATH`. While `ai_acp.rs`, `cloud_wizards.rs`, `security.rs`, `plugins.rs`, `local_drift.rs`, `helm/cli.rs`, and `real.rs` (PTY) call `resolve_login_shell_path().await`:
  1. `wait_for_interactive_exec_plugin` (`kubeconfig.rs:606`) never applies hydrated `PATH`, causing Homebrew `aws`, `gcloud`, `gke-gcloud-auth-plugin`, `kubelogin`, and `tsh` to fail with `ENOENT`.
  2. `kube::Client`'s internal exec-plugin spawner inherits the unhydrated process `PATH` from `main.rs`.
  3. `SshTunnelSpec::spawn` (`network.rs:428`) never injects hydrated `PATH`, breaking `~/.ssh/config` `ProxyCommand` rules invoking Homebrew `coder`, `cloudflared`, or `aws ssm`.
  4. `detect_platform_profile()` (`process.rs:102-103`) checks `which::which("helm")` / `which::which("kubectl")` against unhydrated `PATH`, falsely reporting missing CLIs on macOS `.app` launches.
- **Concrete Fix:** Inject `resolve_login_shell_path().await` into `wait_for_interactive_exec_plugin` and `SshTunnelSpec::spawn` (with `spawn_with_login_path` or explicit `PATH` env), hydrate the process `PATH` once at single-threaded startup on `#[cfg(target_os = "macos")]` in `crates/clustivo-gui/src/main.rs` before constructing the Tokio runtime (with documented `// SAFETY:` single-threaded justification), and check standard Homebrew prefixes in `detect_platform_profile()`.

#### XPLAT-08 — `kube-client` internal exec-plugin token refreshes on Windows flash visible console windows (`KUBE_RS_UNSTABLE_CREATE_NO_WINDOW` unset)
- **Severity:** `HIGH`
- **Location:** `crates/clustivo-gui/src/main.rs:84-95`; verified against `kube-client 5.3.0/src/client/auth/mod.rs:623-628`.
- **Root Cause:** Although every Clustivo-owned child spawn uses `command_no_window` / `std_command_no_window`, `kube-client 5.3.0`'s internal exec-credential runner gates `CREATE_NO_WINDOW` (`0x0800_0000`) behind `std::env::var("KUBE_RS_UNSTABLE_CREATE_NO_WINDOW")`. Because Clustivo never sets it, every EKS/GKE/AKS/OIDC token refresh flashes a black console window on Windows GUI builds (`F-01.8`).
- **Concrete Fix:** Under `#[cfg(windows)]` at single-threaded process startup in `crates/clustivo-gui/src/main.rs` (before Tokio runtime initialization, when unset by the user), set `KUBE_RS_UNSTABLE_CREATE_NO_WINDOW=1` with a documented `// SAFETY:` block.

#### XPLAT-09 — `snapcraft.yaml` strict confinement blocks `~/.kube/config` & `~/.ssh/config`, omits `rustc 1.100.1` setup in `override-build`, and lacks Vulkan/OpenGL runtime stage packages
- **Severity:** `HIGH`
- **Location:** `snapcraft.yaml:25-77`.
- **Root Cause:**
  1. Under `confinement: strict`, Snap's `home` interface blocks dotfiles and dotdirs directly under `$HOME`, preventing a Snap-installed Clustivo from reading `~/.kube/config` or `~/.ssh/config` unless `personal-files` plugs (`read: [$HOME/.kube, $HOME/.ssh]`) are declared.
  2. `override-build:` invokes `cargo build --locked --release -p clustivo-gui` without installing Rust `1.100.1` (bypassing `plugin: rust`'s default toolchain setup), failing on `core24`'s older system `rustc` for Edition 2024 / `rust-version = "1.100"`.
  3. `stage-packages` omits `libvulkan1` and `libgl1`, causing `wgpu` GPU initialization failures on non-NVIDIA Linux desktops.
- **Concrete Fix:** Declare read-only `personal-files` plugs (`dot-kube`, `dot-ssh`), configure `rust-channel: "1.100.1"` / explicit rustup toolchain setup before `cargo build`, and add `libvulkan1` and `libgl1` to `stage-packages`.

---

### MEDIUM Findings

#### XPLAT-10 — Silent `.unwrap_or_default()` in `apply_workspace_preset` overwrites and wipes corrupt/unreadable user TOML files
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-core/src/presets.rs:178, 284, 300, 317, 328`.
- **Root Cause:** When importing a workspace preset bundle (`persist_files = true`), `load_promql_snippets_or_default(paths)`, `load_plugins_or_default(paths)`, `load_policies_or_default(paths)`, and `load_keymaps_or_default(paths)` discard errors via `.unwrap_or_default()` and immediately call `save_*_atomic(...)`. Any minor syntax error or transient read failure in an existing user TOML file causes Clustivo to silently erase all existing snippets/plugins/policies/keymaps! (Line `178` similarly swallows `store.list_app_projects()` errors on export.)
- **Concrete Fix:** Propagate read/parse errors with `?` so malformed or unreadable user files abort preset merge safely without data loss, and add a regression test proving a malformed `promql.toml` is preserved untouched on import.

#### XPLAT-11 — Background `WAKE_UPDATE_CHECK` is not paused when window is hidden/minimized (`on_visibility(false)`)
- **Severity:** `MEDIUM`
- **Location:** `crates/clustivo-gui/src/host.rs:6068-6135, 6224-6236`.
- **Root Cause:** `on_visibility(false)` cancels `WAKE_AGE_TICK`, `WAKE_TOAST_PRUNE`, and `WAKE_YAML_VALIDATE`, but leaves `WAKE_UPDATE_CHECK` active, and `poll_app_state` evaluates `auto_check` (`6068-6095`) *before* `if !state.visible { return changed; }` (`6125`), violating `F-01.12` and `F-17.2` ("paused when hidden").
- **Concrete Fix:** Cancel `WAKE_UPDATE_CHECK` inside `on_visibility(false)`, move/guard the `auto_check` block in `poll_app_state` behind `state.visible`, and re-arm `WAKE_UPDATE_CHECK` using `compute_next_update_check_delay(...)` when `on_visibility(true)` fires.

#### XPLAT-12 — Topology `"Export PDF"` button actually writes `.svg`, 25 i18n keys are unused, and >220 visible GUI strings remain hardcoded English in Vietnamese mode
- **Severity:** `MEDIUM`
- **Location:**
  - `crates/clustivo-gui/src/views/topology.rs:192-199` & `crates/clustivo-gui/src/host.rs:3894-3911` (`Button::new(tr(lang, "topology.export_pdf"))` dispatches `GuiAction::ExportTopologySvg`, writing `clustivo-topology.svg` instead of PDF!).
  - `crates/clustivo-gui/src/shell.rs:349, 608, 783, 896, 1337, 1421, 1726` (`"OVERVIEW & INSIGHTS"`, `"What's New & Update"`, `"Open Sign-In Page"`, `"Split Pane:"`, `"Resource Kinds Flyout"`, `"Filter namespaces…"`, `"Select Namespace"`).
  - `crates/clustivo-gui/src/views/inspector.rs:67, 507, 514, 559, 637, 1402` (`"Back"`, `"TLS Certificate Expiry"`, `"Inspect TLS Certs"`, `"Derived Child Pod Health"`, `"Metadata"`, `"Find in YAML…"`).
  - `crates/clustivo-gui/src/views/table.rs:61, 73, 138, 200, 213, 302, 366, 435, 471, 502, 512, 522, 1624` (`"Property Filter DSL"`, `"Auto-Fit"`, `"Reset Cols"`, `"Clear"`, `"Export CSV"`, `"Export JSON"`, `"Inspect"`, etc.), plus secondary hardcoded literals in `views/{ai_panel,capacity,catalog,heatmap,helm,security,settings,terminal,topology,xray}.rs`.
  - `crates/clustivo-i18n/src/tables.rs`: 25 defined keys are never referenced in `crates/clustivo-gui/src/` (`shell.toggle_sidebar`, `shell.icon_rail`, `nav.deployments`, `nav.statefulsets`, `nav.daemonsets`, `nav.jobs`, `nav.services`, `nav.ingresses`, `nav.projects`, `nav.snapshots`, `catalog.local_dev_badge`, `col.ip`, `node.taints_labels`, `pvc.current_capacity`, `pvc.new_size`, `promql.instant`, `promql.range`, `alerts.firing`, `alerts.pending`, `network.http_proxy`, `network.socks5`, `network.ssh_bastion`, `plugins.reload`, `update.download_and_restart_btn`, `update.cancel_btn`).
- **Concrete Fix:** Add pure-Rust vector `export_topology_pdf` (emitting valid `%PDF-1.4` bytes) wired to `GuiAction::ExportTopologyPdf` for the `"Export PDF"` button alongside `"Export SVG"` and `"Export PNG"`; wire the 25 existing unused i18n keys and localize remaining visible hardcoded English UI labels across `EN` and `VI` in `crates/clustivo-i18n/src/tables.rs`.

#### XPLAT-13 — Windows home directory precedence (`HOME` vs `USERPROFILE`), `.cmd` ACP CLI shims, and `~\` SSH tilde expansion
- **Severity:** `MEDIUM`
- **Location:**
  - `crates/clustivo-k8s/src/kubeconfig.rs:1061`, `crates/clustivo-core/src/real_helpers.rs:691`, `crates/clustivo-gui/src/cli.rs:268`: resolve `HOME` before `USERPROFILE` on Windows, diverging from `StandardPaths::is_real_home` (`crates/clustivo-platform/src/paths.rs:127-130`) when Git Bash/MSYS2 sets `HOME`.
  - `crates/clustivo-core/src/ai_acp.rs:855-861`: `find_executable_in_path` checks only `<bin>` and `<bin>.exe` on Windows, missing npm/bun `.cmd` shims (`claude.cmd`, `codex.cmd`, `gemini.cmd`, `opencode.cmd`).
  - `crates/clustivo-platform/src/ssh_config.rs:331`: `expand_tilde_path` only handles `~/` and misses `~\` on Windows.
- **Concrete Fix:** Export `clustivo_platform::paths::resolve_os_home_dir()` (`USERPROFILE` first on Windows, `HOME` first on Unix) and call it in `kubeconfig.rs`, `real_helpers.rs`, and `cli.rs`; probe `.cmd` / `.bat` alongside `.exe` in `ai_acp.rs:find_executable_in_path` on Windows; support `~\` in `ssh_config.rs:expand_tilde_path`.

#### XPLAT-14 — macOS Homebrew Cask `zap trash` path mismatch vs `StandardPaths`, and missing Windows `clustivo.ico` asset
- **Severity:** `MEDIUM`
- **Location:** `packaging/macos/Casks/clustivo.rb:24-29`, `crates/clustivo-platform/src/paths.rs:72`, `crates/clustivo-gui/build.rs:8-15`.
- **Root Cause:**
  1. On macOS, `StandardPaths::resolve()` calls `ProjectDirs::from("dev", "clustivo", "clustivo")`, resolving to `~/Library/Application Support/dev.clustivo.clustivo` and `~/Library/Caches/dev.clustivo.clustivo` (plus `~/.config/clustivo`), whereas `Casks/clustivo.rb` lists `dev.clustivo.app` paths — leaving state behind on `brew uninstall --zap`.
  2. `crates/clustivo-gui/build.rs:8` checks `../../assets/icons/clustivo.ico`, which does not exist (`assets/` only ships `clustivo.svg`), leaving Windows executables without an embedded icon resource.
- **Concrete Fix:** Update `packaging/macos/Casks/clustivo.rb` `zap trash` to include `~/Library/Application Support/dev.clustivo.clustivo`, `~/Library/Caches/dev.clustivo.clustivo`, `~/Library/Application Support/dev.clustivo.app`, and `~/.config/clustivo`; generate and commit a multi-resolution `assets/icons/clustivo.ico` derived from `assets/clustivo.svg`.

---

### LOW Findings

#### XPLAT-15 — Minor preflight & error-logging hygiene (`cli.rs` rollback ack silent drop, stale `.config/nextest.toml` comment, pre-tag manifest SHA-256 placeholders)
- **Severity:** `LOW`
- **Location:** `crates/clustivo-gui/src/cli.rs:229`, `.config/nextest.toml:15-19`, `packaging/{linux/flatpak/dev.clustivo.app.yml,macos/Casks/clustivo.rb,windows/scoop/clustivo.json,windows/winget/Clustivo.Clustivo.installer.yaml}`.
- **Details:**
  - `cli.rs:229`: `drop(write_export_file_atomic(&ack_path, stamp.as_bytes()))` silently discards I/O errors without `tracing::warn!`.
  - `.config/nextest.toml:15-19`: commented override references non-existent `binary(fakekube_e2e)` instead of `real_backend_e2e` / `fakekube_integration`.
  - Downstream package manifests (`flatpak`, `Casks/clustivo.rb`, `scoop/clustivo.json`, `winget/*.installer.yaml`) contain `0000...` SHA-256 placeholders (expected pre-release; stamp from `SHA256SUMS` immediately after publishing `v0.1.0`).
- **Concrete Fix:** Log `tracing::warn!` on ack write failure in `cli.rs:229`, update the `.config/nextest.toml` override comment/filter to match actual test binaries (`real_backend_e2e`, `fakekube_integration`), and enforce manifest parity in `COV-22`.

---

## Part 2 — Full 114-Feature Automated Test Coverage Matrix (`F-01.1`..`F-17.7`)

Every row was audited strictly against actual `#[test]` / `#[tokio::test]` function bodies across all **465 tests** (`clustivo-analysis`: 48, `clustivo-core`: 86, `clustivo-gui`: 88, `clustivo-helm`: 33, `clustivo-i18n`: 4, `clustivo-k8s`: 118, `clustivo-platform`: 47, `clustivo-terminal`: 16, `clustivo-types`: 25).

| Feature ID | Name | Status | Covering Test(s) | Gap / Action |
|---|---|---|---|---|
| `F-01.1` | Multi-File Kubeconfig Discovery & Live Watch | `COVERED` | `process::splits_kubeconfig_for_posix_and_windows_modes`; `kubeconfig::catalog_loads_multiple_files_read_only`; `real_backend_e2e::real_backend_e2e_round1_...` (live `notify` watch); `concurrency_regressions::reload_kubeconfigs_...` | None |
| `F-01.2` | Catalog Folders, Tags & Auth Security Badges | `COVERED` | `kubeconfig::parses_multi_context_kubeconfig_and_detects_cloud_exec_plugins`; `store::sqlite_wal_migrations_and_crud_round_trip`; `safety_and_mock::mock_seed_covers_three_clusters_...`; `shell_audit::catalog_fleet_...` | None |
| `F-01.3` | Fault-Isolated Simultaneous Multi-Cluster Pool | `GAP` | *(None — no test connects >=2 clusters simultaneously with one unreachable/401 while verifying the other stays healthy)* | **`COV-01`**: Add 2-cluster fault-isolation test in `crates/clustivo-k8s/tests/fakekube_integration.rs` |
| `F-01.4` | Simultaneous Multi-Cluster & Multi-Namespace Merged Tables | `PARTIAL` | `round4_state_cli::gui08_workspace_tabs_sync_selected_clusters_and_monotonic_ids` (only tab sync; no multi-cluster/multi-ns row merge test) | **`COV-02`**: Add merged multi-cluster × multi-namespace `visible_table_rows()` test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-01.5` | Cluster Hotbar (Pinned Rail) | `PARTIAL` | `shell_audit::workloads_inspector_scene_...`, `visual_layout_audit::audit_shard_12_*` (visual render only; no pin/unpin/switch/split action tests) | **`COV-03`**: Add `TogglePinHotbar` + Hotbar switch/split behavioral test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-01.6` | Instant Context/Namespace Switcher + Previous Toggle (`-`) | `PARTIAL` | `shell_audit::icon_rail_toggle_..._and_prev_namespace_rewatch` (tests prev namespace `-` only; `:ctx -` previous context untested) | **`COV-04`**: Add `:ctx -` previous-context toggle test (A → B → `-` → A) in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-01.7` | Per-Cluster Read-Only Mode & Prod Confirmation Guardrails | `COVERED` | `safety_and_mock::safety_guard_global_and_per_cluster_read_only`, `safety_guard_classification_and_prod_confirmation`, `safety_guard_auto_detects_production_read_only_...`; `real_backend_e2e::real_backend_safety_guard_...`; `state::safety_guard_read_only_...`, `read_only_toggles_immediately_dispatch_save_config` | None |
| `F-01.8` | Exec-Plugin Auth, Cert Resilience & SSO Re-Auth Flow | `COVERED` | `kubeconfig::probe_exec_plugin_...`, `wait_for_interactive_exec_plugin_*`, `build_kube_config_rejects_encrypted_key_and_applies_ca_bundle_path`; `error::parses_aws_azure_and_gcloud_device_code_prompts`; `real::reauth_cluster_streams_live_device_code_hint`; `fakekube_integration::exec_plugin_device_code_sso_...` | None *(Note: `XPLAT-07`/`XPLAT-08` fix macOS PATH & Windows `kube` console flash)* |
| `F-01.9` | Reusable Proxy & SSH Bastion / Coder Network Profiles | `COVERED` | `network::no_proxy_matching_*`, `resolves_http_socks5_and_ssh_bastion_profiles`, `ssh_tunnel_*`; `ssh_config::parses_ssh_config_includes_vscode_and_coder_read_only`; `fakekube_integration::ssh_bastion_tunnel_lifecycle_...`; `real::store_network_profile_secret_...` | None |
| `F-01.10` | Guided Cloud Import Wizards (AWS EKS, Azure AKS, GCP GKE) | `COVERED` | `safety_and_mock::layer2_cloud_wizards_parsers_and_isolated_import_args`, `cloud_import_rejects_leading_dash_cluster_name`, `mock_backend_all_round_1_commands_...`; `state::round2_d2_specialized_views_...` | None |
| `F-01.11` | Multi-Cluster Fleet Overview Dashboard | `COVERED` | `safety_and_mock::mock_backend_all_round_1_commands_...`; `state::sweep_all_and_jsonpath_and_new_k9s_routes_work`; `shell_audit::catalog_fleet_...`; `visual_layout_audit::audit_shard_10_*` | None |
| `F-01.12` | Client-Side API Rate-Limit (QPS/Burst), Idle Pause & Concurrency Caps | `PARTIAL` | `network::api_rate_limiter_enforces_burst_and_throttles_excess`; `fakekube_integration::ssh_bastion_tunnel_..._rate_limiter_integration`; `k8s/concurrency_regressions::list_namespaces_fallback_aborts_...` (missing max-16 semaphore cap & hidden-window idle-pause tests) | **`COV-05`**: Add max-16 concurrent namespace cap test in `crates/clustivo-k8s/tests/concurrency_regressions.rs` + hidden-window wake-pause test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-01.13` | Application Projects (Cross-Namespace / Multi-Cluster Grouping) | `COVERED` | `store::sqlite_v1_to_v2_migration_preserves_v1_data_and_supports_v2_crud`; `safety_and_mock::mock_backend_all_round_1_commands_...`, `layer2_workspace_presets_...` | None |
| `F-01.14` | Local Dev Cluster Detection Badges | `COVERED` | `round1_intelligence_suite::local_dev_detector_recognizes_all_8_distros_and_ignores_cloud` | None |
| `F-02.1` | Unified 3-Pane IDE Shell + 64 px Collapsible Icon Rail | `PARTIAL` | `shell_audit::icon_rail_toggle_...`, `all_four_themes_and_narrow_viewport_settle_cleanly`; `visual_layout_audit` shards 1–14 (split-pane toggle/layout untested) | **`COV-06`**: Add `ToggleSplitPane` behavioral + narrow/wide layout test in `crates/clustivo-gui/tests/{round4_state_cli,shell_audit}.rs` |
| `F-02.2` | k9s-Style Command Mode (`:`) & Custom Aliases | `COVERED` | `state::k9s_command_aliases_route_to_expected_views_and_kinds`, `sweep_all_..._new_k9s_routes_work`, `k9s_ro_command_emits_save_config_command`; `round4_state_cli::gui08_k9s_commands_...` | None |
| `F-02.3` | Global Fuzzy Command Palette (`Cmd/Ctrl+K`) | `PARTIAL` | `shell_audit::command_palette_overlay_scene_...`; `views/palette::palette_visible_range_scrolls_smoothly_past_item_14` (`palette_items()` fuzzy matching & `ExecutePaletteSelected` untested) | **`COV-07`**: Add `palette_items()` fuzzy search/ranking & `ExecutePaletteSelected` test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-02.4` | Vim/k9s Hotkeys, Custom Keymaps & Live Cheat Sheet (`?`) | `COVERED` | `round4_state_cli::gui04_keyboard_capture_modal_guards_tty_esc_and_ctrl_shift_d`; `state::r2_d1_gui_action_...` (`AddKeymapEntry`, `ToggleShortcutsHelp`); `real_backend_e2e::round2_real_backend_...` (`SaveKeymaps`/`LoadKeymaps`); `store::typed_toml_files_...` | None |
| `F-02.5` | Developer & Operator Persona Presets | `GAP` | *(Only serde struct check in `clustivo-types::app_config_serde_round_trip_and_legacy_backcompat`; zero behavioral tests)* | **`COV-08`**: Add `SetSidebarPersona` (Developer & Operator) sidebar-filter & `:command` access test in `crates/clustivo-gui/tests/{round4_state_cli,shell_audit}.rs` |
| `F-02.6` | Independent Per-Cluster Workspace State & Multi-Window | `DEFERRED` | M1 workspace state covered by `state::r2_d1_webhooks_operators_workspace_state_...`, `store::ui_workspace_state_kv_...`, `real_backend_e2e::round2_real_backend_...` (`SaveUiWorkspaceState`/`LoadUiWorkspaceState`) | M2 OS window tab tear-out explicitly `DEFERRED` |
| `F-02.7` | System Tray Quick-Switcher Overlay (`OverlayHandle`) & macOS Dock Reopen | `GAP` | *(Only serde bool check in `clustivo-types::app_config_serde_round_trip_and_legacy_backcompat`; zero behavioral/render tests)* | **`COV-09`**: Add `ToggleTrayEnabled`, `TrayQuickSwitcherState` render, and `quitting_for_update` close-bypass test in `crates/clustivo-gui/tests/{round4_state_cli,shell_audit}.rs` |
| `F-03.1` | High-Throughput Virtualized Informer Tables | `COVERED` | `state::apply_resource_batch_handles_10k_chunked_upserts_and_deletes_without_duplicates`; `core/concurrency_regressions::watch_batch_upsert_scales_subquadratically_on_10k_records`; `k8s/concurrency_regressions::watch_manager_410_gone_...` | None |
| `F-03.2` | Column-Aware Property Filter DSL | `COVERED` | `clustivo-types/src/filter.rs` (all 8 tests: predicates, label selectors, regex, negation, precedence, depth limit, UTF-8); `state::filter_dsl_and_hidden_column_chips_and_error_zoom_work` | None |
| `F-03.3` | Smart Name-Cell Hidden-Match Chips | `COVERED` | `filter::evaluates_hidden_column_chips_for_free_text_and_predicates`; `state::filter_dsl_and_hidden_column_chips_and_error_zoom_work`, `sign_in_hint_..._and_filter_chips_work` | None |
| `F-03.4` | Error Zoom Toggle (`Ctrl+z`) | `COVERED` | `state::filter_dsl_and_hidden_column_chips_and_error_zoom_work`; `round4_state_cli::gui04_keyboard_capture_...` | None |
| `F-03.5` | Column Resize, Auto-Fit, Sorting & Custom Label Columns | `PARTIAL` | `state::r2_d1_..._workspace_state_...` (width persistence); `round4_state_cli::gui15_..._node_bar_sorting` (missing auto-fit/reset & `AddCustomLabelColumn` promotion/sort tests) | **`COV-10`**: Add column auto-fit/reset + `AddCustomLabelColumn`/`RemoveCustomLabelColumn` sort test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-03.6` | Exhaustive "All Resources" Sweep (`:all` / `ketall`) | `COVERED` | `round1_intelligence_suite::sweep_all_filters_by_kind_namespace_labels_time_and_truncates`; `fakekube_integration::observability_..._sweep_all_...`; `state::sweep_all_and_jsonpath_...` | None |
| `F-03.7` | Ad-Hoc RFC 9535 JSONPath Query & Export Bar | `COVERED` | `round1_intelligence_suite::jsonpath_rfc9535_eval_projection_and_exports`; `round3_domain_fixes::dom08_jsonpath_...`; `real_backend_e2e::real_backend_e2e_round1_...` (`RunJsonPathQuery`); `state::sweep_all_and_jsonpath_...` | None |
| `F-04.1` | Full Core Workload Coverage | `COVERED` | `projection::projects_pod_...`, `project_pod_inspects_init_containers_...`, `project_job_uses_conditions_...`; `analysis_suite::sanitizer_detects_full_rule_matrix_...`; `safety_and_mock::mock_seed_covers_three_clusters_...` | None |
| `F-04.2` | Derived Worst-Pod Workload Status + Hover Breakdown Card | `COVERED` | `analysis_suite::derived_workload_status_and_exit_code_triage`; `round3_domain_fixes::dom31_...`; `projection::computes_derived_pod_health_compact_label`; `state::derived_worst_pod_status_is_preferred_over_raw_phase` | None |
| `F-04.3` | 1-Click Workload & Pod Lifecycle Actions | `COVERED` | `fakekube_integration::mutations_yaml_ssa_...`, `m2_m3_mutations_...`; `mutations::dom05_rollout_rollback_...`, `dom26_manual_cronjob_...`; `real_backend_e2e::real_backend_e2e_round1_...` | None |
| `F-04.4` | Node Allocatable Bars, Conditions, Disk & GPU Metrics | `COVERED` | `metrics::parses_prometheus_alerts_and_kubelet_stats_summary`, `builds_dcgm_gpu_utilization_promql_...`; `fakekube_tests::fakekube_dcgm_gpu_...`; `real_backend_e2e::round2_real_backend_...`; `views/promql::extract_node_dcgm_summary_...`; `round4_state_cli::gui15_...` | None |
| `F-04.5` | Virtual Node Pool Grouping | `COVERED` | `analysis_suite::node_topology_groups_region_zone_node_pods_gpu_dra`, `capacity_matrix_and_rightsizing_recommendations`; `round3_domain_fixes::dom17_...` | None |
| `F-04.6` | Node Operations (Cordon, Uncordon, Drain, Taints/Labels) | `COVERED` | `mutations::dom04_drain_node_preflight_...`; `fakekube_integration::mutations_yaml_ssa_...`, `m2_m3_mutations_...`; `real_backend_e2e::real_backend_e2e_round1_...`; `state::r2_d1_gui_action_...` (`SubmitNodeLabelAdd`) | None |
| `F-04.7` | Dynamic Resource Allocation (DRA) & Accelerators | `COVERED` | `discovery::classifies_core_gateway_dra_and_custom_categories`; `analysis_suite::node_topology_groups_region_zone_node_pods_gpu_dra` | None |
| `F-05.1` | Core Networking & Gateway API First-Class Views | `COVERED` | `discovery::classifies_core_gateway_dra_and_custom_categories`; `fakekube_integration::m2_m3_mutations_...` (`set_default_ingress_class`); `analysis_suite::sanitizer_detects_full_rule_matrix_...`; `round2_webhooks_operators::webhook_fail_policy_with_zero_endpoints_...` | None |
| `F-05.2` | Storage & Safe PVC Resize | `COVERED` | `fakekube_integration::m2_m3_mutations_...` (expandable SC resize, non-expandable SC block, shrink reject); `safety_and_mock::mock_backend_all_round_1_commands_...` | None |
| `F-05.3` | In-Place Secret Decode, Reveal & Edit | `COVERED` | `codec::secret_decode_and_patch_round_trip`; `real_backend_e2e::real_backend_e2e_watch_...`, `real_backend_e2e_round1_...`; `state::secret_in_place_edit_and_patch_command_generation`; `os_utils::in_memory_clipboard_supports_auto_clear`, `clipboard_auto_clear_cancels_stale_timer_...` | None |
| `F-05.4` | TLS Certificate Expiry Inspector & "Used By" Reverse Refs | `COVERED` | `round1_intelligence_suite::tls_x509_parser_...`, `tls_inspector_scans_secrets_and_correlates_cert_manager_crds`; `round3_domain_fixes::dom12_...`, `dom32_...`; `real_backend_e2e::dom12_live_projected_tls_secret_...`; `safety_and_mock::mock_inspect_secret_reveal_triage_and_diff` (`used_by`) | None |
| `F-05.5` | Aggregated Dynamic CRD Browser (`domain › api-group › Kind`) | `COVERED` | `discovery::extracts_crd_additional_printer_columns`, `dom27_...`; `projection::evaluates_crd_printer_columns_jsonpath`; `fakekube_integration::kubeconfig_load_connect_discovery_...`, `reflector_watch_...`; `state::crd_printer_columns_and_domain_tree_helpers_work` | None |
| `F-05.6` | Ecosystem Operator Micro-Views (Auto-Activated) | `COVERED` | `round2_webhooks_operators::operators_empty_snapshot_...`, `all_eight_ecosystem_operators_are_detected_and_summarized`; `round3_domain_fixes::dom11_...`; `real_backend_e2e::round2_real_backend_...` (`InspectOperators`); `state::r2_d1_webhooks_operators_...` | None |
| `F-05.7` | Opt-In Container & Mounted PVC File Browser | `COVERED` | `mutations::container_path_sanitization_...`, `parses_ls_la_entries_cleanly`, `container_file_browser_enforces_exec_timeout`; `fakekube_integration::m2_m3_mutations_...`; `round4_state_cli::gui11_..._base64_download_...` | None |
| `F-05.8` | Admission Webhooks & ValidatingAdmissionPolicy Inspector | `COVERED` | `round2_webhooks_operators` (3 tests); `fakekube_tests::fakekube_fetch_admission_webhooks_and_graceful_vap_404_403_fallback`; `real_backend_e2e::round2_real_backend_...`; `shell_audit::r2_d1_webhooks_operators_...` | None |
| `F-06.1` | Contextual Slide-Out Inspector Drawer | `COVERED` | `round4_state_cli::gui06_inspector_reset_for_key_clears_stale_payloads_and_secrets`; `state::r2_d1_bidirectional_form_yaml_...` (cross-refs + Back); `shell_audit::workloads_inspector_scene_...`; `visual_layout_audit::audit_shard_14_*` | None |
| `F-06.2` | Minimize Drawer → Bottom Dock Tab | `COVERED` | `state::inspector_minimize_to_dock_and_restore_round_trips`, `sensitive_clipboard_copy_..._minimizing_inspector_clears_decoded_secrets` | None |
| `F-06.3` | Live YAML Viewer & Editor + `managedFields` Strip | `COVERED` | `codec::yaml_multi_doc_and_strip_managed_fields`; `real_backend_e2e::real_backend_e2e_watch_...` (`FetchResourceFull { strip_managed_fields: true }`); `state::r2_d1_bidirectional_form_yaml_...`; `visual_layout_audit::audit_shard_14_*` | None |
| `F-06.4` | Diff-on-Save, 3-Way Conflict Merge, Dry-Run & Server-Side Apply | `COVERED` | `fakekube_integration::mutations_yaml_ssa_...`; `safety_and_mock::apply_yaml_force_conflicts_...`; `state::r2_d1_bidirectional_form_yaml_..._409_conflict`; `round4_state_cli::gui07_..._409_conflict_scoping` | None |
| `F-06.5` | Cross-Cluster / Cross-Namespace Resource Drift Diff | `PARTIAL` | `safety_and_mock::mock_inspect_secret_reveal_triage_and_diff` (only `MockCoreBackend`; no `RealCoreBackend` E2E test for `DiffResources`) | **`COV-11`**: Add `RealCoreBackend` `CoreCommand::DiffResources { strip_volatile: true }` E2E test in `crates/clustivo-core/tests/real_backend_e2e.rs` |
| `F-06.6` | Local SQLite Write-Audit Trail | `COVERED` | `store::sqlite_wal_migrations_and_crud_round_trip`, `wal_reader_pool_...`; `real_backend_e2e::real_backend_e2e_watch_...`, `real_backend_e2e_round1_...`; `safety_and_mock::safety_guard_secret_redaction_and_sqlite_audit` | None |
| `F-06.7` | Live `/openapi/v3` Side-by-Side Field Docs & Autocomplete | `COVERED` | `openapi::parses_openapi_v3_and_v2_schemas_...`, `parse_openapi_bounds_deeply_nested_...`; `fakekube_integration::observability_..._openapi_v3_v2_...`; `safety_and_mock::mock_backend_all_round_1_commands_...` | None |
| `F-06.8` | 36 Built-In YAML Templates (Cluster-Aware Dimming) | `PARTIAL` | `round1_intelligence_suite::yaml_templates_catalog_has_36_templates_across_6_groups_with_dimming`; `real_backend_e2e::real_backend_e2e_round1_...` (`ListYamlTemplates`; GUI template picker & insertion untested) | **`COV-12`**: Add GUI `ToggleYamlTemplates` / `SetYamlTemplatesCategory` / `InsertYamlTemplate` & dimming test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-06.9` | Bidirectional Form ↔ YAML & Local Git/Kustomize/Helm Drift Diff | `COVERED` | `state::r2_d1_bidirectional_form_yaml_...`; `round4_state_cli::gui19_form_to_yaml_...`; `local_drift_tests` (all 9 tests); `real_backend_e2e::round2_real_backend_...` (`DiffLocalManifests`); `safety_and_mock::diff_local_manifests_redacts_...` | None |
| `F-06.10` | Multi-Document Dependency-Ordered Apply & Clean GitOps `Neat` YAML Save (`Ctrl+s`) | `COVERED` | `mutations::sorts_multi_doc_manifests_in_dependency_order`, `dom26_apply_yaml_unpacks_v1_list_documents`; `fakekube_integration::m2_m3_mutations_...`; `codec::strip_neat_gitops_fields_*`; `real_backend_e2e::round2_real_backend_...` (`ExportFormat::NeatYaml`) | None |
| `F-07.1` | Multi-Pod / Multi-Container Aggregated Streaming | `COVERED` | `fakekube_integration::streaming_logs_...`, `rollout_watching_multi_pod_logs_...`; `k8s/concurrency_regressions::rollout_log_watch_*`, `log_stream_cancel_...`; `real_backend_e2e::real_backend_e2e_watch_...` | None |
| `F-07.2` | Deterministic Color Coding, ANSI SGR & JSON Log Inspection | `COVERED` | `terminal_tests::log_engine_ring_buffer_merges_filters_ansi_and_exports`, `log_engine_include_exclude_since_json_inspector_...`; `k8s/logs::parses_timestamped_json_and_plain_log_lines` | None |
| `F-07.3` | High-Speed Search, Include/Exclude Regex & Power Controls | `COVERED` | `terminal_tests::log_engine_*` (4 tests); `views/logs::regex_include_and_exclude_...`, `invalid_regex_returns_graceful_error_...`; `round4_state_cli::gui11_toggle_log_prev_...` | None |
| `F-07.4` | External Tracing & Log Platform Deep Links | `PARTIAL` | `safety_and_mock::sanitize_url_template_preserves_query_email_and_strips_fragment_tokens` (sanitization only; `expand_external_link_template` variable interpolation & scheme block untested) | **`COV-13`**: Add `expand_external_link_template` full variable substitution + URL-encoding + unsafe-scheme rejection test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-08.1` | Unified Native VT100/xterm Grid (`alacritty_terminal` in Rune) | `COVERED` | `terminal_tests::emulator_renders_ansi_styles_...`, `emulator_tracks_scrollback_history`, `key_encoder_...`, `emulator_clamps_out_of_bounds_...`; `views/terminal::studio_light_ansi_palette_...`; `round4_state_cli::gui05_...`; `task_manager::terminal_keystrokes_...`, `batcher_coalesces_...` | None |
| `F-08.2` | Interactive Pod Shell (`exec`) & `attach` | `COVERED` | `fakekube_integration::exec_websocket_resize_...`; `k8s/concurrency_regressions::pod_exec_io_parts_drop_...`; `terminal_tests::remote_stream_bridge_...`, `remote_transport_cancel_...`; `safety_and_mock::pod_exec_attach_..._blocked_in_read_only_mode` | None |
| `F-08.3` | Context-Scoped Local Shell (`portable-pty`) | `COVERED` | `terminal_tests::local_pty_echo_and_env_injection`, `ephemeral_kubeconfig_guard_...`, `pty_env_injection_...`, `pty_close_does_not_deadlock_...`; `pty::pty_close_kills_child_...`; `core/concurrency_regressions::open_terminal_cancel_...`, `real_backend_shutdown_...` | None |
| `F-08.4` | 1-Click Ephemeral Node Shell & Distroless Debug Container | `COVERED` | `exec::node_debug_pod_manifest_...`; `fakekube_integration::exec_websocket_resize_debug_pod_...`; `core/concurrency_regressions::open_terminal_cancel_...`, `disconnect_cluster_...`; `safety_and_mock::node_debug_shell_*`; `state::gui_open_node_debug_shell_*`, `gui_pod_exec_attach_*` | None |
| `F-08.5` | Per-Cluster Managed `kubectl` / `helm` Version Compatibility | `PARTIAL` | `helm_tests::detects_cli_version_skew_for_kubectl_and_helm`, `helm_v4_cli_warnings_skew_...` (pure skew math only; per-cluster binary path override persistence & skew command flow untested) | **`COV-14`**: Add per-cluster `kubectl_path`/`helm_path` override & skew-check tests in `crates/clustivo-core/tests/safety_and_mock.rs` and `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-09.1` | Unified Port-Forward Manager (`:pf`) | `COVERED` | `portforward::port_forward_rejects_non_loopback_bind_host_by_default`; `k8s/concurrency_regressions::port_forward_stop_*`, `port_forward_restart_...`; `core/concurrency_regressions::stop_port_forward_...`; `views/port_forward::format_port_forward_url_brackets_ipv6_hosts` | None |
| `F-09.2` | Service Resolution & Auto-Reconnecting Forwards | `PARTIAL` | `fakekube_integration::exec_websocket_resize_debug_pod_and_portforward_echo` (tests initial `EndpointSlice` → Pod resolution only; never simulates Pod replacement → `Rebinding` → new Pod!) | **`COV-15`**: Add `FakeKubeServer` test in `crates/clustivo-k8s/tests/fakekube_integration.rs` replacing backing Pod `web-0` → `web-1` in `EndpointSlice` and verifying `Rebinding` → `Active` echo on same local port |
| `F-09.3` | Built-In HTTP Latency/RPS Burst Benchmark (`Ctrl+b`) | `COVERED` | `clustivo-k8s/src/benchmark.rs` (all 6 tests); `fakekube_integration::observability_..._and_benchmark`; `safety_and_mock::mock_backend_all_round_1_commands_...` | None |
| `F-10.1` | Control Plane Health Strip | `COVERED` | `control_plane::parses_verbose_livez_and_readyz_failures`, `evaluate_component_pods_...`, `probe_parses_http_500_...`; `fakekube_integration::rbac_ssar_shortcut_..._control_plane_...`; `real_backend_e2e::real_backend_e2e_watch_...` | None |
| `F-10.2` | Triage-First Cluster Pulse (`:pulse`) & Partial-RBAC Tiles | `COVERED` | `real_backend_e2e::dom03_partial_rbac_403_resilience_connect_watch_and_helm`; `task_manager::pulse_refresh_executes_both_probe_control_plane_and_poll_metrics`; `visual_layout_audit::audit_shard_1_pulse_and_control_plane` | None |
| `F-10.3` | Unified Resource Capacity Matrix (`:cap` / `kube-capacity`) | `COVERED` | `analysis_suite::capacity_matrix_and_rightsizing_recommendations`; `round3_domain_fixes::dom17_...`; `real_backend_e2e::real_backend_e2e_watch_...`; `visual_layout_audit::audit_shard_4_*` | None |
| `F-10.4` | Graceful Metrics Fallback Chain & Multi-Tenant Prometheus/Mimir | `COVERED` | `metrics` (10 unit tests covering API Service Proxy, `X-Scope-OrgID`, cluster-label injection, TLS/auth guards); `fakekube_integration::rbac_ssar_..._metrics_prom_proxy`, `observability_..._external_prom_...`; `safety_and_mock::configuring_external_prometheus_...` | None |
| `F-10.5` | Golden Signals Diagnostics, PSI Contention & Accessible Chart Tables | `PARTIAL` | `real_backend_e2e::round2_real_backend_...` (CFS/OOM/DCGM); `metrics::parses_prometheus_alerts_and_kubelet_stats_summary` (missing non-null PSI CPU/Mem/IO parsing, query-error vs empty-samples, and GUI Accessible Chart Table toggle tests) | **`COV-16`**: Add PSI & empty-vs-error unit test in `crates/clustivo-k8s/src/metrics.rs` + Accessible Chart Table toggle test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-10.6` | Live Events Viewer (`:ev`) & Event Burst Histogram | `PARTIAL` | `round1_intelligence_suite::event_burst_histogram_...`; `round3_domain_fixes::dom08_event_burst_histogram_...` (histogram math only; GUI `:ev` Warnings-only toggle & Inspector object Events filtering untested) | **`COV-17`**: Add `:ev` route, `TogglePulseEventsWarningsOnly`, and Inspector per-object Events filter test in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-10.7` | Interactive PromQL Metrics Explorer & Saved Snippets (`promql.toml`) | `PARTIAL` | `store::typed_toml_files_...`; `safety_and_mock::mock_backend_all_round_1_commands_...`; `round4_state_cli::gui07_...` (no `RealCoreBackend` FakeKube E2E for `RunPromQlQuery` + `SavePromQlSnippet`) | **`COV-18`**: Add `RealCoreBackend` E2E test for `RunPromQlQuery` (instant + range) & `SavePromQlSnippet`/`LoadPromQlSnippets` in `crates/clustivo-core/tests/real_backend_e2e.rs` |
| `F-10.8` | Synchronized Time-Cursor Correlation | `PARTIAL` | `state::r2_d1_..._log_timestamp_sync`; `round4_state_cli::gui24_parse_log_timestamp_...` (timestamp parser only; `SetSyncedTimeCursor` cross-view sync untested) | **`COV-19`**: Add `SetSyncedTimeCursor(Some/None)` cross-view correlation & render test across PromQL/Timeline/Logs in `crates/clustivo-gui/tests/{round4_state_cli,shell_audit}.rs` |
| `F-11.1` | GPU-Accelerated 4-Layout Resource Map (`:topo`) | `COVERED` | `analysis_suite::topology_4_layouts_bridging_ego_and_blast_radius`; `visual_layout_audit::audit_shard_2_topology_and_node_topology` | None |
| `F-11.2` | Smart Topology Semantics, Blast Radius & Scale Safeguards | `COVERED` | `analysis_suite::topology_4_layouts_bridging_ego_and_blast_radius`, `topology_force_fallback_over_400_and_safety_guard_over_1500`; `round3_domain_fixes::dom09_topology_emits_netpol_edges_...` | None |
| `F-11.3` | 1/2-Hop Object Ego Map & Interactive XRay Tree (`:xray`) | `COVERED` | `analysis_suite::topology_4_layouts_...`, `xray_tree_rolls_up_health_and_handles_cycles`; `round3_domain_fixes::dom29_...`; `round4_state_cli::gui07_...`, `gui11_...`; `visual_layout_audit::audit_shard_5_*` | None |
| `F-11.4` | Map Export (PNG / PDF) | `PARTIAL` | `state::round2_d2_specialized_views_png_...` (PNG magic header only; `"Export PDF"` button currently emits SVG per `XPLAT-12`, and neither PDF nor SVG export has tests) | **`COV-20`**: Paired with `XPLAT-12`, add `export_topology_pdf` (`%PDF-1.4`..`%%EOF`), `export_topology_svg`, and `export_topology_png` tests in `crates/clustivo-gui/tests/round4_state_cli.rs` |
| `F-11.5` | Node Topology View (`Nodes › Topology`) | `COVERED` | `analysis_suite::node_topology_groups_region_zone_node_pods_gpu_dra`; `visual_layout_audit::audit_shard_2_*` | None |
| `F-11.6` | High-Density Pod/Node Tile Heatmap | `COVERED` | `round1_intelligence_suite::pod_and_node_heatmap_grouping_and_coloring`; `visual_layout_audit::audit_shard_7_*` | None |
| `F-11.7` | Network › Reachability Matrix (Zero-Agent) | `COVERED` | `analysis_suite::reachability_default_allow_...`, `reachability_seeded_matrix_invariant`; `round3_domain_fixes::dom10_reachability_semantics_...`; `real_backend_e2e::real_backend_e2e_watch_...` | None |
| `F-11.8` | Reconstructed Change & Event Timeline (`:timeline`) | `COVERED` | `analysis_suite::timeline_compacts_collisions_and_correlates_failures`; `store::sqlite_v1_to_v2_migration_...`; `real_backend_e2e::real_backend_e2e_watch_...`; `visual_layout_audit::audit_shard_5_*` | None |
| `F-11.9` | Local SQLite Config Snapshot Time-Machine (Point-in-Time Diff) | `COVERED` | `round1_intelligence_suite::snapshot_diff_...`; `round3_domain_fixes::dom29_...`; `real_backend_e2e::real_backend_e2e_round1_...` (`SaveConfigSnapshot`/`DiffConfigSnapshots`); `safety_and_mock::redact_snapshot_for_storage_...` | None |
| `F-11.10` | Live Traffic Flow Overlay (Hubble / Istio) & Kubeshark Companion | `COVERED` | `metrics::builds_and_parses_hubble_and_istio_traffic_edge_metrics`; `fakekube_tests::fakekube_dcgm_gpu_..._hubble_istio_traffic_edges`; `real_backend_e2e::round2_real_backend_...`; `state::round2_d2_...`; `visual_layout_audit::audit_shard_11_*` | None |
| `F-12.1` | Zero-CLI Native Helm v3 Release Inspector (`:helm`) | `COVERED` | `helm_tests` (7 decoder/diff/zip-bomb/corrupt-input tests); `real_backend_e2e::real_backend_e2e_watch_...`, `dom03_partial_rbac_...` | None |
| `F-12.2` | Helm CLI Lifecycle Actions & Repo Browser | `COVERED` | `helm_tests` (6 CLI scope/flag-injection/timeout/v4-atomic/repo tests); `safety_and_mock::helm_inspect_diff_...`; `state::round2_d2_...` (`HelmInstallChart`, `HelmUpgradeRelease`) | None |
| `F-12.3` | Argo CD Native CRD Views | `COVERED` | `helm_tests::parses_argocd_and_flux_...`, `parses_argocd_application_set_and_app_project`, `builds_argocd_sync_patch_...`, `gitops_handles_...`; `round4_state_cli::gui03_argo_sync_dialog_tracks_exact_clicked_object_key` | None |
| `F-12.4` | Flux CD Native CRD Views & Multi-Cluster GitOps Matrix | `COVERED` | `helm_tests::parses_argocd_and_flux_...`, `builds_multi_cluster_gitops_fleet_matrix`, `gitops_handles_flux_v2_...`; `visual_layout_audit::audit_shard_10_*` | None |
| `F-12.5` | Dynamic Helm Form UI from `values.schema.json` | `PARTIAL` | `helm_tests::extracts_helm_values_schema_and_validates_values`, `schema_extractor_handles_cyclic_refs_...` (parser only; GUI `HelmChartSchemaLoaded` form edit → values YAML sync untested) | **`COV-21`**: Add GUI test in `crates/clustivo-gui/tests/round4_state_cli.rs` loading `HelmChartSchemaLoaded`, applying schema field defaults/edits, and verifying synchronized values YAML |
| `F-13.1` | Pure-Rust Cluster Sanitizer (`:popeye`) | `COVERED` | `analysis_suite::sanitizer_detects_full_rule_matrix_and_tls_expiry`, `sanitizer_seeded_invariants_...`; `round3_domain_fixes::dom28_...`; `store::sqlite_wal_migrations_...` (suppressions); `real_backend_e2e::real_backend_e2e_watch_...` | None |
| `F-13.2` | Deterministic Pod Troubleshooting Cards | `COVERED` | `analysis_suite::derived_workload_status_and_exit_code_triage`; `safety_and_mock::mock_inspect_secret_reveal_triage_and_diff` | None |
| `F-13.3` | Fast RBAC Discovery & Effective Permissions Explorer (`:rbac`) | `COVERED` | `rbac` (3 unit tests); `fakekube_integration::rbac_ssar_shortcut_ssrr_lru_cache_...`; `analysis_suite::rbac_tree_who_can_...`; `round3_domain_fixes::dom28_...`; `state::rbac_effective_summary_gates_...`; `round4_state_cli::gui10_rbac_...` | None |
| `F-13.4` | Offline Upgrade Readiness & API-Deprecation Scanner | `COVERED` | `round1_intelligence_suite::upgrade_version_parser_...`, `upgrade_scanner_detects_...`; `real_backend_e2e::real_backend_e2e_round1_...`; `visual_layout_audit::audit_shard_8_*` | None |
| `F-13.5` | Cloud IAM ↔ RBAC Insights & ServiceAccount Kubeconfig Export | `COVERED` | `round1_intelligence_suite::cloud_iam_correlates_...`; `fakekube_integration::m2_m3_mutations_...` (`TokenRequest`); `mutations::export_sa_kubeconfig_rejects_path_traversal_...`; `safety_and_mock::pod_exec_attach_and_sa_token_export_blocked_in_read_only_mode` | None |
| `F-13.6` | Security Center: Local Trivy CLI + Trivy Operator CRDs + SBOM | `COVERED` | `safety_and_mock::layer2_security_trivy_...`, `trivy_scan_rejects_leading_dash_...`; `core/concurrency_regressions::trivy_scan_cancellation_...`; `state::round2_d2_...` | None |
| `F-13.7` | Custom Policy / Guardrail Rule Packs & SARIF Export | `COVERED` | `round1_intelligence_suite::policy_pack_evaluates_all_rule_kinds_and_exports_valid_sarif_2_1_0`; `round3_domain_fixes::dom18_...`; `real_backend_e2e::real_backend_e2e_round1_...` (`ExportSarif`) | None |
| `F-14.1` | Zero-Install Rightsizing & Overprovisioning Insights | `COVERED` | `analysis_suite::capacity_matrix_and_rightsizing_recommendations`; `round1_intelligence_suite::rightsizing_vpa_patch_yaml_and_pdb_reliability_guardrails` | None |
| `F-14.2` | Optional OpenCost API + Offline Cloud Pricing Sheet | `COVERED` | `safety_and_mock::layer2_opencost_live_http_and_local_fallback`, `opencost_url_encodes_window_parameter`; `round4_state_cli::gui17_and_gui18_..._pricing_validation` | None |
| `F-14.3` | PDB & Single-Replica Reliability Guardrails on Rightsizing & Drains | `COVERED` | `round1_intelligence_suite::rightsizing_vpa_patch_yaml_and_pdb_reliability_guardrails`, `upgrade_scanner_detects_...`; `round3_domain_fixes::dom17_...`; `mutations::dom04_drain_node_preflight_...` | None |
| `F-15.1` | Declarative Action Plugins (`plugins.toml`) | `COVERED` | `store::typed_toml_files_...`; `safety_and_mock::layer2_plugins_...`, `plugin_action_blocked_in_read_only_...`, `validate_plugin_blocks_...`, `plugin_output_truncation_...`; `core/concurrency_regressions::background_plugin_stays_alive_...` | None |
| `F-15.2` | ACP & BYOK/Ollama "Ask First" AI Agent Panel | `COVERED` | `safety_and_mock::layer2_ai_ask_first_...`, `ai_and_prometheus_refuse_sending_bearer_token_...`; `core/concurrency_regressions::ai_approval_store_...`, `https_curl_and_acp_stdin_write_...`; `round4_state_cli::gui16_ask_ai_...` | None |
| `F-15.3` | Optional Local Read-Only MCP Server | `COVERED` | `safety_and_mock::layer2_mcp_...`, `mcp_rejects_dns_rebinding_...`, `mcp_rejects_oversized_body_...`, `mcp_allowed_namespaces_...`; `core/concurrency_regressions::mcp_server_*`; `real_backend_e2e::real_backend_e2e_round1_...` | None |
| `F-15.4` | Sandboxed WASM Extension API | `COVERED` | `safety_and_mock::layer2_wasm_abi_...`, `wasm_loader_rejects_symlink_...`, `verify_wasm_binary_header_...`; `real_backend_e2e::round2_real_backend_...`; `state::round2_d2_...` | None |
| `F-16.1` | Theming System (Dark, Light, High-Contrast AAA, k9s High-Density) | `COVERED` | `theme::semantic_status_badges_meet_wcag_aa_and_high_contrast_aaa`; `views/terminal::studio_light_ansi_palette_...`; `shell_audit::all_four_themes_...`; `visual_layout_audit::audit_shard_12_*` | None |
| `F-16.2` | OS Accessibility (AccessKit) & Localization (`clustivo-i18n`) | `COVERED` | `clustivo-i18n/src/lib.rs` (all 4 tests); `shell_audit::round4_a11y_labels_and_vietnamese_uppercase_and_unique_keys_audit`; `round4_state_cli::gui13_and_gui27_...` | None *(Note: `XPLAT-12` cleans remaining hardcoded English labels)* |
| `F-16.3` | Export Bundles & Release CycloneDX SBOM | `COVERED` | `os_utils::write_export_file_atomic_...`; `safety_and_mock::format_resource_export_redacts_...`; `round1_intelligence_suite::jsonpath_..._exports`, `policy_pack_..._sarif_2_1_0`; `terminal_tests::log_engine_..._exports`; `cli::headless_snapshot_and_sanitize_...` | None *(Release CycloneDX SBOM step also asserted in `COV-22`)* |
| `F-16.4` | Sanitized Workspace Preset Bundles (Team Sharing Without SaaS) | `COVERED` | `safety_and_mock::layer2_workspace_presets_...`, `preset_import_does_not_silently_overwrite_plugins_...`, `preset_roundtrip_...`; `presets::toml_parser_rejects_*`; `state::round2_d2_...` | None *(Note: `XPLAT-10` adds corrupt-TOML preservation regression test)* |
| `F-16.5` | Headless CLI Automation Companion (`--snapshot`, `--sanitize`, `--diff`) | `COVERED` | `cli::cli_args_parse_...`, `headless_diff_...`, `headless_snapshot_and_sanitize_...`; `round4_state_cli::gui01_headless_snapshot_...`, `gui01_headless_sanitize_...`, `gui02_cli_parser_...`, `gui02_explicit_missing_kubeconfig_...` | None |
| `F-17.1` | Install-Method & Package-Manager Detection Matrix | `COVERED` | `origin::detects_all_14_install_origins_deterministically`, `parses_linux_pkg_manager_outputs_...`; `types/update::install_origin_self_updatable_and_guided_commands_match_matrix` | None |
| `F-17.2` | Release Discovery, Channels, 12h ETag Cache & Zero-Telemetry Opt-Out | `COVERED` | `core/updater::semver_comparison_...`, `channel_discovery_...`, `cache_ttl_etag_304_...`; `platform/updater/http` (all 4 SSRF/redirect tests); `task_manager::poll_app_state_schedules_update_check_...` | None *(Note: `XPLAT-11` fixes hidden-window wake pause)* |
| `F-17.3` | Fail-Closed Ed25519 Minisign, Streaming SHA-256 & Safe Archive Extraction | `COVERED` | `platform/updater/crypto` (all 7 tests: Ed/ED Minisign, SHA-256, tar.xz/tar.gz/zip extraction, zip-slip/symlink/dup/entry limits, magic/bundle validation, comment binding); `safety_and_mock::updater_refuses_staging_...` | None |
| `F-17.4` | Pure-Rust Self-Updating Trampoline, 3-OS Atomic Swap & 3-Second Rollback Watchdog | `COVERED` | `platform/updater/trampoline` (all 7 tests: healthy swap/confirm/crash rollback, single-instance retry, missing DMG/self-copy block, SHA-256 tamper block, PID 1 block, macOS `.app` rollback, Windows MSI path/msiexec); `cli::post_update_startup_...` | None *(Note: `XPLAT-03` fixes Windows open-handle `.old` rollback bug)* |
| `F-17.5` | macOS Code-Signing Anti-Downgrade & TCC Preservation | `COVERED` | `platform/updater/macos_signing` (all 5 tests: `codesign -dv`/`-r-` parse, Developer ID downgrade/team block, local persistent cert re-sign plan, orchestration + `lsregister`, forged Developer ID reject) | None |
| `F-17.6` | Desktop Update UX, Release Notes Preview, Skip Version & Active-Session Guardrails | `COVERED` | `state::auto_update_banner_skip_and_active_k8s_sessions_warning_work`, `r2_d1_gui_action_...` (2-click active-session gate + modal queueing + `CancelUpdate`); `core/updater::active_sessions_warning_...`, `macos_signing_warning_...`; `core/concurrency_regressions::updater_*` | None |
| `F-17.7` | Day-1 Signed Release Pipeline Alignment (`release.yml`) | `GAP` | *(None — no automated contract test verifies `release.yml`, `dist-workspace.toml`, `clustivo-gui/Cargo.toml` `dist = true`, `wix/main.wxs`, `SHA256SUMS.minisig`, `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`, icon parity, or manifest version consistency)* | **`COV-22`**: Add release-pipeline & packaging contract test in `crates/clustivo-gui/tests/release_pipeline_contract.rs` |

---

## Concrete Coverage Action Items (`COV-01`..`COV-22`)

| Action ID | Feature | Target Crate & File | Concrete Automated Test Scenario to Add |
|---|---|---|---|
| `COV-01` | `F-01.3` | `crates/clustivo-k8s/tests/fakekube_integration.rs` | Start two clusters in one `ClusterPool` (Cluster A unreachable/401, Cluster B live `FakeKubeServer`); connect both concurrently and assert Cluster A errors/halts cleanly while Cluster B completes discovery, watch deltas, and mutations unaffected. |
| `COV-02` | `F-01.4` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Seed Pods across 2 clusters × 2 namespaces, enable multi-cluster/multi-namespace selection in `GuiState`, and assert `visible_table_rows()` merges rows with distinct `cluster_id`/`namespace`, sorts deterministically, and evaluates Property Filter DSL across clusters. |
| `COV-03` | `F-01.5` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Dispatch `GuiAction::TogglePinHotbar` (pin + unpin asserting `SaveConfig` emission), switch active cluster via Hotbar action, and verify split-pane open preserves pinned order. |
| `COV-04` | `F-01.6` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Switch Cluster A → Cluster B → execute `:ctx -` (previous context toggle) and assert Cluster A is restored with `UnwatchResourceKind` + `WatchResourceKind` dispatched. |
| `COV-05` | `F-01.12` | `crates/clustivo-k8s/tests/concurrency_regressions.rs` + `crates/clustivo-gui/tests/round4_state_cli.rs` | (1) Exercise namespace-scoped fallback listing across 24 namespaces with an instrumented counter asserting peak in-flight concurrency never exceeds `16`. (2) Verify `poll_app_state` / `on_visibility(false)` pauses background wakes (including `WAKE_UPDATE_CHECK`). |
| `COV-06` | `F-02.1` | `crates/clustivo-gui/tests/round4_state_cli.rs` + `crates/clustivo-gui/tests/shell_audit.rs` | Toggle `GuiAction::ToggleSplitPane` on/off and render via `rune::Runtime` at `1280x800` and `960x620` verifying secondary pane visibility and bounds containment. |
| `COV-07` | `F-02.3` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Populate clusters, namespaces, kinds, open tabs, and live Pods; query `GuiState::palette_items()` with fuzzy subsequences (e.g., `"pym"`, `"dp"`, `"prod"`) and dispatch `ExecutePaletteSelected` asserting expected view/resource transition. |
| `COV-08` | `F-02.5` | `crates/clustivo-gui/tests/round4_state_cli.rs` + `crates/clustivo-gui/tests/shell_audit.rs` | Dispatch `SetSidebarPersona(Developer)` and `SetSidebarPersona(Operator)`, assert `SaveConfig` persistence, verify sidebar renders persona-appropriate sections, and confirm `:rbac` / `:webhooks` remain reachable via k9s command mode in Developer persona. |
| `COV-09` | `F-02.7` | `crates/clustivo-gui/tests/round4_state_cli.rs` + `crates/clustivo-gui/tests/shell_audit.rs` | Dispatch `ToggleTrayEnabled` (`SaveConfig`), render `TrayQuickSwitcherState` via `rune::Runtime` asserting cluster health + active port-forwards appear cleanly, and verify `quitting_for_update = true` bypasses minimize-to-tray. |
| `COV-10` | `F-03.5` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Test column resize, auto-fit, and reset actions, plus `AddCustomLabelColumn` / `RemoveCustomLabelColumn` verifying promoted label values populate and sort table rows properly. |
| `COV-11` | `F-06.5` | `crates/clustivo-core/tests/real_backend_e2e.rs` | Execute `CoreCommand::DiffResources { left, right, strip_volatile: true }` against two live `FakeKubeServer` resources across namespaces and assert volatile fields (`uid`, `resourceVersion`, `managedFields`) are stripped while spec diffs appear. |
| `COV-12` | `F-06.8` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Hydrate `CoreEvent::YamlTemplatesListed` (36 templates with supported + unsupported GVKs), dispatch `ToggleYamlTemplates`, `SetYamlTemplatesCategory`, and `InsertYamlTemplate`, verifying editor draft updates and dimming state. |
| `COV-13` | `F-07.4` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Test `expand_external_link_template` with `{cluster}`, `{namespace}`, `{pod}`, `{workload}`, `{container}`, `{from}`, `{to}` (including spaces/special chars requiring URL encoding) and assert non-`http`/`https` schemes (`javascript:`, `file:`) are rejected. |
| `COV-14` | `F-08.5` | `crates/clustivo-core/tests/safety_and_mock.rs` + `crates/clustivo-gui/tests/round4_state_cli.rs` | Persist per-cluster `kubectl_path` / `helm_path` overrides in `ClusterUserSettings` via `SaveConfig`, verify overrides survive reload, and assert skew check honors configured override without auto-downloading binaries. |
| `COV-15` | `F-09.2` | `crates/clustivo-k8s/tests/fakekube_integration.rs` | Start a Service port-forward (`auto_reconnect: true`) initially resolving `web-0`, remove/fail `web-0` and update `EndpointSlice` to `web-1`, open a new TCP stream on the same local port, and assert `PortForwardState::Rebinding` → `Active` (`resolved_pod_name == Some("web-1")`) with echoed payload. |
| `COV-16` | `F-10.5` | `crates/clustivo-k8s/src/metrics.rs` + `crates/clustivo-gui/tests/round4_state_cli.rs` | (1) Unit test parsing non-null kubelet PSI CPU/Mem/IO stats and distinguishing query-error vs empty-samples responses. (2) GUI test toggling Accessible Chart Table View in `views/promql.rs` and verifying table rendering. |
| `COV-17` | `F-10.6` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Seed Normal + Warning events across multiple objects, navigate to `:ev`, toggle `TogglePulseEventsWarningsOnly`, and verify filtered counts plus Inspector Drawer per-object Events scoping. |
| `COV-18` | `F-10.7` | `crates/clustivo-core/tests/real_backend_e2e.rs` | Execute `CoreCommand::RunPromQlQuery` (instant + range) against `FakeKubeServer` Prometheus API Service Proxy plus `SavePromQlSnippet` / `LoadPromQlSnippets` persisting to `promql.toml`. |
| `COV-19` | `F-10.8` | `crates/clustivo-gui/tests/round4_state_cli.rs` + `crates/clustivo-gui/tests/shell_audit.rs` | Dispatch `GuiAction::SetSyncedTimeCursor(Some(ts))` and `SetSyncedTimeCursor(None)` and verify synchronized highlight state across PromQL, Timeline, and Logs views. |
| `COV-20` | `F-11.4` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Validate `export_topology_pdf` (`%PDF-1.4` header, non-empty page objects, `%%EOF`), `export_topology_svg` (`<svg` + node labels), and `export_topology_png` (`\x89PNG`), plus `GuiAction::ExportTopologyPdf` / `ExportTopologySvg` dispatch. |
| `COV-21` | `F-12.5` | `crates/clustivo-gui/tests/round4_state_cli.rs` | Apply `CoreEvent::HelmChartSchemaLoaded`, edit schema fields / click Apply Default, and assert synchronized values YAML feeds `HelmInstallChart` / `HelmUpgradeRelease`. |
| `COV-22` | `F-17.7` | `crates/clustivo-gui/tests/release_pipeline_contract.rs` | Pure-Rust contract test validating version `0.1.0` parity across `Cargo.toml`, `snapcraft.yaml`, `packaging/**`; `[package.metadata.dist] dist = true` and `wix/main.wxs` `UpgradeCode` parity with WinGet; `.github/workflows/release.yml` canonical `era-oss/clustivo`, `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`, `SHA256SUMS.minisig` + `minisign -V`, `dev.clustivo.app.svg` AppImage icon, isolated macOS DMG root, basename `.dmg.sha256`, CycloneDX SBOM, and default `optional` signing policy. |

---

## Strictly Non-Overlapping 3-Track Parallel Fix Plan

Every finding (`XPLAT-01`..`XPLAT-15`) and every coverage action (`COV-01`..`COV-22`) is partitioned into **3 strictly disjoint file-ownership tracks** with **zero overlapping files** and **zero cross-track compilation dependencies** so all 3 fix workers can run in parallel and pass full verification independently.

### Track A (`fix-r5-backend-xplat`) — Platform, K8s, Terminal & Core Crates
- **Exclusive Owned Paths:**
  - `crates/clustivo-platform/**` (`Cargo.toml`, `src/paths.rs`, `src/process.rs`, `src/ssh_config.rs`, `src/os_utils.rs`, `src/updater/trampoline.rs`)
  - `crates/clustivo-k8s/**` (`src/kubeconfig.rs`, `src/network.rs`, `src/metrics.rs`, `tests/fakekube_integration.rs`, `tests/concurrency_regressions.rs`)
  - `crates/clustivo-terminal/**` (`tests/terminal_tests.rs`)
  - `crates/clustivo-core/**` (`src/mcp.rs`, `src/presets.rs`, `src/ai_acp.rs`, `src/real_helpers.rs`, `tests/concurrency_regressions.rs`, `tests/real_backend_e2e.rs`, `tests/safety_and_mock.rs`)
- **Items Owned:**
  - **Fixes:** `XPLAT-03`, `XPLAT-04` (both `terminal_tests.rs` & `concurrency_regressions.rs`), `XPLAT-06`, `XPLAT-07` (platform + k8s exec/SSH PATH), `XPLAT-10`, `XPLAT-13` (platform + k8s + core)
  - **Coverage:** `COV-01`, `COV-05` (k8s max-16 concurrency cap), `COV-11`, `COV-14` (core override/skew), `COV-15`, `COV-16` (k8s PSI + empty-vs-error), `COV-18`
- **Verification Gate:** `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo check --locked --target x86_64-pc-windows-gnu -p clustivo-types -p clustivo-analysis -p clustivo-i18n -p clustivo-terminal --all-targets`, `cargo nextest run -p clustivo-platform -p clustivo-k8s -p clustivo-terminal -p clustivo-core --locked --profile ci --no-input-handler`.

### Track B (`fix-r5-gui-i18n`) — Desktop GUI Source, Localization & GUI Coverage
- **Exclusive Owned Paths:**
  - `crates/clustivo-i18n/**` (`src/tables.rs`, `src/lib.rs`)
  - `crates/clustivo-gui/src/**` (`main.rs`, `cli.rs`, `host.rs`, `shell.rs`, `state.rs`, `state_models.rs`, `views/*.rs`)
  - `crates/clustivo-gui/tests/round4_state_cli.rs`, `crates/clustivo-gui/tests/shell_audit.rs`, `crates/clustivo-gui/tests/visual_layout_audit.rs`
  - *(Must NOT touch `crates/clustivo-gui/Cargo.toml`, `crates/clustivo-gui/wix/**`, or `crates/clustivo-gui/tests/release_pipeline_contract.rs`)*
- **Items Owned:**
  - **Fixes:** `XPLAT-07` (GUI startup macOS PATH hydration in `main.rs`), `XPLAT-08`, `XPLAT-11`, `XPLAT-12`, `XPLAT-13` (`cli.rs` Windows `USERPROFILE` precedence), `XPLAT-15` (`cli.rs:229` warn on ack write failure)
  - **Coverage:** `COV-02`, `COV-03`, `COV-04`, `COV-05` (GUI hidden-window wake pause), `COV-06`, `COV-07`, `COV-08`, `COV-09`, `COV-10`, `COV-12`, `COV-13`, `COV-14` (GUI override persistence), `COV-16` (GUI Accessible Chart Table), `COV-17`, `COV-19`, `COV-20`, `COV-21`
- **Verification Gate:** `cargo clippy --locked -p clustivo-i18n -p clustivo-gui --all-targets -- -D warnings`, `cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings`, `cargo nextest run -p clustivo-i18n -p clustivo-gui --locked --profile ci --no-input-handler`, `cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler`.

### Track C (`fix-r5-ci-packaging`) — CI, Release Pipeline, WiX MSI & Packaging Manifests
- **Exclusive Owned Paths:**
  - `.github/workflows/ci.yml`, `.github/workflows/release.yml`
  - `.config/nextest.toml`, `dist-workspace.toml`, `snapcraft.yaml`
  - `packaging/**`, `assets/icons/clustivo.ico`
  - `crates/clustivo-gui/Cargo.toml`, `crates/clustivo-gui/wix/main.wxs`, `crates/clustivo-gui/tests/release_pipeline_contract.rs`
- **Items Owned:**
  - **Fixes:** `XPLAT-01`, `XPLAT-02`, `XPLAT-05`, `XPLAT-09`, `XPLAT-14`, `XPLAT-15` (`.config/nextest.toml` + packaging checks)
  - **Coverage:** `COV-22`
- **Verification Gate:** `mise exec -- dist plan --tag=v0.1.0 --output-format=json`, `taplo format --check`, `desktop-file-validate`, `appstreamcli validate --no-net`, `bash -n scripts/*.sh`, `shellcheck scripts/*.sh`, `cargo nextest run -p clustivo-gui --test release_pipeline_contract --locked --profile ci --no-input-handler`, `cargo nextest run -p clustivo-gui --no-default-features --test release_pipeline_contract --locked --profile ci --no-input-handler`.

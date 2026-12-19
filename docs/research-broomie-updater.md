# Broomie Auto-Updater Deep-Dive & Clustivo Implementation Blueprint

> **Study Source (Read-Only Reference):** `/home/oo00spy00oo/Work/Sources/broomie` (v0.1.2 → v2.1.0, `HEAD` `3814a0e`)
> **Target Repository:** `/home/oo00spy00oo/Work/Sources/clustivo` (9-crate acyclic DAG, Rust `1.100.1`, Edition `2024`, Rune GPU GUI)
> **Companion Specs:** [ARCHITECTURE.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/ARCHITECTURE.md) · [FEATURES.md](file:///home/oo00spy00oo/Work/Sources/clustivo/docs/FEATURES.md)

---

## Executive Summary

Broomie's auto-updater evolved across 15+ releases (`v0.1.2` through `v2.1.0`) from a simple GitHub Releases check into one of the most thoroughly hardened, pure-Rust desktop self-update engines available. Its defining engineering traits are:

1. **Zero Shell Scripts & Zero `curl` Subprocesses:** Every network hop runs over a hardened pure-Rust `ureq` + `rustls` + `rustls-platform-verifier` client (`broomie_platform::http`) with DNS-rebinding-proof SSRF IP pinning and redirect host allowlisting. Every post-exit binary replacement, Windows MSI execution, and relaunch runs through a **pure-Rust self-updating trampoline** (`<staged> --apply-staged-update --manifest <state_dir/update_handoff.json>`) rather than `/bin/sh -c` or `.ps1` scripts.
2. **Fail-Closed Cryptography & Integrity:** Every in-app update verifies a compiled-in Ed25519 **Minisign** signature (`SHA256SUMS.minisig` / `sha256.sum.minisig`, including the `trusted comment` global signature via `ed25519-dalek` `verify_strict`) over the checksum manifest *before* downloading, streams the payload through an incremental FIPS 180-4 SHA-256 hasher with exact byte-size verification, validates archive entries against zip-slip/symlinks/hardlinks/zip-bombs in pure Rust (`tar`, `flate2`, `lzma-rust2`, `zip`), and verifies magic bytes (`\x7FELF` for AppImage, OLE header for `.msi`, `CFBundleIdentifier` for `.app`).
3. **Comprehensive Package-Manager Awareness:** Detects 14 distinct install origins across Linux, macOS, and Windows (including macOS App Translocation, mounted read-only DMG `/Volumes/*`, Homebrew Cellar & Caskroom, Scoop, Flatpak, Snap, Nix, AUR/pacman, apt/dpkg, dnf/zypper/rpm, Cargo, and root-owned `/usr/bin/*`), performing in-app self-update only when safe and presenting a copyable upgrade command + release link whenever externally managed.
4. **3-Second Crash-Rollback Watchdog & macOS TCC Preservation:** Stages updates with a pre-quit `--version` smoke probe, waits cleanly for `parent_pid` exit, swaps atomically with `.old` backups, monitors the relaunched process for 3 seconds (automatically rolling back `.old` on early non-zero crash), and preserves macOS code-signing identity (refusing Developer ID downgrades and maintaining local persistent certificates so Keychain/TCC grants survive updates).
5. **Polished Zero-Nag Desktop UX:** 12-hour persistent cache with HTTP `ETag` (`If-None-Match` → `304 Not Modified`, zero API quota burn), silent offline failure handling (never falsely claiming "Up to date" and never retry-looping), queued "New Version Available" modal, Stable/Beta channel selector, "Skip This Version", live progress/cancel, and active-work guardrails before restart.

Because Clustivo ships a **single unified binary** (`clustivo` from `crates/clustivo-gui`, zero detached daemon or privileged helper service in M1–M3), Clustivo inherits **100% of Broomie's security, detection, trampoline, and UX refinements** with an even cleaner, lower-complexity implementation surface.

---

## Broomie Reference Inventory

| Broomie File | Role | Key Symbols / Highlights |
| :--- | :--- | :--- |
| `crates/broomie-platform/src/crypto_sign.rs` (1,205 LOC) | Pure-Rust Ed25519 & Minisign crypto | `Ed25519PublicKey::verify` (`verify_strict`), `MinisignPublicKey`, `MinisignSignature`, `verify_minisign_signature` (`Ed` legacy + `ED` BLAKE2b-512 prehash + `trusted comment` global sig), `Zeroizing` seeds |
| `crates/broomie-platform/src/http.rs` (1,792 LOC) | Hardened pure-Rust HTTP/TLS client | `ureq` + `rustls` + `RootCerts::PlatformVerifier`, `SsrfPolicy::public_only()`, `SsrfSafeResolver` (pins resolved IPs + checks `allowed_redirect_hosts` on every hop), `CancelWatcher` thread, streaming `stream_to_writer` |
| `crates/broomie-core/src/update.rs` (4,328 LOC) | Release discovery, cache, ETag, archive extraction, atomic file swap | `UpdateChannel`, `UpdateCheckResult`, `parse_github_releases_json_for_channel`, `is_newer_version` (SemVer 2.0.0 §11.4.3), `check_github_release_cached_for_channel_cancellable`, `Sha256Hasher`, `extract_binary_from_archive_file_to_path`, `atomic_swap_file_from_path`, `ALLOWED_UPDATE_HOSTS` |
| `crates/broomie-core/src/update_sig.rs` (272 LOC) | Fail-closed release Minisign verification | `DEFAULT_RELEASE_MINISIGN_PUBKEY`, `compiled_release_minisign_pubkey_str` (`option_env!`), `verify_sha256sums_minisig`, `select_minisig_url` (strict `<checksum>.minisig` exact pairing) |
| `crates/broomie-core/src/update_install.rs` (3,879 LOC) | Install-target detection, planning, streaming download, 3-OS install, stale cleanup | `UpdateMethod`, `UpdateInstallTarget`, `detect_update_install_target_with_full_probe`, `plan_update_install`, `UpdateStage`/`UpdateProgress`, `run_self_update_with_options`, `swap_app_bundle_with_privileged_fallback`, `install_macos_dmg_with_options`, `cleanup_stale_update_artifacts` |
| `crates/broomie-core/src/update_handoff.rs` (966 LOC) | Pure-Rust trampoline & crash-rollback watchdog | `HandoffState` (`PendingSwap`→`AppliedUnverified`→`Confirmed`/`RolledBack`), `UpdateHandoffManifest` (`0o600`), `stage_and_verify_update`, `spawn_staged_update_trampoline`, `run_staged_update_trampoline_with_options`, `wait_and_stop_parent_pid`, `monitor_post_launch_watchdog`, `confirm_post_update_boot` |
| `crates/broomie-core/src/macos_signing.rs` (1,834 LOC) | macOS signature inspection & TCC-preserving signing | `MacosSigningKind`, `UpdateSigningOutcome`, `UpdateSigningPlan`, `plan_update_signing_action`, anti-downgrade guard, `sign_app_bundle_inside_out`, `clear_macos_quarantine`, `refresh_launch_services` |
| `crates/broomie-core/src/engine/tools_optimize/updates.rs` (444 LOC) | Async backend orchestration | `cmd_check_update`, `cmd_apply_update`, `spawn_blocking` isolation, `UpdateProgress` streaming |
| `crates/broomie-gui/src/main.rs` | Startup mode dispatch & single-instance retry | `StartupDispatch::{Normal, PostUpdateHandoff, StagedUpdateTrampoline}`, `--apply-staged-update --manifest <PATH>`, `--post-update-handoff`, 3s/5s lock retry backoff |
| `crates/broomie-gui/src/views/update.rs` (837 LOC) | Dedicated Update view | Hero card, Stable/Beta `SegmentedControl`, version comparison tiles, external-pkg banner, active-work warning, live `Progress` + Cancel, `Restart Now`, Markdown release notes, 12h cooldown card, `auto_check_updates` switch |
| `crates/broomie-gui/src/components/modals.rs` | Queued "New Version Available" & Confirm modals | Release notes preview, Skip Version / Remind Later / Download & Restart, active-work Force Update confirmation |
| `crates/broomie-gui/src/app/dispatch/system.rs` & `app/mod.rs` | Trampoline relaunch & boot confirmation | `quitting_for_update` tray bypass, 1.5s exit watchdog, `apply_post_update_boot_outcome`, `update_rollback_ack.txt`, startup `cleanup_stale_update_artifacts` |
| `crates/broomie-core/tests/m2_update_and_uninstall_e2e.rs` & `m3_updater_trampoline_e2e.rs` | End-to-end tests | Loopback HTTP download/hash/swap, missing/tampered Minisign fail-closed, disallowed redirect host rejection, compiled mock binary trampoline swap + crash rollback E2E |
| `.github/workflows/release.yml` & `docs/release-signing.md` | Release signing & publishing pipeline | Fail-closed `SIGNING_POLICY`, `sha256.sum` + `.minisig` + `.minisign.pub`, `minisign -V` gate, inside-out macOS signing & notarization, two-phase Windows Authenticode, AppImage/MSI/DMG/deb/rpm/SBOM/SLSA |

---

## 1. Install-Method & Package-Manager Detection Matrix

Broomie resolves `std::env::current_exe()` through `std::fs::canonicalize()` (so symlinked launchers in `/usr/local/bin` or Homebrew `/opt/homebrew/bin` reveal their true backing location) and runs a deterministic, probe-injectable decision tree (`detect_update_install_target_with_full_probe`).

### Detection Order & Exact Update Behavior

| Priority | OS | Detection Heuristic | `UpdateInstallTarget` / `UpdateMethod` | Update Behavior |
| :---: | :--- | :--- | :--- | :--- |
| 1 | macOS / Linux | Canonical path contains `/Cellar/<formula>/` (validated formula name, no leading `-`/`.`) | `Homebrew { formula, relaunch_exe: <prefix>/opt/<formula>/bin/<exe> }` (`Homebrew`) | **In-app guided/exec:** runs `brew upgrade --formula <formula>` directly (explicit argv, no shell, 15m timeout) or marks external if Cask |
| 2 | macOS | Enclosing `*.app` contains `/apptranslocation/` | `ExternalPackageManager` (`macOS App Translocation`) | **In-app disabled:** guides user to drag `Clustivo.app` into `/Applications` (and clear quarantine if needed) |
| 3 | macOS | Enclosing `*.app` starts with `/Volumes/` AND `statfs().f_flags & MNT_RDONLY != 0` (fallback: `!is_dir_writable(parent)`) | `ExternalPackageManager` (`mounted disk image`) | **In-app disabled:** guides user to drag `Clustivo.app` into `/Applications` before updating |
| 4 | macOS | Enclosing `*.app` inside `/Caskroom/<cask>/` OR `/Applications/Clustivo.app` while `/opt/homebrew/Caskroom/clustivo` or `/usr/local/Caskroom/clustivo` has a non-hidden version dir | `ExternalPackageManager` (`Homebrew Cask`) | **In-app disabled:** displays copyable `brew upgrade --cask clustivo` + Open Release Page |
| 5 | macOS | Any other enclosing `*.app` ancestor directory | `MacAppBundle { bundle, exe_name }` (`MacAppBundle`) | **In-app self-update:** download verified `.dmg` → `hdiutil attach -readonly` → validate `CFBundleIdentifier` → `ditto` stage → signing check → atomic bundle swap (with `osascript` fallback on `EPERM`) → relaunch |
| 6 | Linux | `$FLATPAK_ID` set OR `/.flatpak-info` exists OR path starts with `/app/bin/` | `ExternalPackageManager` (`Flatpak`) | **In-app disabled:** copyable `flatpak update dev.clustivo.app` |
| 7 | Linux | `$SNAP` non-empty OR path starts with `/snap/` | `ExternalPackageManager` (`Snap`) | **In-app disabled:** copyable `snap refresh clustivo` |
| 8 | Linux | Canonical path starts with `/nix/store/` | `ExternalPackageManager` (`Nix`) | **In-app disabled:** guides `nix profile upgrade` / NixOS config update |
| 9 | Linux | `$APPIMAGE` env var non-empty AND starts with `/` (relative paths rejected fail-safe!) | `LinuxAppImage { appimage }` (`LinuxAppImage`) | **In-app self-update:** download verified `.AppImage` → check `\x7FELF` magic → atomic swap over `$APPIMAGE` with `.old` backup → trampoline relaunch |
| 10 | Windows | Path contains `/scoop/apps/<pkg>/` (case-insensitive, `\` normalized to `/`) | `ExternalPackageManager` (`Scoop`) | **In-app disabled:** copyable `scoop update clustivo` |
| 11 | Windows | Path under `/Program Files/` or `/Program Files (x86)/` (stripping `\\?\` UNC prefix) or matching `%ProgramFiles%` / `%ProgramFiles(x86)%` / `%ProgramW6432%` | `WindowsInstaller { exe }` (`WindowsInstaller`) | **In-app self-update:** download verified `.msi` → verify OLE magic `D0 CF 11 E0 A1 B1 1A E1` → persist to `<cache_dir>/updates/` → pure-Rust trampoline runs `msiexec.exe /i <msi> /passive /norestart` after app exits → relaunch |
| 12 | All OS | Path contains `/.cargo/bin/` | `ExternalPackageManager` (`cargo`) | **In-app disabled:** copyable `cargo install --git ...` |
| 13 | Linux | Subprocess ownership probes (2s timeout each, checking both canonical & original exe path): `pacman -Qo` (+ `pacman -Qm` foreign check → `paru`/`yay -Syu <pkg>` vs `sudo pacman -Syu <pkg>`), `dpkg-query -S` / `dpkg -S` (`sudo apt update && sudo apt install --only-upgrade <pkg>`), `rpm -qf --queryformat '%{NAME}\n'` (`sudo dnf upgrade` / `zypper update`) | `ExternalPackageManager` (`AUR (pacman)` / `pacman` / `apt / dpkg` / `dnf / rpm`) | **In-app disabled:** copyable distro-specific upgrade command + Open Release Page |
| 14 | Linux | Path under `/usr/bin/`, `/usr/sbin/`, `/bin/`, `/sbin/` (fallback even if package DB probe fails!) | `ExternalPackageManager` (`system package`) | **In-app disabled:** never attempts root-owned `BinarySwap` over `/usr/bin/*` |
| 15 | All OS | Everything else (e.g. `~/.local/bin/clustivo`, portable unzipped dir on Windows `%LocalAppData%\Programs\clustivo\clustivo.exe`, standalone macOS CLI/GUI binary) | `StandaloneBinary { exe }` (`BinarySwap`) | **In-app self-update:** download verified `.tar.xz` / `.zip` → stream-extract binary in pure Rust → atomic swap with `.old` backup → trampoline relaunch |

### Crucial Note for Windows WinGet Installs
On Windows, WinGet installs Clustivo via the `.msi` package into `Program Files\clustivo\...`, which hits row 11 (`WindowsInstaller`). Because MSI upgrades share the same WiX `UpgradeCode`, running the signed `.msi` in-app upgrades cleanly in place and updates Windows Add/Remove Programs metadata — and `winget upgrade` also stays consistent! If Clustivo ever detects a Microsoft Store / MSIX (`WindowsApps`) path in the future, add `WindowsApps` as an `ExternalPackageManager` (`Microsoft Store / WinGet`, `winget upgrade EraOss.Clustivo`) right after Scoop.

---

## 2. Release Discovery, SemVer/Channels, Caching, ETag & Hardened Transport

### 2.1 GitHub Releases API & Channel Selection
- **Endpoints:**
  - `UpdateChannel::Stable` (default): `GET https://api.github.com/repos/{owner}/{repo}/releases/latest` (rejects `draft: true` and `prerelease: true`).
  - `UpdateChannel::Beta`: `GET https://api.github.com/repos/{owner}/{repo}/releases?per_page=10` (filters out `draft: true`, parses every non-draft entry, selects the strictly highest SemVer version across both stable and prerelease builds).
- **Required Headers:**
  - `Accept: application/vnd.github+json`
  - `X-GitHub-Api-Version: 2022-11-28`
  - `User-Agent: clustivo/<version>` (GitHub API rejects empty User-Agent)
  - `If-None-Match: <saved_etag>` when a prior cached entry exists, else `Cache-Control: no-cache` (prevents stale CDN edge responses on manual refresh!).
- **Repo Slug Validation:** Strictly requires `owner/repo` with ASCII alphanumerics + `-_.`, rejecting `..`, extra `/`, whitespace, or control chars.

### 2.2 Exact SemVer 2.0.0 Comparison
Broomie implements a zero-dependency SemVer comparator (`is_newer_version`):
- Strips leading `v`/`V`, outer whitespace, and `+build` metadata.
- Parses `(major, minor, patch)` strictly as 3 `u64` segments (rejects `1.2` or `1.2.3.4`).
- Implements **SemVer 2.0.0 §11.4.3** prerelease precedence:
  - Stable (`None`) > any prerelease (`Some`).
  - Dot-separated identifiers compared left-to-right: numeric-vs-numeric by integer value (`beta.2 < beta.10`), **numeric < alphanumeric** (`1.0.0-1 < 1.0.0-alpha`), shorter identifier list < longer (`1.0.0-alpha < 1.0.0-alpha.1`).

### 2.3 12-Hour Persistent Cache, Conditional `ETag` & Zero-Telemetry Opt-Out
- **Cache File:** `<state_dir>/update_check_cache.json`, written atomically (`tempfile::NamedTempFile::new_in` + `sync_all()` + `persist()`).
- **Cache Key:** `"{package}:{repo}"` for `Stable`, `"{package}:{repo}:beta"` for `Beta`.
- **TTL:** `UPDATE_CHECK_INTERVAL_SECS = 12 * 60 * 60` (max 2 automatic checks/day).
- **Version-Change Invalidation:** If `strip_v_prefix(entry.current_version) != strip_v_prefix(running_version)` (user just upgraded!), cache entry is ignored immediately.
- **Conditional `304 Not Modified`:** When TTL expires (or user clicks manual "Check for Updates"), Clustivo sends `If-None-Match: <prior_etag>` (sanitized to strip control chars). On `304`, GitHub charges **zero API rate-limit quota**, and Clustivo reuses the cached release metadata, recomputes `update_available` against the live running version, and refreshes `checked_at` + `next_check_at = now + 12h`.
- **Rate-Limit UX (`403` / `429`):** Parses `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` from the final HTTP response headers and formats a human-friendly error (`"GitHub release check rate-limited; try again in 14 min"`).
- **Offline / Air-Gapped Handling (Hard-Won Fix from Broomie v1.2.2 `#8`):**
  - DNS failures (`DnsResolutionFailed`) and network-down I/O errors (`NetworkDown`, `NetworkUnreachable`, `HostUnreachable`) map to a dedicated **`AppError::UpdateCheckUnavailable`** variant (logged at `debug!`, not `warn!`).
  - Crucially, the GUI records `last_auto_update_check = Some(Instant::now())` **when the attempt starts** (including failed offline attempts) so air-gapped machines do **not** retry-loop on every wake tick, and never overwrite `update_check` with a fake "Up to date" result!
- **Opt-Outs (Zero-Telemetry Guarantee):**
  1. `CLUSTIVO_NO_UPDATE_CHECK=1|true|yes` disables non-forced checks completely.
  2. `AppConfig.auto_check_updates` toggle (`true` by default for online convenience, or toggleable off in Settings/Update view — zero network calls at startup when `false` or when `CLUSTIVO_NO_UPDATE_CHECK` is set!).
  3. Manual user-triggered "Check for Updates" passes `force: true` to bypass the 12h cache TTL while still sending `If-None-Match` if an ETag exists.

### 2.4 Hardened Pure-Rust HTTP/TLS Client (`clustivo-platform/src/http.rs`)
Broomie replaced all `curl` invocations with `broomie_platform::http` built on `ureq` (`rustls` + `aws-lc-rs` + `RootCerts::PlatformVerifier` via `rustls-platform-verifier`):
- **Corporate CA Support:** `RootCerts::PlatformVerifier` automatically trusts macOS Keychain, Windows Certificate Store, and Linux system/enterprise MITM root CAs (`SSL_CERT_FILE`/`SSL_CERT_DIR`) — matching Clustivo's existing `F-01.8` corporate TLS posture!
- **Proxy Handling:** Broomie's `http.rs` disables ambient `HTTP_PROXY`/`HTTPS_PROXY` inheritance by default to prevent accidental proxy hijacking. **Clustivo enhancement:** Clustivo already manages explicit `AppConfig.network_profiles` (HTTP/HTTPS/SOCKS5 proxy + `NO_PROXY` + keychain credentials), so Clustivo's updater should default to direct public HTTPS (zero ambient hijack) while optionally accepting an explicitly selected `NetworkProfile` for corporate air-gapped-except-proxy enterprises!
- **DNS-Rebinding-Proof SSRF Protection (`SsrfSafeResolver`):** Implements `ureq::unversioned::resolver::Resolver` to inspect every resolved IP address *before* handing the exact `ResolvedSocketAddrs` to `DefaultConnector`, blocking:
  - Loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), ULA (`fc00::/7`),
  - Link-local & cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`),
  - Unspecified, broadcast, multicast, documentation (`TEST-NET`), and IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1` normalized via `to_ipv4_mapped()`).
- **Strict Redirect Host Pinning (`ALLOWED_UPDATE_HOSTS`):** Re-validates the destination hostname on every HTTP redirect hop (`max_redirects = 5`, `https_only = true`, strips `Authorization` headers across redirects) against:
  ```rust
  pub const ALLOWED_UPDATE_HOSTS: &[&str] = &[
      "api.github.com",
      "github.com",
      "objects.githubusercontent.com",
      "release-assets.githubusercontent.com",
      "codeload.github.com",
  ];
  ```
- **Cooperative Cancellation (`CancelWatcher`):** A single shared lazily-spawned background watcher thread polls active `CancellationToken`s every 25 ms and invokes `agent.shutdown()` to abort blocked sockets cleanly without leaking threads per request.
- **Strict Memory & Time Bounds:**
  - API JSON: `connect_timeout = 10s`, `timeout = 15s`, `max_response_bytes = 4 MiB`.
  - Checksum doc: `timeout = 30s`, `max_response_bytes = 1 MiB`.
  - Minisig doc: `timeout = 30s`, `max_response_bytes = 64 KiB`.
  - Binary/bundle download: `timeout = 1800s` (30m), `max_response_bytes = 512 MiB`, streamed in 16–64 KiB chunks directly to disk through `HashingProgressWriter` (never buffers whole `.dmg`/`.AppImage`/`.msi` in RAM!).

### 2.5 Release Notes Cleaning
Before rendering Markdown release notes in the UI, `strip_release_install_boilerplate()` strips the trailing CI-appended installation/verification footer (matching `## Installation, License & Supply-Chain Verification Notes` / `## Desktop GUI Installation` and any preceding `---`/`***`/`___` horizontal rule) and truncates cleanly at a newline boundary up to `4,096` chars so Markdown links/fences are never broken mid-token.

---

## 3. Fail-Closed Security & Integrity Verification Pipeline

Nothing outside `<cache_dir>/updates` is ever touched until **every** gate below passes in order:

```mermaid
flowchart LR
    A["1. Plan Asset & URLs\n(HTTPS + ALLOWED_UPDATE_HOSTS\n+ safe filename)"] --> B["2. Fetch Checksum Manifest\n+ Exact Matching .minisig"]
    B --> C["3. Verify Ed25519 Minisign\n(verify_strict + BLAKE2b-512\n+ trusted comment global sig)"]
    C --> D["4. Stream Download to\nPrivate Tempdir + SHA-256"]
    D --> E["5. Verify Size + Constant-Time\nSHA-256 Match"]
    E --> F["6. Format/Magic Validation\n(zip-slip/symlink/bomb-safe\nELF / MSI / CFBundleIdentifier)"]
    F --> G["7. Pre-Quit --version\nSmoke Probe + Atomic Swap\n& Trampoline Relaunch"]
```

### 3.1 Pure-Rust Ed25519 / Minisign Verification (`crypto_sign.rs` + `update_sig.rs`)
- **Compiled-in Public Key:**
  ```rust
  pub const DEFAULT_RELEASE_MINISIGN_PUBKEY: &str = concat!("RW...", "...");
  pub const fn compiled_release_minisign_pubkey_str() -> &'static str {
      match option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY") {
          Some(raw) if !raw.trim_ascii().is_empty() => raw.trim_ascii(),
          _ => DEFAULT_RELEASE_MINISIGN_PUBKEY,
      }
  }
  ```
  *(Splitting the base64 literal with `concat!` prevents camelCase typo checkers like `typos-cli` from flagging random base64 substrings!)*
- **Cryptographic Rigor:**
  - Uses `ed25519_dalek::VerifyingKey::verify_strict()` to reject malleable and small-subgroup signatures.
  - Supports both legacy pure Ed25519 (`b"Ed"`) and modern BLAKE2b-512 prehashed (`b"ED"`, default in `minisign` CLI) formats.
  - Validates 8-byte `key_id` equality, primary payload signature, **AND** the `trusted comment` global signature (`signature || trusted_comment_bytes`) rejecting NUL bytes or malformed 4-line `.minisig` documents.
  - Pure-Rust RFC 7693 BLAKE2b-512 (~90 LOC) and strict canonical RFC 4648 base64 decoder (rejects non-canonical trailing padding bits) keep dependencies minimal.
- **Strict Checksum-to-Signature Pairing (Hard-Won Fix from Broomie v1.2.3 `#9`):**
  - `select_checksum_url()` runs a two-pass search: first requiring `has_matching_minisig_asset(assets, checksum_name)` (so it picks signed `SHA256SUMS` + `SHA256SUMS.minisig` over an unsigned per-asset `<asset>.dmg.sha256`!), falling back to unsigned only for display/check purposes.
  - `select_minisig_url()` strips `?query` / `#fragment`, extracts the exact basename of `sha256_url`, and returns **only** `<exact_checksum_filename>.minisig`. It **never** pairs `SHA256SUMS.minisig` with `<asset>.sha256`!
  - `run_self_update_with_options()` fails closed immediately if `minisig_url` is `None` or verification fails.
  - **Bootstrap Policy Consideration for Clustivo `v0.1.0`:** Because Clustivo's `release.yml` currently defaults `CLUSTIVO_SIGNING_POLICY=optional`, generate and commit Clustivo's production Minisign public key (`DEFAULT_RELEASE_MINISIGN_PUBKEY`) + configure `secrets.MINISIGN_SECRET_KEY` **before** tagging `v0.1.0` so `v0.1.0` ships fail-closed on Day 1 without requiring a key-rotation bridge!

### 3.2 Streaming Download, Size & Checksum Verification
- Parses all standard checksum formats (`parse_sha256_checksum`):
  - GNU/coreutils: `<64-hex>  <filename>` and `<64-hex> *dist/<filename>` (basename-matched),
  - BSD `shasum`: `SHA256 (<filename>) = <64-hex>`,
  - Bare single-line `<64-hex>` per-asset `.sha256` files.
- Streams bytes directly to a `create_new(true)` file inside `tempfile::Builder::new().prefix("clustivo-update-").tempdir_in(staging_root)` while hashing incrementally (`Sha256Hasher`), calling `file.sync_all()`, enforcing `MAX_SELF_UPDATE_DOWNLOAD_BYTES` (512 MiB), verifying exact byte count against `ReleaseAsset.size` when published, and comparing digests with constant-time XOR loop (`sha256_hex_matches`). Any failure immediately deletes the partial file.

### 3.3 Safe Pure-Rust Archive Extraction & Payload Validation
- **Supported formats:** `.tar.xz`/`.txz` (`tar` + `lzma_rust2::XzReader`), `.tar.gz`/`.tgz` (`tar` + `flate2::read::MultiGzDecoder`), `.tar`, `.zip` (`zip::ZipArchive`).
- **Streaming to disk (`extract_binary_from_archive_file_to_path`):** Streams directly from the on-disk archive file to `dest_path` bounded by `MAX_UPDATE_ARCHIVE_BYTES` (256 MiB) using `.take(max_bytes + 1)` — **zero full-archive RAM buffering** and zip-bomb safe (checks `archive.into_inner().limit() == 0`).
- **Path-Traversal / Zip-Slip Rejection (`has_unsafe_archive_path`):** Rejects every entry in the entire archive (not just the target binary!) if any path has:
  - Control characters (`\0`, `\n`, etc.),
  - Leading `/`, `\`, or `-` (option-injection defense),
  - Windows drive prefix (`C:...`),
  - Any `..` path segment or `Component::ParentDir | RootDir | Prefix`,
  - **Any symlink or hardlink entry** (`entry_type.is_symlink() || entry_type.is_hard_link()`, `zip_file.is_symlink()`).
- **Format Magic Checks:**
  - Linux AppImage: must start with `\x7FELF`.
  - Windows MSI: must start with OLE Compound File magic `[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]`.
  - macOS `.app`: real non-symlink directory, regular non-empty `Contents/MacOS/clustivo`, readable `Contents/Info.plist` (XML or binary `bplist00`) with exact `CFBundleIdentifier == "dev.clustivo.app"`.

### 3.4 Atomic Swap & Backup Mechanics (`atomic_swap_with_writer`)
- Rejects replacing symlinks or non-regular files (`symlink_metadata`).
- Stages new binary into a randomized `tempfile::NamedTempFile::new_in(parent)` (guaranteeing **same filesystem** so `rename` is atomic and never hits `EXDEV`), calls `sync_all()`, clamps Unix permissions to `(orig_mode & 0o755) | 0o755`.
- **Unix:** Creates `<exe>.old` via `hard_link` (fallback `copy`), then performs atomic `rename(staged, current_exe)`. If rename fails, cleans up `.old` and returns error leaving `current_exe` untouched.
- **Windows:** Exploits NTFS's ability to **rename a running executable**: `rename(current_exe, current_exe.old)`, then `rename(staged, current_exe)`. If the second rename fails, immediately rolls back `rename(backup, current_exe)`.

---

## 4. Cross-Platform Apply, Pure-Rust Trampoline & Crash-Rollback Watchdog

### 4.1 Why Broomie Replaced Shell/PowerShell Scripts with a Pure-Rust Trampoline
Early versions of Broomie spawned `/bin/sh -c` on Unix and temporary `broomie-relaunch-*.ps1` scripts on Windows to wait for exit and relaunch. Those caused antivirus false positives on Windows, shell-escaping surface area, console window flashes, orphaned `.ps1` files, and no crash rollback if the new binary failed to boot.

Broomie M3 replaced all of them with **`update_handoff.rs`** — a pure-Rust self-updating trampoline built directly into the application binary:

```mermaid
stateDiagram-v2
    [*] --> PendingSwap: stage_and_verify_update()\n(--version smoke probe + atomic 0o600 manifest)
    PendingSwap --> AppliedUnverified: Trampoline waits parent_pid,\nswaps binary / runs MSI, writes manifest
    AppliedUnverified --> Confirmed: New binary boots cleanly,\nconfirm_post_update_boot() removes .old
    AppliedUnverified --> RolledBack: Crash watchdog (3s) sees non-zero exit,\nrestores .old backup automatically
```

### 4.2 Exact Trampoline Lifecycle
1. **Pre-Quit Smoke Probe (`stage_and_verify_update`):** Before quitting the current running version, executes `<staged_binary> --version` with `Stdio::null()/piped()` and a `5s` timeout, verifying exit `0` and non-empty stdout. Rejects corrupt/wrong-arch/missing-shared-lib binaries **before** touching the live install!
2. **Atomic Manifest (`<state_dir>/update_handoff.json`):** Written via `tempfile` + `sync_all()` + `persist()`, clamped to `0o600` (`0o700` parent dir) on Unix, refusing symlink paths. Stores `schema_version`, `state`, `parent_pid`, `previous_version`, `target_version`, `sha256_verified`, `method`, `staged_binary`, `target_binary`, `backup_binary`, `relaunch_target`, `relaunch_args: ["--post-update-handoff"]`, `pending_msi`, `macos_app_bundle`, `already_swapped`, `failure_reason`.
3. **Detached Trampoline Spawn (`spawn_staged_update_trampoline`):**
   - Spawns `<trampoline_bin> --apply-staged-update --manifest <manifest_path>` with `Stdio::null()`.
   - **Unix:** `CommandExt::process_group(0)`.
   - **Windows:** `CommandExt::creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)` (`0x0000_0008 | 0x0000_0200 | 0x0800_0000`) — zero console flash!
4. **Deterministic GUI Quit Choreography (`restart_after_update`):**
   - Cancels all active tasks (`TaskSlot`), clears secrets/password buffers, closes modals & tray overlays, drops the system tray handle.
   - Sets **`quitting_for_update = true`** so `on_close_request` does **not** intercept quit to hide-to-tray!
   - Requests `tx.quit()` AND spawns a `1,500 ms` failsafe exit watchdog (`std::process::exit(0)`) so a stuck GPU/event-loop teardown never stalls the trampoline.
5. **Parent Exit Synchronization (`wait_and_stop_parent_pid`, 10s budget):**
   - **Unix:** Polls `kill(pid, None)` every 25 ms until `ESRCH`; at 5s sends `SIGTERM`; at 10s sends `SIGKILL`.
   - **Windows:** `OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid)` → `WaitForSingleObject(handle, 10_000)` → `TerminateProcess(handle, 1)` on timeout → `CloseHandle`.
6. **OS-Specific Apply & Relaunch:**
   - **Standalone Binary / Linux AppImage:** Swaps atomically with `.old` backup (or already swapped in-process on Unix/Windows rename-while-running) and launches `<relaunch_target> --post-update-handoff`.
   - **Windows MSI:** Runs `msiexec.exe /i <msi> /passive /norestart` (accepting exit codes `0` and `3010` reboot-recommended), then launches `<relaunch_target> --post-update-handoff`.
   - **macOS `.app` Bundle:**
     - Mounts verified `.dmg` with `hdiutil attach -nobrowse -readonly -noautoopen -mountrandom <tmp> -plist <dmg>` (guarded by RAII `DmgMount::drop` running `hdiutil detach -quiet` then `-force`).
     - Parses mount point from binary/XML plist (`parse_hdiutil_mount_point_bytes`).
     - Validates `Clustivo.app` (`Contents/MacOS/clustivo` regular non-empty file, `CFBundleIdentifier == "dev.clustivo.app"`).
     - Copies bundle with `/usr/bin/ditto` into user-owned staging dir before signing checks (so user `login.keychain-db` is accessible even if `/Applications` requires admin elevation!).
     - Runs macOS signing plan (`plan_update_signing_action`):
       - **Anti-Downgrade Guard:** Refuses to overwrite an `AppleDeveloperId`-signed install with an ad-hoc or self-signed build!
       - **Local Persistent Signing:** If user stabilized an ad-hoc install with a local `login.keychain-db` certificate (`CA:FALSE`, `codeSigning` EKU only, never `-A`), re-signs inside-out with the matching SHA-1 identity so macOS Keychain/TCC permissions survive updates without re-prompting.
     - Swaps atomically (`ditto` sibling `.Clustivo.app.update-<id>` → `rename` current to `.Clustivo.app.old-<id>` → `rename` staged to `Clustivo.app`, rolling back on failure).
     - **App Management TCC Fallback (`swap_app_bundle_with_privileged_fallback`):** Even if `/Applications` looks writable, macOS Sequoia/Sonoma App Management TCC can return `EPERM` (`Operation not permitted`) on rename; catches `PermissionDenied` and falls back to `/usr/bin/osascript` passing paths strictly through `on run argv` + `quoted form of (item N of argv)` (zero shell interpolation!).
     - Clears quarantine (`xattr -dr com.apple.quarantine`), refreshes LaunchServices (`lsregister`), verifies `codesign --verify --deep --strict --verbose=2`, and relaunches via `/usr/bin/open -n /Applications/Clustivo.app --args --post-update-handoff`.
7. **3-Second Crash-Rollback Watchdog (`monitor_post_launch_watchdog`):**
   - Polls `child.try_wait()` for `3s`. If the relaunched binary exits with non-zero status within 3 seconds, immediately calls `rollback_from_old_backups(&manifest)` (restoring `.old` → target atomically) and persists `HandoffState::RolledBack` + `failure_reason`.
8. **Healthy Boot Confirmation & Single-Instance Handoff:**
   - The new binary receives `--post-update-handoff`, widening its single-instance lock retry budget from `3s` to `5s` (exponential/step backoff 50 ms → 250 ms) so the exiting process finishes releasing the lock cleanly.
   - On healthy GUI startup, `apply_post_update_boot_outcome()` reads `update_handoff.json`:
     - If `AppliedUnverified`: transitions atomically to `Confirmed`, best-effort removes `.old` backups, and displays a success toast `"Updated to vX.Y.Z — What's New"`.
     - If `RolledBack`: checks `state_dir/update_rollback_ack.txt` (keyed by `manifest.updated_at_ms` so the alert shows **once**, not on every future restart!) and shows a persistent warning banner + toast explaining the automatic rollback and failure reason.
   - Startup housekeeping (`cleanup_stale_update_artifacts`) prunes leftover `<exe>.old`, stale `.Clustivo.app.old-*` / `.update-*` (>1h), staging dirs (>24h), and superseded `.msi` files (`!is_newer_version(current, msi_ver)`).

---

## 5. GUI UX, Settings & K8s-Aware Safety Guardrails

Broomie's refined desktop UX (post-v1.3.0 split of dedicated `Update` view + `About` + Settings) maps cleanly into Clustivo's Rune + `rune-kit` shell:

### 5.1 Surfaces
1. **Non-Intrusive Top Update Banner / Queued Popup:**
   - When an automatic 12h check discovers a newer non-skipped version (and the user is not currently on the Update screen or applying an update):
     - If no other modal is open, surfaces a non-blocking **Update Available Banner** (in toolbar/workspace top strip) or optional queued **"New Version Available"** modal (`update_modal_pending = true` defers until existing dialogs/confirmations close).
     - Displays current → latest version, detected install method & asset size, Stable/Beta channel toggle, compact Markdown release notes preview, and buttons: **Download & Restart** (or **Copy Upgrade Command** / **Open Release Page** for external package managers), **Remind Me Later** (dismisses for current session via `dismissed_update_version`), and **Skip This Version** (persists `config.skipped_update_version`).
2. **Dedicated Update Card / Section (in Settings → Updates & About, or Command Palette `Check for Updates`):**
   - **Hero Card:** Status pill (`Checking...`, `Update available: vX.Y.Z`, `Up to date`, `Offline / Check unavailable`), Stable | Beta `SegmentedControl`, `Current Version` & `Latest Version` metric tiles (with build fingerprint / git SHA).
   - **Action Row:**
     - `Check for Updates` (forces live check with `If-None-Match` ETag).
     - When update available & in-app supported: `Download & Restart` (primary), `Download & Install` (apply without immediate restart), `Skip This Version`.
     - When externally managed (Homebrew Cask, Flatpak, Snap, AUR, apt, rpm, Scoop, Nix, Cargo, Translocated/DMG): **disables in-app install buttons**, renders an info callout banner with the exact copyable command box (`brew upgrade --cask clustivo`, `flatpak update dev.clustivo.app`, etc.) and `Open Release Page`.
   - **Live Progress Card:** Shown during `Checking` → `Downloading` → `Verifying` → `Installing` → `Finalizing`. Displays stage pill, overall percentage, `downloaded / total` localized bytes, `rune_kit::Progress` bar, and **`Cancel`** button (enabled during `Checking` and `Downloading`, disabled once atomic `Installing`/`Finalizing` begins so users cannot corrupt a swap!).
   - **Applied / Restart Card:** Shows `vOld → vNew`, verified SHA-256 digest, install method, macOS signing/TCC outcome callout if applicable, and primary **`Restart Now`** (or **`Install & Restart`** for Windows MSI) button.
   - **Release Notes Card:** Safe CommonMark/GFM rendered via `rune_kit::Markdown` (already enabled in `clustivo-gui`!).
   - **Preferences & Verification Metadata:**
     - Instant-save `Switch` for `auto_check_updates` ("Automatically check for updates every 12 hours").
     - If `skipped_update_version` is set, displays `Skipped Version: vX.Y.Z` with a **`Clear`** button.
     - Cache badge (`Cached` vs `Fresh`), `Last checked`, `Next automatic check in Xh Ym`, install method label, verification note (`Minisign Ed25519 + SHA-256`), resolved asset filename & checksum manifest URL.
3. **Clustivo-Specific K8s Active-Work Guardrail (Adapting Broomie's Background-Work Guard):**
   - Broomie warns users before applying/restarting if a destructive clean, recovery, or daemon job is running (`active_background_work_for_update()`).
   - In **Clustivo**, before restarting into the update trampoline, check for **active K8s operational sessions**:
     - Running interactive `PodExec` / `NodeDebugShell` / `LocalContextShell` terminal tabs,
     - Active `PortForward` tunnels (restarting drops `127.0.0.1:<port>` listeners!),
     - In-flight mutating operations (`ApplyYaml`, `DeleteResource`, `Drain`, `HelmUpgrade`) or unsaved YAML editor buffers.
   - If any are active, display a warning banner & confirmation modal listing them (e.g., *"2 active port-forwards and 1 Pod shell will disconnect on restart"*), allowing the user to either cancel, apply without restarting yet, or proceed with **Restart Now**.
4. **Cross-OS Narrow-Pane Wrapping Compliance (`AGENTS.md`):**
   - Every text node in the Update view/modal uses `.wrap().w_full().min_w(0.0)` or `.truncate().shrink().min_w(0.0)`, and button/pill rows use `.flex_wrap().shrink().min_w(0.0)` so `960×620` panes and macOS SF Pro / Windows Segoe UI metrics never clip or overlap.

---

## 6. Exact Crate Layering Blueprint for Clustivo's Strict 9-Crate DAG

Clustivo's strict 9-crate DAG (`AGENTS.md` / `docs/ARCHITECTURE.md`) maps cleanly onto Broomie's design with **zero boundary violations**:

```mermaid
flowchart TD
    T["Layer 0: clustivo-types\nupdate.rs (DTOs, UpdateChannel, UpdateMethod,\nUpdateStage, UpdateProgress, UpdateCheckResult,\nUpdateApplyResult, UpdateHandoffManifest)\n+ AppConfig fields + CoreCommand/CoreEvent variants"]
    P["Layer 0.5: clustivo-platform\ncrypto_sign.rs (Ed25519 + Minisign + BLAKE2b-512)\nhttp.rs (ureq + rustls-platform-verifier + SSRF + redirect allowlist)\nplist.rs (pure-Rust XML + bplist00 parser)\nupdate_os.rs (install-target probes, statfs, detached spawn, atomic swap)"]
    L1["Layer 1: clustivo-k8s / helm / analysis / terminal\n(UNTOUCHED — zero updater dependencies!)"]
    C["Layer 2: clustivo-core\nupdater/{mod,check,sig,install,handoff,macos_signing}.rs\nRealCoreBackend + MockCoreBackend wiring"]
    I["Layer 2.5: clustivo-i18n\nupdate.* EN + VI tables (100% parity)"]
    G["Layer 3: clustivo-gui\nmain.rs (--apply-staged-update, --post-update-handoff)\nTaskSlot::Update, views/update.rs, banner/modal, Settings card"]

    P --> T
    C --> P
    C --> T
    I --> T
    G --> C
    G --> I
    G --> P
    G --> T
```

### Layer-by-Layer Contract Specification

#### Layer 0: `crates/clustivo-types` (Zero `tokio`, `kube`, `rusqlite`, `rune`, I/O)
- **New `src/update.rs`** (exported from `lib.rs`):
  - `pub const DEFAULT_UPDATE_REPO: &str = "era-oss/clustivo";` *(must match final canonical GitHub repo slug — see Section 7!)*
  - `pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 12 * 60 * 60;`
  - `pub const CLUSTIVO_NO_UPDATE_CHECK_ENV: &str = "CLUSTIVO_NO_UPDATE_CHECK";`
  - `UpdateChannel` (`Stable` | `Beta`), `UpdateMethod` (`BinarySwap` | `MacAppBundle` | `LinuxAppImage` | `WindowsInstaller` | `Homebrew` | `ExternalPackageManager`), `UpdateInstallTarget`, `UpdateStage` (`Checking` | `Downloading` | `Verifying` | `Installing` | `Finalizing` | `Completed`), `UpdateProgress` (with `download_fraction()` and `overall_fraction()`), `ReleaseAsset`, `UpdateCheckResult` (including `checked_at_epoch_ms`, `next_check_at_epoch_ms`, `from_cache`, `etag`, `assets`, `notes_excerpt`), `UpdateApplyResult`, `MacosSigningOutcome`, `HandoffState`, `UpdateHandoffManifest`.
- **`src/config.rs` (`AppConfig`)**:
  - `#[serde(default = "default_true")] pub auto_check_updates: bool`
  - `#[serde(default)] pub update_channel: UpdateChannel`
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub skipped_update_version: Option<String>`
- **`src/error.rs` (`ErrorKind`)**:
  - Add `ErrorKind::UpdateCheckUnavailable` (for offline/DNS unreachable checks so GUI suppresses warning toasts and records attempt timestamp).
- **`src/command.rs` (`CoreCommand` / `CoreEvent`)**:
  - `CoreCommand::CheckForUpdates { force: bool, channel: Option<UpdateChannel> }`
  - `CoreCommand::ApplyUpdate { force: bool, channel: Option<UpdateChannel> }`
  - `CoreEvent::UpdateCheckReady(Box<UpdateCheckResult>)`
  - `CoreEvent::UpdateProgress(UpdateProgress)`
  - `CoreEvent::UpdateApplied(Box<UpdateApplyResult>)`

#### Layer 0.5: `crates/clustivo-platform` (Zero `kube`, `rune`)
- **`src/crypto_sign.rs`**: Port Broomie's pure-Rust Ed25519 + Minisign (`Ed` + `ED` BLAKE2b-512 + `trusted comment` global signature) verification module using `ed25519-dalek` (`verify_strict`) + `zeroize`.
- **`src/http.rs`**: Port Broomie's pure-Rust hardened `ureq` + `rustls` (`aws-lc-rs`) + `RootCerts::PlatformVerifier` client with `SsrfPolicy`, `SsrfSafeResolver`, `is_redirect_host_allowed`, `CancelWatcher`, `execute`, and `stream_to_writer`. Add optional explicit `NetworkProfile` proxy binding (never ambient env proxy hijacking).
- **`src/plist.rs`**: Minimal pure-Rust XML + binary (`bplist00`) plist parser (needed for macOS `Info.plist` `CFBundleIdentifier` and `hdiutil attach -plist` mount point parsing without shelling out to `plutil`).
- **`src/update_os.rs`**:
  - `detect_update_install_target` + testable `detect_update_install_target_with_full_probe` covering all 14 install methods (using `clustivo_platform::process::command_no_window` for bounded 2s Linux `pacman`/`dpkg`/`rpm` probes, `statfs` `MNT_RDONLY` on macOS).
  - `atomic_swap_file_from_path` (same-FS `NamedTempFile`, `sync_all`, Unix `hard_link`+`rename`, Windows `rename`→`.old`+`rename` with rollback).
  - `configure_detached_process` (Unix `process_group(0)`, Windows `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW`).
  - `wait_and_stop_parent_pid` (Unix `kill`/`SIGTERM`/`SIGKILL`; Windows `OpenProcess` + `WaitForSingleObject` + `TerminateProcess`).
  - `cleanup_stale_update_artifacts` (`.old`, `.Clustivo.app.old-*`, `>24h` staging dirs, superseded `.msi`).

#### Layer 1: `clustivo-k8s`, `clustivo-helm`, `clustivo-analysis`, `clustivo-terminal`
- **Zero changes required.** Layer 1 remains strictly domain-isolated.

#### Layer 2: `crates/clustivo-core` (Zero `rune`, `clustivo-i18n`)
- **`src/updater/`**:
  - `mod.rs`: Re-exports & `DEFAULT_UPDATE_REPO` / `ALLOWED_UPDATE_HOSTS` / `CLUSTIVO_BUNDLE_ID = "dev.clustivo.app"`.
  - `check.rs`: SemVer 2.0.0 comparator, GitHub Releases JSON parser (`Stable` + `Beta`), `strip_release_install_boilerplate`, 12h atomic JSON cache in `StandardPaths.state_dir/update_check_cache.json`, conditional `If-None-Match` / `304`, rate-limit header parser, `CLUSTIVO_NO_UPDATE_CHECK` opt-out.
  - `sig.rs`: `DEFAULT_RELEASE_MINISIGN_PUBKEY`, `option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY")`, `verify_sha256sums_minisig`, strict `select_minisig_url` / `has_matching_minisig_asset`.
  - `install.rs`: `plan_update_install`, streaming FIPS 180-4 `Sha256Hasher`, `verify_download`, pure-Rust streaming archive extraction (`.tar.xz`, `.tar.gz`, `.tar`, `.zip` with zip-slip/symlink/hardlink/zip-bomb guards), ELF/MSI magic checks, macOS DMG mount/validate/ditto/swap/`osascript` fallback, Homebrew upgrade runner, `run_self_update_with_options`.
  - `handoff.rs`: `stage_and_verify_update` (with 5s `--version` smoke probe), `write_handoff_manifest_atomic` (`0o600`), `spawn_staged_update_trampoline`, `run_staged_update_trampoline_with_options` (3s crash-rollback watchdog), `confirm_post_update_boot`.
  - `macos_signing.rs`: `codesign` inspection, anti-downgrade guard, optional local persistent certificate re-signing for ad-hoc macOS installs, quarantine clear, `lsregister` refresh.
- **`src/real.rs`**: Handle `CoreCommand::CheckForUpdates` and `CoreCommand::ApplyUpdate` via `tokio::task::spawn_blocking`, streaming `CoreEvent::UpdateProgress` through `events.blocking_send`.
- **`src/mock.rs`**: Return deterministic mock `UpdateCheckResult` (e.g., `v0.1.0 → v0.2.0` with rich Markdown changelog) and simulated `UpdateProgress` stages so headless GUI layout/visual/state tests exercise every update state offline!

#### Layer 2.5: `crates/clustivo-i18n`
- Add `update.*` keys (both `EN` and `VI` with 100% key parity verified by existing CI test):
  - Status pills (`checking`, `available`, `up_to_date`, `not_checked`, `offline`),
  - Stages (`stage.checking`, `stage.downloading`, `stage.verifying`, `stage.installing`, `stage.finalizing`, `stage.completed`),
  - Methods (`method.binary_swap`, `method.mac_app_bundle`, `method.linux_appimage`, `method.windows_installer`, `method.homebrew`, `method.external_pkg_manager`),
  - Actions (`check_btn`, `download_and_restart_btn`, `apply_btn`, `cancel_btn`, `restart_now_btn`, `install_restart_btn`, `skip_version_btn`, `remind_later_btn`, `open_release_btn`, `copy_cmd_btn`),
  - Warnings (`active_sessions_warning`, `external_pkg_hint`, `rollback_alert_title`, `rollback_alert_body`, `updated_whats_new_toast`, `cooldown_notice`, `auto_check_updates`, `channel_stable`, `channel_beta`).

#### Layer 3: `crates/clustivo-gui`
- **`src/main.rs`**:
  - Classify startup argv **before** initializing `wgpu`/Rune windowing:
    - `--apply-staged-update --manifest <PATH>` → immediately runs `clustivo_core::updater::handoff::run_staged_update_trampoline(&manifest_path)` headless and exits `0` (or `1` on unrecoverable error) without opening a window!
    - `--post-update-handoff` → widens single-instance lock retry budget to `5s` (vs `3s` normal).
  - Run `confirm_post_update_boot(&paths.state_dir)` + `cleanup_stale_update_artifacts(&paths, current_exe)` on healthy startup.
- **`src/task_manager.rs`**: Add `TaskSlot::Update` (`SpawnPolicy::IgnoreIfRunning` for check/apply, cancellable during `Checking`/`Downloading`).
- **`src/state.rs`**: Add `update_check`, `update_checking`, `update_applying`, `update_progress`, `last_update_apply`, `update_install_target`, `last_auto_update_check`, `dismissed_update_version`, `update_banner_dismissed`, `update_available_modal`, `update_modal_pending`, `post_update_rollback_banner`, `quitting_for_update`. Wire `automatic_update_check(now)` via `WAKE_UPDATE_CHECK` keyed timer (zero busy polling; cancelled when minimized/hidden).
- **`src/views/update.rs`** + **`src/shell.rs`**: Render top non-intrusive update banner, Settings → Updates & About view, queued "New Version Available" modal, K8s active-sessions restart confirmation dialog, and Command Palette `Check for Updates` action.

#### Workspace Dependency Additions (`Cargo.toml`)
All pure-Rust, zero OpenSSL, zero C toolchains:
- `ed25519-dalek = { version = "2", default-features = false, features = ["std"] }` (in `clustivo-platform`)
- `ureq = { version = "3", default-features = false, features = ["rustls", "platform-verifier", "gzip"] }` (in `clustivo-platform`)
- `tar = "0.4"`, `lzma-rust2 = "0.15"`, `zip = { version = "4", default-features = false, features = ["deflate"] }` (in `clustivo-core`; `flate2` is already in workspace!)
- On Windows (`clustivo-platform`): `windows-sys` (`Win32_Foundation`, `Win32_System_Threading`) for `WaitForSingleObject` / `TerminateProcess`.
- On Unix (`clustivo-platform`): `nix` (`signal`, `fs`) or minimal `libc` for `kill` / macOS `statfs` (`MNT_RDONLY`).

---

## 7. `release.yml` & Packaging Alignment Audit (Day-1 Readiness for `v0.1.0`)

Auditing Clustivo's existing [`.github/workflows/release.yml`](file:///home/oo00spy00oo/Work/Sources/clustivo/.github/workflows/release.yml) and [`dist-workspace.toml`](file:///home/oo00spy00oo/Work/Sources/clustivo/dist-workspace.toml) against Broomie's production release pipeline reveals **8 concrete gaps** that must be aligned before tagging `v0.1.0` so `v0.1.0` can seamlessly self-update to `v0.2.0+`:

| # | Current Clustivo State | Gap / Risk for Auto-Updater | Required Fix Before `v0.1.0` |
| :---: | :--- | :--- | :--- |
| **1** | `Cargo.toml` sets `repository = "https://github.com/clustivo/clustivo"`, while `release.yml` line 848 cites `-R era-oss/clustivo` (and `license = "Apache-2.0"` vs `GPL-3.0-only` in `Info.plist`/`release.yml`). | `DEFAULT_UPDATE_REPO` would hit 404 on the wrong GitHub org if mismatched! | Standardize canonical GitHub repo slug (`era-oss/clustivo` vs `clustivo/clustivo`) across `Cargo.toml`, `release.yml`, and `DEFAULT_UPDATE_REPO`. |
| **2** | `release.yml` line 326 runs `dist build` **without** passing `CLUSTIVO_RELEASE_MINISIGN_PUBKEY: ${{ vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY }}` in `env:`. | Compiled binaries cannot pick up rotated/CI-injected Minisign public keys via `option_env!`. | Pass `CLUSTIVO_RELEASE_MINISIGN_PUBKEY: ${{ vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY }}` to `dist build` on every target, and have `build-global-artifacts` fall back to extracting `DEFAULT_RELEASE_MINISIGN_PUBKEY` from `crates/clustivo-core/src/updater/sig.rs` for `minisign -V` verification (just like Broomie!). |
| **3** | `CLUSTIVO_SIGNING_POLICY` defaults to `optional` in `release.yml`. | If `MINISIGN_SECRET_KEY` is not set on tagged releases, `SHA256SUMS.minisig` is omitted and fail-closed `v0.1.0` clients will refuse in-app updates until signed releases ship. | Generate Clustivo's Minisign keypair before `v0.1.0`, commit its `RW...` pubkey in `DEFAULT_RELEASE_MINISIGN_PUBKEY`, set `secrets.MINISIGN_SECRET_KEY`, and switch tagged releases to `required` (keeping `dry_run: true` + `allow_unsigned: true` for CI smoke). |
| **4** | macOS DMG is named `clustivo-${TAG}-${TARGET}.dmg`, whereas `cargo-dist` archives are `clustivo-gui-${TARGET}.tar.xz` / `.zip` / `.msi`. | Asset planner prefix mismatch if it only searches `clustivo-gui-`. | Either standardize DMG to `clustivo-gui-${TAG}-${TARGET}.dmg` OR teach `select_bundle_asset` to match both `clustivo-${TAG}-${TARGET}.dmg` and `clustivo-gui-${TAG}-${TARGET}.dmg` (preferring the canonical name). |
| **5** | macOS DMG step copies `assets/clustivo.svg` into `Resources/` even though `packaging/macos/Info.plist` specifies `<key>CFBundleIconFile</key><string>clustivo.icns</string>` and hardcodes `0.1.0` version strings. | `Clustivo.app` has missing `.icns` icon and stale `CFBundleShortVersionString` on `v0.2.0+`! | Generate/copy `assets/clustivo.icns` into `Contents/Resources/clustivo.icns` and patch `CFBundleShortVersionString` / `CFBundleVersion` dynamically from `${TAG#v}` during DMG packaging; also pass `-i dev.clustivo.app` to `codesign`. |
| **6** | Windows signing step runs **after** `dist build` and only signs `target/distrib/*.msi` (and `.exe` if any). | The `clustivo.exe` packed **inside** `clustivo-gui-<target>.zip` and `clustivo-gui-<target>.msi` stays **unsigned**! Also modifying `.msi` after `dist build` invalidates its `.msi.sha256`. | Adopt Broomie's two-phase pattern: pre-build & sign `target/<triple>/dist/clustivo.exe` *before* `dist build` (so `.zip` and `.msi` embed the signed `.exe`), then sign the `.msi` and regenerate `.msi.sha256` before `SHA256SUMS` consolidation. |
| **7** | Linux `build-local-artifacts` produces `clustivo-gui-<target>.tar.xz` only — **no `.AppImage`** yet. | Linux users running via AppImage have no `.AppImage` asset for `LinuxAppImage` updates. | Add Broomie's SHA-256-verified `appimagetool` (`1.9.1`) packaging step producing `clustivo-gui-${TAG}-${TARGET}.AppImage` + `.sha256` and include both `x86_64` and `aarch64` AppImages in the `SHA256SUMS` coverage check. |
| **8** | `release.yml` appends `## Installation, License & Supply-Chain Verification Notes` to GitHub Release notes. | Would clutter the in-app "What's New" Markdown preview if not stripped. | Match `## Installation, License & Supply-Chain Verification Notes` (as well as `## Desktop GUI Installation`) in `strip_release_install_boilerplate()`. |

---

## 8. Hard-Won Lessons Learned from Broomie's Git History & `CHANGELOG.md`

Every bug below actually happened in Broomie production/CI and was permanently fixed with regression tests. Clustivo must inherit every single invariant on Day 1:

1. **Unsigned per-asset `.sha256` paired with signed `sha256.sum.minisig` (`c8be5e1`, v1.2.3):** Earlier code picked `<asset>.dmg.sha256` as `sha256_url` and then fell back to `sha256.sum.minisig` as `minisig_url` — causing cryptographic verification to fail on valid releases because the signature was over `sha256.sum`, not `.dmg.sha256`! **Fix:** Always prefer a checksum manifest that has an *exact* `<checksum_name>.minisig` partner, and never pair a `.minisig` across different checksum files.
2. **`chmod 600` before file creation in GitHub Actions (`d10b1e8`, v1.2.3):** Writing secrets to a file and then `chmod 600` leaves a brief world-readable race or fails if `chmod` runs before creation. **Fix:** Use `install -m 600 /dev/null "$KEY_FILE"` before writing `MINISIGN_SECRET_KEY` / `MINISIGN_PASSWORD` (already mirrored in Clustivo's `release.yml`!).
3. **Offline update checks spinning or reporting "Up to date" (`0553474`, v1.2.2 `#8`):** When DNS/network was unreachable, automatic checks didn't record an attempt timestamp (so they retried immediately) or cleared state into a false "Up to date". **Fix:** Classify DNS/network-down as `UpdateCheckUnavailable` (`debug!` log), stamp `last_auto_update_check` at attempt start, and preserve prior state without claiming "Up to date".
4. **Silent `exit 0` skipping macOS `.dmg` when signing cert missing (`9b9a8d0` + `0d95a8a`, v1.2.1):** `package-macos-dmg.sh` returned 0 early when no Developer ID cert existed, publishing v1.2.0 with **no `.dmg` at all** so macOS `.app` in-app updates broke with a cryptic error! **Fix:** Always produce an ad-hoc-signed `.dmg` when unsigned policy is active, assert `[[ -s "$DMG" ]]` in CI, AND include `info.release_url` in the error message whenever an expected bundle asset is absent from a release.
5. **Stale "Up to date" from CDN/cache & daemon version skew (`3ede6fe`, v0.6.0):** GitHub CDN returned cached API responses after new tags, and a detached daemon on an older version reported the wrong `current_version`. **Fix:** Pass `Cache-Control: no-cache` (when no ETag) + `X-GitHub-Api-Version: 2022-11-28`, pass `force: true` on manual user checks, and reconcile `UpdateCheckReady` against the running GUI binary's `env!("CARGO_PKG_VERSION")`.
6. **Installer `.sh.sha256` falsely matched as archive checksum (`update.rs` tests):** Naive substring matching (`name.contains(triple) && name.ends_with(".sha256")`) picked `broomie-<triple>-installer.sh.sha256` instead of the archive `.tar.xz.sha256`. **Fix:** Explicitly strip `.sha256`/`.sha256sum` and reject installer scripts (`.sh`/`.ps1`) and desktop bundles when matching archive checksums.
7. **macOS App Management TCC `EPERM` on writable `/Applications` (`update_install.rs`):** On macOS Sonoma/Sequoia, `is_dir_writable("/Applications")` succeeds, yet `rename("/Applications/App.app", ...)` fails with `EPERM` if App Management TCC hasn't been granted. **Fix:** Catch `PermissionDenied` (`EPERM`/`EACCES`) on unprivileged swap and automatically fall back to the `osascript` argv-quoted privileged swap.
8. **macOS running from App Translocation or read-only mounted `.dmg` (`/Volumes/*`) (`update_install.rs`, `15e1bb5`):** Attempting in-place swap fails mysteriously or corrupts state. **Fix:** Detect `/apptranslocation/` and `statfs().f_flags & MNT_RDONLY` under `/Volumes/` and classify as `ExternalPackageManager` instructing the user to move `Clustivo.app` into `/Applications` first.
9. **macOS TCC & Keychain identity reset on ad-hoc updates (`cf890c4`, `macos_signing.rs`):** Ad-hoc signatures pin the Designated Requirement to a single build's `cdhash`, causing macOS to treat every update as an unrelated app and re-prompt Keychain/TCC permissions. **Fix:** Never downgrade an Apple Developer ID signature; support inside-out signing with stable reverse-DNS identifiers and optional persistent local signing certificate in `login.keychain-db`.
10. **Hide-to-tray intercepting self-update quit (`app/mod.rs`):** Clicking "Restart Now" when `minimize_to_tray` was enabled hid the window to the tray instead of exiting, leaving the trampoline waiting 10 seconds before force-killing! **Fix:** Set `quitting_for_update = true`, close overlays, drop tray handle, and spawn a 1.5s failsafe `process::exit(0)` watchdog.
11. **Single-instance lock race during relaunch (`main.rs`):** The newly launched binary raced the exiting parent's lock file and immediately exited as a "duplicate instance". **Fix:** Pass `--post-update-handoff` to the relaunched binary and retry single-instance acquisition with backoff (5s budget vs 3s normal).
12. **Rollback banner repeating forever on every restart (`app/mod.rs`):** After an automatic rollback, `update_handoff.json` stayed in `RolledBack`, re-showing the failure alert on every future launch. **Fix:** Persist `state_dir/update_rollback_ack.txt` containing `manifest.updated_at_ms` so each rollback event alerts once.
13. **Deterministic signature tamper tests (`CHANGELOG.md` post-v2.1.0):** Random CSPRNG keypairs plus `sig.replace('A', "B")` flaked 6–20% of the time on Windows CI when `'A'` wasn't present in the base64 signature! **Fix:** Always use fixed seeds (`Ed25519Keypair::from_seed_bytes([0x42; 32])`) and deterministic byte/first-char flip + `assert_ne!`.
14. **Windows path separators & UNC `\\?\` prefix (`7362f8c`, `update.rs`):** `canonicalize()` on Windows returns `\\?\C:\Program Files\...`; failing to normalize `\` → `/` and strip `//?/` broke Program Files & Scoop detection. **Fix:** Normalize `\` to `/` and strip `//?/` before prefix matching.
15. **Relative `$APPIMAGE` env var injection (`update_install.rs`):** A bogus relative `APPIMAGE=foo.AppImage` could trick the updater into writing into the current working directory. **Fix:** Accept `$APPIMAGE` only if absolute (`starts_with('/')`).

---

## 9. Verification & Test Matrix for Clustivo

When implementing `F-17`, ship all 6 automated test suites (running cleanly offline in CI under `cargo nextest run --workspace --locked --profile ci`):

| Test Suite | Target Crate | Coverage |
| :--- | :--- | :--- |
| **SemVer, Channel & Parser Unit Tests** | `clustivo-core` | SemVer 2.0.0 §11.4.3 edge cases, `Stable` vs `Beta` JSON filtering, asset prefix & checksum matching (rejecting `.sh.sha256`), release-notes boilerplate stripping, `ETag` `304` + rate-limit header formatting, 12h TTL cache invalidation on version change, `CLUSTIVO_NO_UPDATE_CHECK` opt-out |
| **Crypto & Minisign Unit Tests** | `clustivo-platform` + `clustivo-core` | Deterministic `Ed25519Keypair::from_seed_bytes`, RFC 8032 + BLAKE2b-512 `ED` & legacy `Ed` `.minisig` verification, tampered manifest / tampered `trusted comment` / wrong key ID / wrong pubkey fail-closed, strict `select_minisig_url` exact filename pairing |
| **Hardened HTTP & SSRF Tests** | `clustivo-platform` | `https_only` rejection, `SsrfPolicy::public_only()` blocking loopback/RFC1918/CGNAT/link-local/cloud metadata/IPv4-mapped IPv6, redirect host allowlist blocking evil redirect targets, streaming `max_response_bytes` cap, cooperative `CancellationToken` abort |
| **Install-Target Detection & Archive Security Tests** | `clustivo-platform` + `clustivo-core` | All 14 cross-OS install targets via injectable `detect_update_install_target_with_full_probe` (including Windows `\\?\` UNC, Scoop, Homebrew Formula/Cask, App Translocation, read-only `/Volumes/`, Flatpak, Snap, Nix, AppImage, AUR/pacman/dpkg/rpm, Cargo, `/usr/bin/*`), `.tar.xz`/`.tar.gz`/`.zip` streaming extraction rejecting `..`, absolute paths, `-` prefix, Windows drives, symlinks, hardlinks, zip bombs, ELF/MSI magic validation |
| **Pure-Rust Trampoline & Rollback E2E** | `clustivo-core` | Compiles tiny mock Rust binaries with `rustc` at test time: (1) missing/bad Minisign fails closed before pre-swap hook, (2) pre-quit `--version` smoke probe rejects broken staged binary, (3) detached trampoline waits for parent, swaps atomically, launches healthy v2, `confirm_post_update_boot()` transitions `AppliedUnverified → Confirmed` (`0o600` manifest) and deletes `.old`, (4) crashing v2 (exit 1 within watchdog) automatically rolls back `.old` and writes `RolledBack` |
| **GUI State, Layout & i18n Parity Tests** | `clustivo-gui` + `clustivo-i18n` | `--no-default-features` state tests (`automatic_update_check` offline throttle, queued popup suppression, Skip Version, Remind Later, K8s active-session restart guard, `quitting_for_update`), `CpuPainter` / headless layout audit at `960×620` across themes (zero overflow/overlap), 100% EN/VI `clustivo-i18n` key parity |

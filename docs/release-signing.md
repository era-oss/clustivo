# Release Signing & Self-Updater Verification Runbook

This runbook documents Clustivo's release signing architecture, every GitHub Actions secret and variable consumed by [`.github/workflows/release.yml`](../.github/workflows/release.yml), Minisign key provisioning and zero-downtime dual-key rotation for the fail-closed self-updater (`F-17.3` / `F-17.7`), and optional platform code-signing and supply-chain verification setup.

---

## 1. Signing Policy (`CLUSTIVO_SIGNING_POLICY`)

Clustivo supports three signing tiers via repository variable `CLUSTIVO_SIGNING_POLICY` (default: `optional`):

| Mode | `CLUSTIVO_SIGNING_POLICY` | Secrets Configured | Behavior |
| :--- | :--- | :--- | :--- |
| **Unsigned / Smoke Dry-Run** | `optional` (default) | None | Builds all 6 targets, SBOMs, vendored sources, `SHA256SUMS`, and SLSA provenance; macOS `.app` is ad-hoc signed. In-app self-updater refuses unsigned releases (fail-closed). |
| **Minisign-Only Signed Release** | `optional` (default) | `MINISIGN_SECRET_KEY` (+ optional `MINISIGN_PASSWORD`) + pinned pubkey | Runs `plan` pubkey preflight (`^RW[A-Za-z0-9+/=]{40,}$`), signs `SHA256SUMS` → `SHA256SUMS.minisig` with trusted comment `"clustivo <tag> SHA256SUMS"`, verifies `minisign -V`, and enforces the `publish` guard on `SHA256SUMS.minisig` + `clustivo-release-signing-key.minisign.pub` even without Apple/Windows/GPG certificates. |
| **Full Fail-Closed Release** | `required` | Minisign + GPG + Apple Developer ID + Windows Authenticode | `plan` aborts before any build if any required credential is missing; `publish` verifies `SHA256SUMS`, `SHA256SUMS.minisig`, `clustivo-release-signing-key.minisign.pub`, and `clustivo-release-signing-key.asc` before publishing. |
| **Manual Dry-Run Override** | `workflow_dispatch` (`dry_run: true`, `allow_unsigned: true`) | Ignored | Forces `optional` + ad-hoc macOS signing for dry-run CI smoke validation without publishing. Setting `allow_unsigned: true` with `dry_run: false` is rejected fail-closed in `plan`. |

---

## 2. Minisign Self-Updater Signing Setup

Clustivo's pure-Rust updater (`crates/clustivo-platform/src/updater/crypto.rs`) verifies Ed25519/Minisign signatures (`verify_strict`, supporting both legacy `Ed` and BLAKE2b-512 prehashed `ED`), asserts filename binding (`SHA256SUMS` or dynamic manifest name), and asserts release-tag binding (`"clustivo <tag> <filename>"`) to prevent cross-release manifest replay on tag-less `.tar.xz`/`.zip`/`.msi` assets.

### 2.1 Offline Keypair Generation

Install `minisign` and generate the release signing keypair on an offline maintainer workstation outside the Git repository:

```bash
# Install minisign
brew install minisign                      # macOS
sudo pacman -S minisign                    # Arch / Omarchy
sudo apt-get install -y minisign           # Ubuntu / Debian
# Windows: winget install jedisct1.minisign  OR  scoop install minisign

# Generate an Ed25519 keypair in a private directory outside the repo.
# NOTE: On Minisign 2.x, pass `-E` so it creates a classic Ed25519 (`Ed` / `RW...`) key
# instead of the default SLH-DSA (`SL` / `U0...`) post-quantum key!
mkdir -p ~/.clustivo-signing && chmod 700 ~/.clustivo-signing
minisign -G -E -p ~/.clustivo-signing/clustivo-release.pub \
               -s ~/.clustivo-signing/clustivo-release.key
# (If using Minisign 0.11 / 1.x without `-E`, omit `-E`.)
```

Store `clustivo-release.key` and its passphrase in a hardware-backed password manager / offline vault (never commit the `.key` file to Git). Inspect both files:

```bash
# Public key — copy ONLY line 2 (starts with `RW...`, no whitespace)
cat ~/.clustivo-signing/clustivo-release.pub
# Example:
#   untrusted comment: minisign public key <KEY_ID>
#   RW<40+ base64 characters>

# Secret key — raw 2-line file OR single-line base64 are both supported by release.yml
cat ~/.clustivo-signing/clustivo-release.key
base64 -w 0 ~/.clustivo-signing/clustivo-release.key              # Linux
base64 -i ~/.clustivo-signing/clustivo-release.key | tr -d '\n'   # macOS
```

### 2.2 Pinning `DEFAULT_RELEASE_MINISIGN_PUBKEY` in Source

Pin the single-line `RW...` public key in [`crates/clustivo-platform/src/updater/crypto.rs`](../crates/clustivo-platform/src/updater/crypto.rs):

```rust
pub const DEFAULT_RELEASE_MINISIGN_PUBKEY: Option<&str> = Some(concat!(
    "RW<first-half-of-base64-pubkey>",
    "<second-half-of-base64-pubkey>",
));
```

Splitting the base64 string with `concat!` prevents spell-checkers (`typos`) from matching accidental dictionary substrings inside base64 data. Both `plan` preflight and `build-global-artifacts` in `.github/workflows/release.yml` automatically fall back to extracting `DEFAULT_RELEASE_MINISIGN_PUBKEY` from `crates/clustivo-platform/src/updater/crypto.rs` whenever `vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY` is unset, and validate the resolved key against `^RW[A-Za-z0-9+/=]{40,}$`.

> **Pre-Release Requirement:** Always pin `DEFAULT_RELEASE_MINISIGN_PUBKEY` (or configure `vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY`) **before** tagging a signed release. Binaries built with no compiled-in key fail closed and require manual downloads for future upgrades.

### 2.3 GitHub Actions Secrets & Variables (Minisign)

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `MINISIGN_SECRET_KEY` | Secret | Always for signed releases (`required` or Minisign-only `optional`) | Raw 2-line Minisign secret key (`untrusted comment:...`) or base64-encoded secret key file used to sign `SHA256SUMS` → `SHA256SUMS.minisig` with `-t "clustivo ${TAG} SHA256SUMS"`. |
| `MINISIGN_PASSWORD` | Secret | When `MINISIGN_SECRET_KEY` is encrypted | Passphrase decrypting `MINISIGN_SECRET_KEY` (leave unset if the CI key is unencrypted). |
| `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` | Variable | Optional override / rotation | Single-line `RW...` public key injected at compile time via `option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY")`. Overrides `DEFAULT_RELEASE_MINISIGN_PUBKEY` when set. |
| `CLUSTIVO_SIGNING_POLICY` | Variable | Optional (default `optional`) | `optional` (Minisign runs whenever `MINISIGN_SECRET_KEY` is set) or `required` (fail-closed across all signing mechanisms). |

#### Quick Setup via `gh` CLI

```bash
# 1. Secret: MINISIGN_SECRET_KEY
gh secret set MINISIGN_SECRET_KEY -R era-oss/clustivo < ~/.clustivo-signing/clustivo-release.key

# 2. Secret: MINISIGN_PASSWORD (skip if the key has no passphrase)
gh secret set MINISIGN_PASSWORD -R era-oss/clustivo

# 3. Variable: CLUSTIVO_RELEASE_MINISIGN_PUBKEY (line 2 only, `RW...`)
PUBKEY="$(grep -v '^untrusted comment:' ~/.clustivo-signing/clustivo-release.pub | tr -d '[:space:]')"
gh variable set CLUSTIVO_RELEASE_MINISIGN_PUBKEY -R era-oss/clustivo --body "$PUBKEY"

# 4. Variable: CLUSTIVO_SIGNING_POLICY (`optional` = Minisign-only, `required` = all signing certs)
gh variable set CLUSTIVO_SIGNING_POLICY -R era-oss/clustivo --body "optional"

# Verify configured names
gh secret list -R era-oss/clustivo
gh variable list -R era-oss/clustivo
```

#### Quick Setup via GitHub Web UI

Navigate to `https://github.com/era-oss/clustivo/settings/secrets/actions`:
- **Secrets → New repository secret:** add `MINISIGN_SECRET_KEY` and (if encrypted) `MINISIGN_PASSWORD`.
- **Variables → New repository variable:** add `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` (line 2 `RW...` only) and `CLUSTIVO_SIGNING_POLICY` (`optional` or `required`).

#### Verifying Key Algorithm (`Ed` vs `SL` on Minisign 2.x)

Minisign **2.x** defaults to post-quantum **SLH-DSA** (`minisign2 public key`, header `SL`, base64 prefix `U0...`) unless `-E` is passed. Clustivo's pure-Rust updater (`ed25519-dalek`), `release.yml`, and Ubuntu's `minisign` package require classic **Ed25519** (`Ed`, base64 prefix `RW...`). Always verify your public key before uploading:

```bash
PUB="$(grep -v '^untrusted comment:' ~/.clustivo-signing/clustivo-release.pub | tr -d '[:space:]')"
python3 -c "import sys,base64; s=sys.argv[1]; b=base64.b64decode(s); print('len=',len(s),'alg=',b[:2],'ok=',s.startswith('RW') and len(b)==42 and b[:2]==b'Ed')" "$PUB"
# Expected: len= 56 alg= b'Ed' ok= True
```

If `alg= b'SL'` (`U0...`), regenerate with `-E -f` (note: updating `MINISIGN_SECRET_KEY` also requires updating `MINISIGN_PASSWORD` if the passphrase changed):

```bash
minisign -G -E -f -p ~/.clustivo-signing/clustivo-release.pub \
                  -s ~/.clustivo-signing/clustivo-release.key
gh secret set MINISIGN_SECRET_KEY -R era-oss/clustivo < ~/.clustivo-signing/clustivo-release.key
gh secret set MINISIGN_PASSWORD -R era-oss/clustivo   # update if passphrase changed
```

Current active official release public key (ID `1C81DFDBC8DCA363`):

```text
untrusted comment: minisign public key 1C81DFDBC8DCA363
RWRjo9zI29+BHKaaZLPnp/noEpXFSX9pe29G97UNpApji8My9SxHRW7n
```

---

## 3. Zero-Downtime Dual-Key Rotation Procedure

Installed Clustivo binaries validate updates against the compiled-in public key set returned by `compiled_release_minisign_pubkeys()` (`CLUSTIVO_RELEASE_MINISIGN_PUBKEY`, `DEFAULT_RELEASE_MINISIGN_PUBKEY`, and `EXTRA_RELEASE_MINISIGN_PUBKEYS`). Because both the primary key and every key in `EXTRA_RELEASE_MINISIGN_PUBKEYS` are accepted by key ID during verification, you can rotate keys without stranding existing installations:

1. **Generate the next-generation keypair offline:**
   ```bash
   minisign -G -p clustivo-next.pub -s clustivo-next.key
   ```
2. **Ship a bridge release (`vX.Y.Z`) carrying both keys:**
   - Keep `DEFAULT_RELEASE_MINISIGN_PUBKEY` pointing to the **current** key and keep `secrets.MINISIGN_SECRET_KEY` set to the **current** secret key so existing clients verify `vX.Y.Z` cleanly.
   - Add the **new** `RW...` public key to `EXTRA_RELEASE_MINISIGN_PUBKEYS` in `crates/clustivo-platform/src/updater/crypto.rs`.
   - Release `vX.Y.Z`. Clients upgrading to `vX.Y.Z` now trust both the old and new keys.
3. **Cut over signing to the new key (`vX.(Y+1).0`):**
   - Promote the **new** `RW...` public key to `DEFAULT_RELEASE_MINISIGN_PUBKEY` (and update `vars.CLUSTIVO_RELEASE_MINISIGN_PUBKEY` if configured).
   - Move the **old** `RW...` public key into `EXTRA_RELEASE_MINISIGN_PUBKEYS` for one overlap release window.
   - Atomically update `secrets.MINISIGN_SECRET_KEY` and `secrets.MINISIGN_PASSWORD` to the **new** secret key.
   - Tag and release. `build-global-artifacts` runs `minisign -V` against the resolved primary public key and aborts if the secret and public keys ever mismatch.
4. **Retire the old key (`vX.(Y+2).0`):**
   - Clear `EXTRA_RELEASE_MINISIGN_PUBKEYS = &[]` once the overlap window has elapsed.
   - For emergency key compromise/revocation, skip the bridge window, immediately replace `DEFAULT_RELEASE_MINISIGN_PUBKEY` + `MINISIGN_SECRET_KEY`, leave `EXTRA_RELEASE_MINISIGN_PUBKEYS = &[]`, and publish manual upgrade guidance in the release notes.

---

## 4. Optional Platform & Supply-Chain Signing Credentials

When `CLUSTIVO_SIGNING_POLICY=optional`, each platform or supply-chain signing step runs if its secrets are present and skips cleanly (or ad-hoc signs macOS bundles) when unset. When `CLUSTIVO_SIGNING_POLICY=required`, all credentials below are enforced in `plan`.

### 4.1 Apple Developer ID & Notarization (macOS)

`build-local-artifacts` (`macos-26-intel`) signs `Clustivo.app` (`--options runtime --timestamp -i dev.clustivo.app`), verifies with `codesign --verify --deep --strict`, builds `clustivo-gui-<tag>-<target>.dmg`, signs the DMG, and optionally submits + staples notarization via `xcrun notarytool` + `xcrun stapler`.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `APPLE_CERTIFICATE_BASE64` | Secret | Developer ID signing | Base64-encoded PKCS#12 (`.p12`) Developer ID Application certificate. |
| `APPLE_CERTIFICATE_PASSWORD` | Secret | Developer ID signing | Password decrypting `APPLE_CERTIFICATE_BASE64`. |
| `APPLE_SIGNING_IDENTITY` | Secret | Developer ID signing | Certificate common name or SHA-1 thumbprint (`Developer ID Application: ...`). |
| `APPLE_API_KEY_BASE64` | Secret | Notarization (preferred) | Base64-encoded App Store Connect `.p8` API key. |
| `APPLE_API_KEY_ID` | Secret | With `APPLE_API_KEY_BASE64` | App Store Connect Key ID. |
| `APPLE_API_ISSUER_ID` | Secret | With `APPLE_API_KEY_BASE64` | App Store Connect Issuer UUID. |
| `APPLE_ID` / `APPLE_APP_PASSWORD` / `APPLE_TEAM_ID` | Secrets | Notarization fallback | Apple ID + app-specific password + Team ID fallback when API key secrets are not set. |
| `MACOS_SIGNING_MODE` | Variable | Optional | `developer-id`, `auto`, or `adhoc` (dry-run smoke only). Defaults to `developer-id` under `required` and `auto` under `optional`. |
| `CLUSTIVO_REQUIRE_NOTARIZATION` | Variable | Optional | `1` to enforce `notarytool` + `stapler` (default under `required` + `developer-id`), `0` to skip notarization. |

### 4.2 Windows Authenticode (PFX)

`build-local-artifacts` (`windows-latest`, `windows-11-arm`) signs `clustivo.exe` in Phase 1 before `cargo-dist` bundles `.zip` and WiX `.msi` installers, then signs `.msi`/`.exe` outputs in Phase 2 using `signtool.exe` (`SHA256` + RFC 3161 timestamping) and regenerates `.sha256` sidecars.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `WINDOWS_SIGN_PFX_BASE64` | Secret | Windows Authenticode signing | Base64-encoded Authenticode `.pfx` certificate. |
| `WINDOWS_SIGN_PASSWORD` | Secret | Windows Authenticode signing | Password decrypting `WINDOWS_SIGN_PFX_BASE64`. |

### 4.3 Detached GPG, Cosign & SLSA Provenance

`build-global-artifacts` generates CycloneDX 1.6 (`*.cdx.json`) and SPDX 2.3 (`*.spdx.json`) SBOMs, attests `SHA256SUMS` via `actions/attest-build-provenance` (SLSA Build Provenance), and—when `GPG_PRIVATE_KEY` is configured—emits `clustivo-release-signing-key.asc`, detached `*.asc` GPG signatures, and `*.cosign.bundle` Sigstore bundles.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `GPG_PRIVATE_KEY` | Secret | Always under `required`; optional otherwise | ASCII-armored GPG private key for detached `*.asc` signatures and exported `clustivo-release-signing-key.asc`. |
| `GPG_PASSPHRASE` | Secret | When `GPG_PRIVATE_KEY` is encrypted | Loopback passphrase for `GPG_PRIVATE_KEY`. |
| `COSIGN_PRIVATE_KEY` / `COSIGN_PASSWORD` | Secrets | Optional | Keyed `cosign sign-blob`; when unset, Cosign uses keyless GitHub OIDC (`id-token: write`). |

---

## 5. End-User Artifact Verification Commands

```bash
# 1. Verify Minisign signature on SHA256SUMS
minisign -Vm SHA256SUMS -p clustivo-release-signing-key.minisign.pub

# 2. Verify downloaded binary/archive checksum
sha256sum -c --ignore-missing SHA256SUMS

# 3. Verify GitHub SLSA build provenance
gh attestation verify <artifact> -R era-oss/clustivo

# 4. Verify optional GPG detached signature
gpg --import clustivo-release-signing-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS

# 5. Verify optional Cosign bundle (keyless OIDC)
cosign verify-blob \
  --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp '^https://github\.com/era-oss/clustivo/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

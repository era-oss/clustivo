//! Fail-closed cryptography, integrity hashing, safe streaming archive extraction,
//! and binary/bundle validation for Clustivo's auto-updater (`F-17.3`).

use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path};

use clustivo_types::{AppError, CLUSTIVO_BUNDLE_ID, ErrorKind};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::updater::plist::read_plist_string_from_file;

/// Hard upper bound for any downloaded self-update payload (DMG / AppImage / MSI / archive).
pub const MAX_SELF_UPDATE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Hard upper bound for decompressed archive/binary extraction (zip-bomb defense).
pub const MAX_UPDATE_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Hard upper bound on archive entry count (tar/zip central-directory DoS defense, `SEC-15`).
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;

pub const ED25519_SEED_LEN: usize = 32;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const MINISIGN_KEY_ID_LEN: usize = 8;

const MINISIGN_ALG_LEGACY: [u8; 2] = *b"Ed";
const MINISIGN_ALG_PREHASHED: [u8; 2] = *b"ED";
const MINISIGN_PUBKEY_BYTES_LEN: usize = 2 + MINISIGN_KEY_ID_LEN + ED25519_PUBLIC_KEY_LEN;
const MINISIGN_SIG_BYTES_LEN: usize = 2 + MINISIGN_KEY_ID_LEN + ED25519_SIGNATURE_LEN;
const UNTRUSTED_COMMENT_PREFIX: &str = "untrusted comment:";
const TRUSTED_COMMENT_PREFIX: &str = "trusted comment: ";

/// Compiled-in fallback release Minisign public key slot (`F-17.3`).
///
/// Official CI release builds inject `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` at compile time via
/// `.github/workflows/release.yml`. Once the canonical Clustivo release signing keypair is
/// provisioned for `v0.1.0`, pin the base64 `RW...` public key string here (splitting with
/// `concat!` if needed so spell-checkers ignore base64 substrings) so distro/source builds
/// automatically verify official release signatures without needing the build-time env var.
pub const DEFAULT_RELEASE_MINISIGN_PUBKEY: Option<&str> = Some(concat!(
    "RWRjo9zI29+BHKaaZLPnp/noEpXF",
    "SX9pe29G97UNpApji8My9SxHRW7n",
));

/// Additional compiled-in Minisign public keys accepted alongside
/// [`DEFAULT_RELEASE_MINISIGN_PUBKEY`] and `CLUSTIVO_RELEASE_MINISIGN_PUBKEY` during
/// zero-downtime dual-key rotation windows (`F-17.3`).
///
/// During a bridge release, add the incoming next-generation `RW...` public key here while
/// continuing to sign with the current key. Once clients have upgraded onto the bridge release,
/// promote the new key to [`DEFAULT_RELEASE_MINISIGN_PUBKEY`] and keep the retired key here for
/// one overlap window before clearing this slice.
pub const EXTRA_RELEASE_MINISIGN_PUBKEYS: &[&str] = &[];

/// Resolves the active Minisign public key string from an optional build-time override and
/// compiled-in fallback slot, trimming whitespace and ignoring blank values.
#[must_use]
pub const fn resolve_release_minisign_pubkey_str(
    env_override: Option<&'static str>,
    default_fallback: Option<&'static str>,
) -> Option<&'static str> {
    if let Some(raw) = env_override {
        let trimmed = raw.trim_ascii();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(raw) = default_fallback {
        let trimmed = raw.trim_ascii();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

/// Resolves all deduplicated Minisign public key strings from an optional build-time override,
/// compiled-in primary fallback, and dual-key rotation slice (`F-17.3`).
#[must_use]
pub fn resolve_release_minisign_pubkeys(
    env_override: Option<&str>,
    default_fallback: Option<&str>,
    extra_keys: &[&str],
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !keys.iter().any(|existing: &String| existing == trimmed) {
            keys.push(trimmed.to_owned());
        }
    };
    if let Some(raw) = env_override {
        push_unique(raw);
    }
    if let Some(raw) = default_fallback {
        push_unique(raw);
    }
    for raw in extra_keys {
        push_unique(raw);
    }
    keys
}

/// Returns the compile-time Minisign public key injected via `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`,
/// falling back to [`DEFAULT_RELEASE_MINISIGN_PUBKEY`] when unset or blank (`F-17.3`).
#[must_use]
pub const fn compiled_release_minisign_pubkey_str() -> Option<&'static str> {
    resolve_release_minisign_pubkey_str(
        option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY"),
        DEFAULT_RELEASE_MINISIGN_PUBKEY,
    )
}

/// Returns all compiled-in release Minisign public key strings (primary build-time override,
/// [`DEFAULT_RELEASE_MINISIGN_PUBKEY`], and [`EXTRA_RELEASE_MINISIGN_PUBKEYS`]) in priority order
/// for zero-downtime dual-key rotation (`F-17.3`).
#[must_use]
pub fn compiled_release_minisign_pubkeys() -> Vec<String> {
    resolve_release_minisign_pubkeys(
        option_env!("CLUSTIVO_RELEASE_MINISIGN_PUBKEY"),
        DEFAULT_RELEASE_MINISIGN_PUBKEY,
        EXTRA_RELEASE_MINISIGN_PUBKEYS,
    )
}

/// Parses all compiled-in release Minisign public keys for dual-key rotation verification.
pub fn compiled_release_minisign_public_keys() -> Result<Vec<MinisignPublicKey>, AppError> {
    compiled_release_minisign_pubkeys()
        .into_iter()
        .map(|raw| MinisignPublicKey::parse(&raw))
        .collect()
}

/// Parses the compiled-in release Minisign public key, if configured at build time.
pub fn compiled_release_minisign_pubkey() -> Result<Option<MinisignPublicKey>, AppError> {
    match compiled_release_minisign_pubkey_str() {
        Some(raw) => MinisignPublicKey::parse(raw).map(Some),
        None => Ok(None),
    }
}

/// 32-byte Ed25519 public verifying key using strict RFC 8032 validation (`verify_strict`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl Ed25519PublicKey {
    pub fn from_bytes(bytes: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self, AppError> {
        VerifyingKey::from_bytes(bytes)
            .map_err(|e| AppError::validation(format!("invalid Ed25519 public key: {e}")))?;
        Ok(Self(*bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, AppError> {
        let arr: &[u8; ED25519_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            AppError::validation(format!(
                "invalid Ed25519 public key length: expected {ED25519_PUBLIC_KEY_LEN}, got {}",
                bytes.len()
            ))
        })?;
        Self::from_bytes(arr)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.0
    }

    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> Result<(), AppError> {
        let verifying_key = VerifyingKey::from_bytes(&self.0)
            .map_err(|e| AppError::validation(format!("invalid Ed25519 public key: {e}")))?;
        let dalek_sig = Signature::from_bytes(&signature.0);
        verifying_key
            .verify_strict(message, &dalek_sig)
            .map_err(|_| {
                AppError::validation("Ed25519 signature verification failed (strict check)")
            })
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", encode_hex(&self.0))
    }
}

/// 64-byte Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519Signature([u8; ED25519_SIGNATURE_LEN]);

impl Ed25519Signature {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AppError> {
        let arr: &[u8; ED25519_SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
            AppError::validation(format!(
                "invalid Ed25519 signature length: expected {ED25519_SIGNATURE_LEN}, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(*arr))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.0
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        encode_base64(&self.0)
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({})", encode_hex(&self.0))
    }
}

/// Ed25519 signing keypair with [`Zeroizing`] private seed (used in tests & signing helpers).
#[derive(Clone)]
pub struct Ed25519Keypair {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    public_key: Ed25519PublicKey,
}

impl Ed25519Keypair {
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; ED25519_SEED_LEN]) -> Self {
        let z = Zeroizing::new(seed);
        let signing_key = SigningKey::from_bytes(&z);
        let public_key = Ed25519PublicKey(signing_key.verifying_key().to_bytes());
        Self {
            seed: z,
            public_key,
        }
    }

    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public_key
    }

    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let signing_key = SigningKey::from_bytes(&self.seed);
        Ed25519Signature(signing_key.sign(message).to_bytes())
    }
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("public_key", &self.public_key)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

/// Minisign algorithm variant (`"Ed"` legacy or `"ED"` BLAKE2b-512 prehashed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinisignAlgorithm {
    LegacyEd,
    PrehashedBlake2b,
}

impl MinisignAlgorithm {
    #[must_use]
    pub const fn tag_bytes(self) -> [u8; 2] {
        match self {
            Self::LegacyEd => MINISIGN_ALG_LEGACY,
            Self::PrehashedBlake2b => MINISIGN_ALG_PREHASHED,
        }
    }
}

/// Parsed Minisign public key (`RW...` single line or 2-line `.pub` document).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinisignPublicKey {
    key_id: [u8; MINISIGN_KEY_ID_LEN],
    public_key: Ed25519PublicKey,
}

impl MinisignPublicKey {
    #[must_use]
    pub const fn from_parts(
        key_id: [u8; MINISIGN_KEY_ID_LEN],
        public_key: Ed25519PublicKey,
    ) -> Self {
        Self { key_id, public_key }
    }

    pub fn parse(input: &str) -> Result<Self, AppError> {
        let trimmed = input.trim_end_matches(['\r', '\n']);
        let lines: Vec<&str> = trimmed.lines().collect();
        let b64_line = match lines.as_slice() {
            [single] => single.trim(),
            [comment, key_line] => {
                if !comment.starts_with(UNTRUSTED_COMMENT_PREFIX) {
                    return Err(AppError::validation(
                        "2-line minisign public key must begin with `untrusted comment:`",
                    ));
                }
                key_line.trim()
            }
            _ => {
                return Err(AppError::validation(
                    "minisign public key must be 1 base64 line or 2-line `.pub` content",
                ));
            }
        };

        let raw = decode_base64(b64_line)?;
        if raw.len() != MINISIGN_PUBKEY_BYTES_LEN {
            return Err(AppError::validation(format!(
                "expected {MINISIGN_PUBKEY_BYTES_LEN} decoded minisign public key bytes, got {}",
                raw.len()
            )));
        }
        if raw[0..2] != MINISIGN_ALG_LEGACY {
            return Err(AppError::validation(format!(
                "unsupported minisign public key algorithm `{}`",
                String::from_utf8_lossy(&raw[0..2])
            )));
        }
        let mut key_id = [0u8; MINISIGN_KEY_ID_LEN];
        key_id.copy_from_slice(&raw[2..10]);
        let public_key = Ed25519PublicKey::from_slice(&raw[10..42])?;
        Ok(Self { key_id, public_key })
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; MINISIGN_KEY_ID_LEN] {
        self.key_id
    }

    #[must_use]
    pub fn key_id_hex(&self) -> String {
        encode_hex(&self.key_id)
    }

    #[must_use]
    pub fn to_minisign_string(&self) -> String {
        let mut buf = [0u8; MINISIGN_PUBKEY_BYTES_LEN];
        buf[0..2].copy_from_slice(&MINISIGN_ALG_LEGACY);
        buf[2..10].copy_from_slice(&self.key_id);
        buf[10..42].copy_from_slice(self.public_key.as_bytes());
        encode_base64(&buf)
    }
}

/// Parsed 4-line `.minisig` signature document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinisignSignature {
    pub untrusted_comment: String,
    pub algorithm: MinisignAlgorithm,
    pub key_id: [u8; MINISIGN_KEY_ID_LEN],
    pub signature: Ed25519Signature,
    pub trusted_comment: String,
    pub global_signature: Ed25519Signature,
}

impl MinisignSignature {
    pub fn parse(minisig_text: &str) -> Result<Self, AppError> {
        let trimmed = minisig_text.trim_end_matches(['\r', '\n']);
        let lines: Vec<&str> = trimmed.lines().collect();
        if lines.len() != 4 {
            return Err(AppError::validation(format!(
                "expected 4 lines in `.minisig`, got {}",
                lines.len()
            )));
        }
        let Some(untrusted_rest) = lines[0].strip_prefix(UNTRUSTED_COMMENT_PREFIX) else {
            return Err(AppError::validation(
                "line 1 of `.minisig` must begin with `untrusted comment:`",
            ));
        };
        let sig_raw = decode_base64(lines[1].trim())?;
        if sig_raw.len() != MINISIGN_SIG_BYTES_LEN {
            return Err(AppError::validation(format!(
                "expected {MINISIGN_SIG_BYTES_LEN} decoded signature bytes, got {}",
                sig_raw.len()
            )));
        }
        let algorithm = match [sig_raw[0], sig_raw[1]] {
            MINISIGN_ALG_LEGACY => MinisignAlgorithm::LegacyEd,
            MINISIGN_ALG_PREHASHED => MinisignAlgorithm::PrehashedBlake2b,
            other => {
                return Err(AppError::validation(format!(
                    "unsupported minisign signature algorithm `{}`",
                    String::from_utf8_lossy(&other)
                )));
            }
        };
        let mut key_id = [0u8; MINISIGN_KEY_ID_LEN];
        key_id.copy_from_slice(&sig_raw[2..10]);
        let signature = Ed25519Signature::from_slice(&sig_raw[10..74])?;

        let Some(trusted_rest) = lines[2].strip_prefix(TRUSTED_COMMENT_PREFIX) else {
            return Err(AppError::validation(
                "line 3 of `.minisig` must begin with `trusted comment: `",
            ));
        };
        if trusted_rest.contains('\0') {
            return Err(AppError::validation(
                "minisign trusted comment must not contain NUL bytes",
            ));
        }
        let global_raw = decode_base64(lines[3].trim())?;
        let global_signature = Ed25519Signature::from_slice(&global_raw)?;

        Ok(Self {
            untrusted_comment: untrusted_rest.trim_start().to_owned(),
            algorithm,
            key_id,
            signature,
            trusted_comment: trusted_rest.to_owned(),
            global_signature,
        })
    }

    #[must_use]
    pub fn format_minisig(&self) -> String {
        let mut sig_buf = [0u8; MINISIGN_SIG_BYTES_LEN];
        sig_buf[0..2].copy_from_slice(&self.algorithm.tag_bytes());
        sig_buf[2..10].copy_from_slice(&self.key_id);
        sig_buf[10..74].copy_from_slice(self.signature.as_bytes());
        format!(
            "untrusted comment: {}\n{}\ntrusted comment: {}\n{}\n",
            self.untrusted_comment,
            encode_base64(&sig_buf),
            self.trusted_comment,
            self.global_signature.to_base64()
        )
    }
}

/// Verified metadata returned by [`verify_minisign_signature`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinisignVerified {
    pub algorithm: MinisignAlgorithm,
    pub key_id: [u8; MINISIGN_KEY_ID_LEN],
    pub trusted_comment: String,
    pub untrusted_comment: String,
}

/// Verifies a 4-line `.minisig` signature document (key ID, primary payload signature, and
/// `trusted comment` global signature) against `pubkey` and `message` (fail-closed).
pub fn verify_minisign_signature(
    pubkey: &MinisignPublicKey,
    message: &[u8],
    minisig_text: &str,
) -> Result<MinisignVerified, AppError> {
    if message.is_empty() {
        return Err(AppError::validation(
            "checksum manifest is empty; refusing Minisign verification",
        ));
    }
    if minisig_text.trim().is_empty() {
        return Err(AppError::validation(
            "Minisign signature document is empty; refusing unverified update",
        ));
    }
    let parsed = MinisignSignature::parse(minisig_text)?;
    if parsed.key_id != pubkey.key_id {
        return Err(AppError::validation(format!(
            "minisign key ID mismatch: expected {}, got {}",
            pubkey.key_id_hex(),
            encode_hex(&parsed.key_id)
        )));
    }

    match parsed.algorithm {
        MinisignAlgorithm::LegacyEd => {
            pubkey.public_key.verify(message, &parsed.signature)?;
        }
        MinisignAlgorithm::PrehashedBlake2b => {
            let digest = blake2b512(message);
            pubkey.public_key.verify(&digest, &parsed.signature)?;
        }
    }

    let mut global_msg = Vec::with_capacity(ED25519_SIGNATURE_LEN + parsed.trusted_comment.len());
    global_msg.extend_from_slice(parsed.signature.as_bytes());
    global_msg.extend_from_slice(parsed.trusted_comment.as_bytes());
    pubkey
        .public_key
        .verify(&global_msg, &parsed.global_signature)
        .map_err(|_| {
            AppError::validation("minisign trusted comment global signature verification failed")
        })?;

    Ok(MinisignVerified {
        algorithm: parsed.algorithm,
        key_id: parsed.key_id,
        trusted_comment: parsed.trusted_comment,
        untrusted_comment: parsed.untrusted_comment,
    })
}

/// Signs `message` into a canonical 4-line `.minisig` document using `algorithm` (`Ed` or `ED`).
#[must_use]
pub fn sign_minisig_document(
    keypair: &Ed25519Keypair,
    key_id: [u8; MINISIGN_KEY_ID_LEN],
    algorithm: MinisignAlgorithm,
    message: &[u8],
    untrusted_comment: &str,
    trusted_comment: &str,
) -> String {
    let signature = match algorithm {
        MinisignAlgorithm::LegacyEd => keypair.sign(message),
        MinisignAlgorithm::PrehashedBlake2b => {
            let digest = blake2b512(message);
            keypair.sign(&digest)
        }
    };
    let mut global_msg = Vec::with_capacity(ED25519_SIGNATURE_LEN + trusted_comment.len());
    global_msg.extend_from_slice(signature.as_bytes());
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_signature = keypair.sign(&global_msg);

    MinisignSignature {
        untrusted_comment: untrusted_comment.to_owned(),
        algorithm,
        key_id,
        signature,
        trusted_comment: trusted_comment.to_owned(),
        global_signature,
    }
    .format_minisig()
}

/// Validates that a Minisign `trusted comment` explicitly binds `expected_filename`
/// (e.g. `file:SHA256SUMS` or standalone whitespace-delimited `SHA256SUMS` token as produced by
/// `minisign -S -t "clustivo <tag> SHA256SUMS"`), rejecting missing or mismatched `file:` tokens.
pub fn verify_trusted_comment_binds_filename(
    trusted_comment: &str,
    expected_filename: &str,
) -> Result<(), AppError> {
    let expected = expected_filename.trim();
    if expected.is_empty() {
        return Err(AppError::validation("expected checksum filename is empty"));
    }
    let mut matched = false;
    for token in trusted_comment.split_whitespace() {
        if let Some(bound_file) = token.strip_prefix("file:") {
            if bound_file != expected {
                return Err(AppError::validation(format!(
                    "minisign trusted comment binds file `{bound_file}`, expected `{expected}`"
                )));
            }
            matched = true;
        } else if token == expected {
            matched = true;
        }
    }
    if !matched {
        return Err(AppError::validation(format!(
            "minisign trusted comment does not bind expected checksum filename `{expected}`"
        )));
    }
    Ok(())
}

fn normalize_release_tag(tag: &str) -> &str {
    let trimmed = tag.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

fn looks_like_version_tag_token(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('v').or_else(|| token.strip_prefix('V')) else {
        return false;
    };
    let core = rest.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && !major.is_empty()
        && !minor.is_empty()
        && !patch.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
        && patch.bytes().all(|b| b.is_ascii_digit())
}

/// Validates that a Minisign `trusted comment` binds `expected_tag` whenever the comment is a
/// Clustivo release comment (`"clustivo <tag> <filename>"`) or carries a `vX.Y.Z` / `tag:<val>`
/// version token, blocking cross-release manifest replay against tag-less archive assets
/// (`BUG-04`, `F-17.3`).
pub fn verify_trusted_comment_binds_tag(
    trusted_comment: &str,
    expected_tag: &str,
) -> Result<(), AppError> {
    let expected_trimmed = expected_tag.trim();
    if expected_trimmed.is_empty() {
        return Err(AppError::validation("expected release tag is empty"));
    }
    let expected_norm = normalize_release_tag(expected_trimmed);
    let tokens: Vec<&str> = trusted_comment.split_whitespace().collect();

    if tokens
        .first()
        .is_some_and(|tok| tok.eq_ignore_ascii_case("clustivo"))
    {
        let Some(comment_tag) = tokens.get(1) else {
            return Err(AppError::validation(format!(
                "minisign trusted comment is missing release tag (expected `{expected_trimmed}`)"
            )));
        };
        if normalize_release_tag(comment_tag) != expected_norm {
            return Err(AppError::validation(format!(
                "minisign trusted comment binds release tag `{comment_tag}`, expected `{expected_trimmed}`"
            )));
        }
    }

    for token in &tokens {
        if let Some(bound_tag) = token.strip_prefix("tag:") {
            if normalize_release_tag(bound_tag) != expected_norm {
                return Err(AppError::validation(format!(
                    "minisign trusted comment binds tag `{bound_tag}`, expected `{expected_trimmed}`"
                )));
            }
        } else if looks_like_version_tag_token(token)
            && normalize_release_tag(token) != expected_norm
        {
            return Err(AppError::validation(format!(
                "minisign trusted comment binds release tag `{token}`, expected `{expected_trimmed}`"
            )));
        }
    }

    Ok(())
}

/// Verifies a checksum manifest `.minisig` against `manifest_bytes` using any matching key in
/// `pubkeys` (supporting zero-downtime dual-key rotation), enforcing both filename binding and
/// optional release-tag binding (`BUG-03`, `BUG-04`).
pub fn verify_checksum_manifest_minisig_with_keys(
    manifest_bytes: &[u8],
    minisig_text: &str,
    expected_filename: &str,
    expected_tag: Option<&str>,
    pubkeys: &[MinisignPublicKey],
) -> Result<MinisignVerified, AppError> {
    if pubkeys.is_empty() {
        return Err(AppError::validation(
            "no release Minisign public key compiled in (`CLUSTIVO_RELEASE_MINISIGN_PUBKEY`)",
        ));
    }
    if manifest_bytes.is_empty() {
        return Err(AppError::validation(
            "checksum manifest is empty; refusing Minisign verification",
        ));
    }
    if minisig_text.trim().is_empty() {
        return Err(AppError::validation(
            "Minisign signature document is empty; refusing unverified update",
        ));
    }

    let parsed = MinisignSignature::parse(minisig_text)?;
    let mut matching_key_found = false;
    let mut last_err: Option<AppError> = None;
    let mut verified_result: Option<MinisignVerified> = None;

    for key in pubkeys {
        if key.key_id != parsed.key_id {
            continue;
        }
        matching_key_found = true;
        match verify_minisign_signature(key, manifest_bytes, minisig_text) {
            Ok(verified) => {
                verified_result = Some(verified);
                break;
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    let verified = match verified_result {
        Some(v) => v,
        None if matching_key_found => {
            return Err(last_err.unwrap_or_else(|| {
                AppError::validation("Ed25519 signature verification failed (strict check)")
            }));
        }
        None => {
            let expected_ids: Vec<String> =
                pubkeys.iter().map(MinisignPublicKey::key_id_hex).collect();
            return Err(AppError::validation(format!(
                "minisign key ID mismatch: expected one of [{}], got {}",
                expected_ids.join(", "),
                encode_hex(&parsed.key_id)
            )));
        }
    };

    verify_trusted_comment_binds_filename(&verified.trusted_comment, expected_filename)?;
    if let Some(tag) = expected_tag {
        verify_trusted_comment_binds_tag(&verified.trusted_comment, tag)?;
    }
    Ok(verified)
}

/// Verifies a checksum manifest `.minisig` against `manifest_bytes` enforcing BOTH filename
/// binding and optional release-tag binding (`BUG-03`, `BUG-04`), accepting either an explicit
/// `pubkey_override` string or the compiled-in rotation key set
/// ([`compiled_release_minisign_pubkeys`]).
pub fn verify_checksum_manifest_minisig_with_tag(
    manifest_bytes: &[u8],
    minisig_text: &str,
    expected_filename: &str,
    expected_tag: Option<&str>,
    pubkey_override: Option<&str>,
) -> Result<(), AppError> {
    let keys = match pubkey_override {
        Some(raw) => vec![MinisignPublicKey::parse(raw)?],
        None => compiled_release_minisign_public_keys()?,
    };
    let _ = verify_checksum_manifest_minisig_with_keys(
        manifest_bytes,
        minisig_text,
        expected_filename,
        expected_tag,
        &keys,
    )?;
    Ok(())
}

/// Verifies a checksum manifest `.minisig` against `manifest_bytes` and asserts that
/// `trusted_comment` explicitly binds `expected_filename`.
pub fn verify_checksum_manifest_minisig(
    manifest_bytes: &[u8],
    minisig_text: &str,
    expected_filename: &str,
    override_pubkey: Option<&MinisignPublicKey>,
) -> Result<MinisignVerified, AppError> {
    let keys = match override_pubkey {
        Some(pk) => vec![pk.clone()],
        None => compiled_release_minisign_public_keys()?,
    };
    verify_checksum_manifest_minisig_with_keys(
        manifest_bytes,
        minisig_text,
        expected_filename,
        None,
        &keys,
    )
}

/// Verifies `SHA256SUMS.minisig` against `manifest_bytes` using `override_pubkey` or the
/// compile-time `CLUSTIVO_RELEASE_MINISIGN_PUBKEY`, asserting that `trusted_comment` explicitly
/// binds `SHA256SUMS`. Always fails closed when a key is present.
pub fn verify_sha256sums_minisig(
    manifest_bytes: &[u8],
    minisig_text: &str,
    override_pubkey: Option<&MinisignPublicKey>,
) -> Result<MinisignVerified, AppError> {
    verify_checksum_manifest_minisig(manifest_bytes, minisig_text, "SHA256SUMS", override_pubkey)
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust RFC 7693 BLAKE2b-512 (zero external dependency)
// ---------------------------------------------------------------------------------------------

const BLAKE2B_BLOCK_LEN: usize = 128;
const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Computes an unkeyed 64-byte RFC 7693 BLAKE2b-512 digest.
#[must_use]
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0040;
    let mut t: u128 = 0;
    let mut buf = [0u8; BLAKE2B_BLOCK_LEN];
    let mut buf_len = 0usize;

    let mut rest = data;
    while !rest.is_empty() {
        if buf_len == BLAKE2B_BLOCK_LEN {
            t = t.wrapping_add(BLAKE2B_BLOCK_LEN as u128);
            blake2b_compress(&mut h, &buf, t, false);
            buf_len = 0;
        }
        let take = (BLAKE2B_BLOCK_LEN - buf_len).min(rest.len());
        buf[buf_len..buf_len + take].copy_from_slice(&rest[..take]);
        buf_len += take;
        rest = &rest[take..];
    }

    t = t.wrapping_add(buf_len as u128);
    buf[buf_len..].fill(0);
    blake2b_compress(&mut h, &buf, t, true);

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; BLAKE2B_BLOCK_LEN], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        m[i] = u64::from_le_bytes(*chunk);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for s in &BLAKE2B_SIGMA {
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust FIPS 180-4 Streaming SHA-256
// ---------------------------------------------------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Incremental (streaming) FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            sha256_compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Finalizes the FIPS 180-4 SHA-256 hash and returns the raw 32-byte digest.
    #[must_use]
    pub fn finalize_bytes(self) -> [u8; 32] {
        let mut state = self.state;
        let mut final_block = [0u8; 64];
        final_block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        final_block[self.buf_len] = 0x80;
        if self.buf_len >= 56 {
            sha256_compress(&mut state, &final_block);
            final_block = [0u8; 64];
        }
        let bit_len = self.total_len.wrapping_mul(8);
        final_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &final_block);

        let mut bytes = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        bytes
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        encode_hex(&self.finalize_bytes())
    }
}

/// Computes lowercase hex FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Constant-time-style case-insensitive SHA-256 hex digest equality check.
#[must_use]
pub fn sha256_hex_matches(actual_hex: &str, expected_hex: &str) -> bool {
    let actual = actual_hex.trim().as_bytes();
    let expected = expected_hex.trim().as_bytes();
    if actual.len() != 64
        || expected.len() != 64
        || !actual.iter().all(u8::is_ascii_hexdigit)
        || !expected.iter().all(u8::is_ascii_hexdigit)
    {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in actual.iter().zip(expected.iter()) {
        diff |= a.to_ascii_lowercase() ^ b.to_ascii_lowercase();
    }
    diff == 0
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn filename_matches(candidate: &str, asset_name: &str) -> bool {
    let cleaned = candidate.trim().trim_start_matches('*');
    if cleaned == asset_name {
        return true;
    }
    cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned) == asset_name
}

/// Parses a SHA-256 checksum document (GNU, BSD, or bare single-digest) for `asset_name`.
///
/// Fails closed (`None`) if the manifest contains conflicting digests for the same `asset_name`.
#[must_use]
pub fn parse_sha256_checksum(raw: &str, asset_name: &str) -> Option<String> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        return None;
    }
    let mut matched_hash: Option<String> = None;
    for line in &lines {
        let candidate_hash = if let Some(rest) = line
            .strip_prefix("SHA256 (")
            .or_else(|| line.strip_prefix("sha256 ("))
            && let Some((name_part, hash_part)) = rest.split_once(") =")
        {
            let hash = hash_part.trim();
            (filename_matches(name_part, asset_name) && is_sha256_hex(hash))
                .then(|| hash.to_ascii_lowercase())
        } else {
            let mut parts = line.split_whitespace();
            if let Some(first) = parts.next()
                && is_sha256_hex(first)
                && let Some(second) = parts.next()
                && filename_matches(second, asset_name)
            {
                Some(first.to_ascii_lowercase())
            } else {
                None
            }
        };

        if let Some(hash) = candidate_hash {
            if let Some(ref prev) = matched_hash {
                if prev != &hash {
                    // Fail closed on conflicting duplicate checksum entries.
                    return None;
                }
            } else {
                matched_hash = Some(hash);
            }
        }
    }
    if matched_hash.is_some() {
        return matched_hash;
    }
    if lines.len() == 1 {
        let mut parts = lines[0].split_whitespace();
        if let Some(only) = parts.next()
            && parts.next().is_none()
            && is_sha256_hex(only)
        {
            return Some(only.to_ascii_lowercase());
        }
    }
    None
}

/// Streams `reader` into `writer` while computing SHA-256, enforcing `max_bytes` & `cancel`.
pub fn copy_hashing<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    max_bytes: u64,
    cancel: &CancellationToken,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<(u64, String), AppError> {
    let mut hasher = Sha256Hasher::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AppError::from(err)),
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(AppError::validation(format!(
                "update download exceeds {max_bytes} byte limit"
            )));
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        on_bytes(total);
    }
    writer.flush()?;
    Ok((total, hasher.finalize_hex()))
}

/// Fail-closed verification of streamed download size (bounded by 512 MiB) and SHA-256 digest.
pub fn verify_download(
    asset_name: &str,
    actual_bytes: u64,
    actual_sha256: &str,
    expected_size: Option<u64>,
    expected_sha256: &str,
) -> Result<(), AppError> {
    if actual_bytes == 0 {
        return Err(AppError::validation(format!(
            "downloaded update `{asset_name}` is empty"
        )));
    }
    if actual_bytes > MAX_SELF_UPDATE_DOWNLOAD_BYTES {
        return Err(AppError::validation(format!(
            "downloaded update `{asset_name}` exceeds {MAX_SELF_UPDATE_DOWNLOAD_BYTES} byte limit"
        )));
    }
    if let Some(size) = expected_size
        && size != actual_bytes
    {
        return Err(AppError::validation(format!(
            "size mismatch for `{asset_name}`: expected {size} bytes, got {actual_bytes}"
        )));
    }
    if !sha256_hex_matches(actual_sha256, expected_sha256) {
        return Err(AppError::validation(format!(
            "SHA-256 verification failed for `{asset_name}`: expected {}, got {actual_sha256}",
            expected_sha256.trim().to_ascii_lowercase()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Safe Pure-Rust Streaming Archive Extraction & Binary / Bundle Magic Validation
// ---------------------------------------------------------------------------------------------

/// Returns `true` if an archive entry path attempts traversal, absolute escape, option injection,
/// Windows drive escape, or contains control characters.
#[must_use]
pub fn has_unsafe_archive_path(entry_path: &str) -> bool {
    if entry_path.chars().any(char::is_control) {
        return true;
    }
    let trimmed = entry_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('-')
    {
        return true;
    }
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return true;
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    Path::new(trimmed).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn entry_matches_binary_name(entry_path: &str, expected_bin_name: &str) -> bool {
    let trimmed = entry_path.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return false;
    }
    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    file_name == expected_bin_name || file_name == format!("{expected_bin_name}.exe")
}

/// Validates and streams `expected_bin_name` from an on-disk `.tar.xz`, `.tar.gz`, `.tar`,
/// `.zip`, or raw binary payload directly to `dest_path` (rejecting zip-slip, symlinks,
/// hardlinks, and zip bombs > `MAX_UPDATE_ARCHIVE_BYTES`).
pub fn extract_binary_from_archive_file_to_path(
    archive_path: &Path,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), AppError> {
    let meta = std::fs::symlink_metadata(archive_path)?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err(AppError::validation("downloaded update payload is empty"));
    }

    let lower = asset_name.trim().to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        let decoder = flate2::read::MultiGzDecoder::new(file);
        return extract_tar_binary_to_path(decoder, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        let decoder = lzma_rust2::XzReader::new(file, true);
        return extract_tar_binary_to_path(decoder, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".tar") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        return extract_tar_binary_to_path(file, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".zip") {
        let file = std::fs::File::open(archive_path)?;
        return extract_zip_binary_reader_to_path(file, asset_name, expected_bin_name, dest_path);
    }

    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    if meta.len() > max_bytes {
        return Err(AppError::validation(format!(
            "payload `{asset_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    let src = std::fs::File::open(archive_path)?;
    copy_bounded_entry_to_path(src, asset_name, asset_name, dest_path)
}

fn copy_bounded_entry_to_path<R: Read>(
    reader: R,
    entry_label: &str,
    asset_name: &str,
    dest_path: &Path,
) -> Result<(), AppError> {
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut out = open_opts.open(dest_path).map_err(|err| {
        AppError::validation(format!(
            "refusing to create extraction target `{}` (may already exist or be a symlink): {err}",
            dest_path.display()
        ))
    })?;
    let mut limited = reader.take(max_bytes + 1);
    let copied = match std::io::copy(&mut limited, &mut out) {
        Ok(n) => n,
        Err(err) => {
            drop(out);
            drop(std::fs::remove_file(dest_path));
            return Err(AppError::validation(format!(
                "failed extracting `{entry_label}` from `{asset_name}`: {err}"
            )));
        }
    };
    if copied > max_bytes {
        drop(out);
        drop(std::fs::remove_file(dest_path));
        return Err(AppError::validation(format!(
            "extracted binary `{entry_label}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    if copied == 0 {
        drop(out);
        drop(std::fs::remove_file(dest_path));
        return Err(AppError::validation(format!(
            "extracted binary `{entry_label}` is empty"
        )));
    }
    out.flush()?;
    Ok(())
}

fn extract_tar_binary_to_path<R: Read>(
    reader: R,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), AppError> {
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let limited = reader.take(max_bytes + 1);
    let mut archive = tar::Archive::new(limited);
    let mut extracted = false;
    let mut entry_count: usize = 0;

    let scan_res: Result<(), AppError> = (|| {
        let entries = archive.entries().map_err(|e| {
            AppError::validation(format!("failed to read tar archive `{asset_name}`: {e}"))
        })?;
        for entry_res in entries {
            entry_count += 1;
            if entry_count > MAX_ARCHIVE_ENTRIES {
                return Err(AppError::validation(format!(
                    "refusing tar archive `{asset_name}` exceeding {MAX_ARCHIVE_ENTRIES} entries"
                )));
            }
            let entry = entry_res.map_err(|e| {
                AppError::validation(format!(
                    "failed to read tar entry in `{asset_name}` (or exceeded {MAX_UPDATE_ARCHIVE_BYTES} byte limit): {e}"
                ))
            })?;
            let path_str = entry
                .path()
                .map_err(|e| {
                    AppError::validation(format!(
                        "invalid path in update archive `{asset_name}`: {e}"
                    ))
                })?
                .to_string_lossy()
                .into_owned();
            if has_unsafe_archive_path(&path_str) {
                return Err(AppError::validation(format!(
                    "refusing update archive with unsafe path entry `{path_str}`"
                )));
            }
            let entry_type = entry.header().entry_type();
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                return Err(AppError::validation(format!(
                    "refusing update archive containing link entry `{path_str}`"
                )));
            }
            if entry_type.is_file() && entry_matches_binary_name(&path_str, expected_bin_name) {
                if extracted {
                    return Err(AppError::validation(format!(
                        "refusing ambiguous tar archive `{asset_name}` with multiple `{expected_bin_name}` entries"
                    )));
                }
                copy_bounded_entry_to_path(entry, &path_str, asset_name, dest_path)?;
                extracted = true;
            }
        }
        Ok(())
    })();

    if let Err(err) = scan_res {
        if extracted {
            drop(std::fs::remove_file(dest_path));
        }
        return Err(err);
    }

    if archive.into_inner().limit() == 0 {
        if extracted {
            drop(std::fs::remove_file(dest_path));
        }
        return Err(AppError::validation(format!(
            "decompressed update archive `{asset_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }

    if !extracted {
        return Err(AppError::not_found(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        )));
    }
    Ok(())
}

fn extract_zip_binary_reader_to_path<R: Read + std::io::Seek>(
    reader: R,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), AppError> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| {
        AppError::validation(format!("failed to open zip archive `{asset_name}`: {e}"))
    })?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(AppError::validation(format!(
            "refusing zip archive `{asset_name}` with {} entries (max {MAX_ARCHIVE_ENTRIES})",
            archive.len()
        )));
    }
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let mut matched_index: Option<usize> = None;

    for idx in 0..archive.len() {
        let file = archive.by_index(idx).map_err(|e| {
            AppError::validation(format!("failed reading zip entry in `{asset_name}`: {e}"))
        })?;
        let name = file
            .name()
            .map_err(|e| {
                AppError::validation(format!("invalid zip entry name in `{asset_name}`: {e}"))
            })?
            .into_owned();
        if has_unsafe_archive_path(&name) {
            return Err(AppError::validation(format!(
                "refusing zip archive with unsafe path entry `{name}`"
            )));
        }
        if file.is_symlink() {
            return Err(AppError::validation(format!(
                "refusing zip archive containing symlink entry `{name}`"
            )));
        }
        if file.is_file() && entry_matches_binary_name(&name, expected_bin_name) {
            if matched_index.is_some() {
                return Err(AppError::validation(format!(
                    "refusing ambiguous zip archive `{asset_name}` with multiple `{expected_bin_name}` entries"
                )));
            }
            matched_index = Some(idx);
        }
    }

    let target_idx = matched_index.ok_or_else(|| {
        AppError::not_found(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        ))
    })?;

    let file = archive.by_index(target_idx).map_err(|e| {
        AppError::validation(format!("failed reading zip entry in `{asset_name}`: {e}"))
    })?;
    let target_name = file
        .name()
        .map_err(|e| {
            AppError::validation(format!("invalid zip entry name in `{asset_name}`: {e}"))
        })?
        .into_owned();
    if file.size() > max_bytes {
        return Err(AppError::validation(format!(
            "extracted binary `{target_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    copy_bounded_entry_to_path(file, &target_name, asset_name, dest_path)
}

/// Returns `true` if `head` begins with the ELF magic (`\x7FELF`).
#[must_use]
pub fn is_elf_payload(head: &[u8]) -> bool {
    head.starts_with(b"\x7FELF")
}

/// Returns `true` if `head` begins with the Windows PE/MZ header (`MZ`).
#[must_use]
pub fn is_pe_payload(head: &[u8]) -> bool {
    head.starts_with(b"MZ")
}

/// Returns `true` if `head` begins with a Mach-O or Mach-O Universal/Fat magic header.
#[must_use]
pub fn is_macho_payload(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    matches!(
        magic,
        0xfeed_face | 0xcefa_edfe | 0xfeed_facf | 0xcffa_edfe | 0xcafe_babe | 0xbeba_feca
    )
}

/// Returns `true` if `head` begins with the Windows MSI OLE compound-file magic.
#[must_use]
pub fn is_msi_payload(head: &[u8]) -> bool {
    head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

/// Reads up to `n` leading bytes of `path`.
pub fn read_file_head(path: &Path, n: usize) -> Result<Vec<u8>, AppError> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(k) => filled += k,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AppError::from(err)),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Validates a macOS `.app` bundle directory: non-symlink directory, non-empty regular
/// `Contents/MacOS/<exe_name>`, and readable `CFBundleIdentifier == expected_id`.
pub fn validate_app_bundle(
    bundle: &Path,
    exe_name: &str,
    expected_id: &str,
) -> Result<(), AppError> {
    let meta = std::fs::symlink_metadata(bundle)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(AppError::validation(format!(
            "`{}` is not a real .app bundle directory",
            bundle.display()
        )));
    }
    let exe = bundle.join("Contents").join("MacOS").join(exe_name);
    let exe_meta = std::fs::symlink_metadata(&exe).map_err(|_| {
        AppError::validation(format!(
            "bundle `{}` is missing Contents/MacOS/{exe_name}",
            bundle.display()
        ))
    })?;
    if !exe_meta.file_type().is_file() || exe_meta.len() == 0 {
        return Err(AppError::validation(format!(
            "bundle executable `{}` is not a non-empty regular file",
            exe.display()
        )));
    }
    let plist_path = bundle.join("Contents").join("Info.plist");
    let id = read_plist_string_from_file(&plist_path, "CFBundleIdentifier").ok_or_else(|| {
        AppError::validation(format!(
            "bundle `{}` has no readable CFBundleIdentifier",
            bundle.display()
        ))
    })?;
    let expected = if expected_id.trim().is_empty() {
        CLUSTIVO_BUNDLE_ID
    } else {
        expected_id
    };
    if id != expected {
        return Err(AppError::new(
            ErrorKind::Validation,
            format!("bundle identifier mismatch: expected `{expected}`, found `{id}`"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Strict Hex & Canonical RFC 4648 Base64 helpers
// ---------------------------------------------------------------------------------------------

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, AppError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(4) {
        return Err(AppError::validation(
            "base64 input must be non-empty and 4-character aligned",
        ));
    }
    let bytes = trimmed.as_bytes();
    let total_quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(total_quads * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == total_quads;
        let a = b64_val(quad[0])?;
        let b = b64_val(quad[1])?;
        match (quad[2], quad[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0f) != 0 {
                    return Err(AppError::validation("invalid base64 `==` padding"));
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_ch, b'=') => {
                let c = b64_val(c_ch)?;
                if !is_last || (c & 0x03) != 0 {
                    return Err(AppError::validation("invalid base64 `=` padding"));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) => {
                return Err(AppError::validation("malformed base64 padding"));
            }
            (c_ch, d_ch) => {
                let c = b64_val(c_ch)?;
                let d = b64_val(d_ch)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, AppError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(AppError::validation(format!(
            "invalid base64 byte 0x{byte:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minisign_ed_and_prehashed_verify_and_reject_tamper_wrong_comment_wrong_key() {
        let kp = Ed25519Keypair::from_seed_bytes([0x42; 32]);
        let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let pubkey_str = pubkey.to_minisign_string();
        assert!(pubkey_str.starts_with("RW"));
        assert_eq!(MinisignPublicKey::parse(&pubkey_str).unwrap(), pubkey);

        let manifest = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo-gui-x86_64-unknown-linux-gnu.tar.xz\n";

        for alg in [
            MinisignAlgorithm::LegacyEd,
            MinisignAlgorithm::PrehashedBlake2b,
        ] {
            let sig = sign_minisig_document(
                &kp,
                key_id,
                alg,
                manifest,
                "clustivo test",
                "timestamp:1760000000\tfile:SHA256SUMS",
            );
            let verified = verify_sha256sums_minisig(manifest, &sig, Some(&pubkey)).unwrap();
            assert_eq!(verified.algorithm, alg);
            assert!(verified.trusted_comment.contains("SHA256SUMS"));

            // Tampered manifest fails closed
            let tampered_manifest = b"0000000000000000000000000000000000000000000000000000000000000000  clustivo-gui-x86_64-unknown-linux-gnu.tar.xz\n";
            assert!(verify_sha256sums_minisig(tampered_manifest, &sig, Some(&pubkey)).is_err());

            // Tampered trusted comment fails closed (global signature check)
            let tampered_comment = sig.replace("file:SHA256SUMS", "file:EVILSUMS");
            assert_ne!(tampered_comment, sig);
            assert!(verify_sha256sums_minisig(manifest, &tampered_comment, Some(&pubkey)).is_err());

            // Deterministic signature byte flip fails closed
            let mut lines: Vec<String> = sig.lines().map(ToOwned::to_owned).collect();
            let flipped = if lines[1].starts_with('A') { 'B' } else { 'A' };
            lines[1].replace_range(0..1, &flipped.to_string());
            let tampered_sig = format!("{}\n", lines.join("\n"));
            assert_ne!(tampered_sig, sig);
            assert!(verify_sha256sums_minisig(manifest, &tampered_sig, Some(&pubkey)).is_err());

            // Wrong public key fails closed
            let other_kp = Ed25519Keypair::from_seed_bytes([0x99; 32]);
            let other_pk = MinisignPublicKey::from_parts(key_id, other_kp.public_key());
            assert!(verify_sha256sums_minisig(manifest, &sig, Some(&other_pk)).is_err());
        }
    }

    #[test]
    fn sha256_nist_vectors_and_checksum_parser() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_hex_matches(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        ));
        assert!(!sha256_hex_matches("bad", "bad"));

        let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo-gui-x86_64-unknown-linux-gnu.tar.xz\n";
        assert_eq!(
            parse_sha256_checksum(sums, "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // Conflicting duplicate entries for the same asset must fail closed
        let conflicting = concat!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo.tar.xz\n",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  clustivo.tar.xz\n"
        );
        assert_eq!(parse_sha256_checksum(conflicting, "clustivo.tar.xz"), None);
        // Identical duplicate entries still succeed
        let identical_dup = concat!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo.tar.xz\n",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  dist/clustivo.tar.xz\n"
        );
        assert_eq!(
            parse_sha256_checksum(identical_dup, "clustivo.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(
            verify_download(
                "a.tar.xz",
                3,
                &sha256_hex(b"abc"),
                Some(3),
                &sha256_hex(b"abc")
            )
            .is_ok()
        );
        assert!(
            verify_download(
                "a.tar.xz",
                3,
                &sha256_hex(b"abc"),
                Some(4),
                &sha256_hex(b"abc")
            )
            .is_err()
        );
    }

    #[test]
    fn archive_extraction_supports_tar_xz_tar_gz_zip_and_rejects_zipslip_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = b"\x7FELF_CLUSTIVO_V2";

        // 1. Build a valid .tar.xz
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "clustivo-dist/clustivo", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut xz_buf = Vec::new();
        {
            let mut xz =
                lzma_rust2::XzWriter::new(&mut xz_buf, lzma_rust2::XzOptions::default()).unwrap();
            xz.write_all(&tar_buf).unwrap();
            xz.finish().unwrap();
        }
        let xz_path = tmp
            .path()
            .join("clustivo-gui-x86_64-unknown-linux-gnu.tar.xz");
        std::fs::write(&xz_path, &xz_buf).unwrap();
        let out_xz = tmp.path().join("out-xz");
        extract_binary_from_archive_file_to_path(&xz_path, "clustivo.tar.xz", "clustivo", &out_xz)
            .unwrap();
        assert_eq!(std::fs::read(&out_xz).unwrap(), payload);

        // 2. Reject tar containing symlink entry
        let mut sym_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut sym_tar);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "clustivo", &payload[..])
                .unwrap();
            let mut sym = tar::Header::new_gnu();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_mode(0o777);
            sym.set_link_name("/etc/passwd").unwrap();
            sym.set_cksum();
            builder.append_data(&mut sym, "evil_link", &[][..]).unwrap();
            builder.finish().unwrap();
        }
        let sym_path = tmp.path().join("evil.tar");
        std::fs::write(&sym_path, &sym_tar).unwrap();
        assert!(
            extract_binary_from_archive_file_to_path(
                &sym_path,
                "evil.tar",
                "clustivo",
                &tmp.path().join("out-sym")
            )
            .is_err()
        );

        // 3. Valid .zip and zip-slip rejection
        let zip_path = tmp.path().join("clustivo.zip");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("clustivo.exe", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"MZ_CLUSTIVO_V2").unwrap();
            zw.finish().unwrap();
        }
        let out_zip = tmp.path().join("out-zip");
        extract_binary_from_archive_file_to_path(&zip_path, "clustivo.zip", "clustivo", &out_zip)
            .unwrap();
        assert_eq!(std::fs::read(&out_zip).unwrap(), b"MZ_CLUSTIVO_V2");

        let evil_zip_path = tmp.path().join("zipslip.zip");
        {
            let f = std::fs::File::create(&evil_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../evil.exe", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"MZ_EVIL").unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_binary_from_archive_file_to_path(
                &evil_zip_path,
                "zipslip.zip",
                "evil",
                &tmp.path().join("out-evil")
            )
            .is_err()
        );

        assert!(has_unsafe_archive_path("../clustivo"));
        assert!(has_unsafe_archive_path("/usr/bin/clustivo"));
        assert!(has_unsafe_archive_path("-rf"));
        assert!(has_unsafe_archive_path("C:\\Windows\\evil.exe"));
        assert!(!has_unsafe_archive_path("clustivo-gui/clustivo"));
    }

    #[test]
    fn binary_magic_and_app_bundle_validators() {
        assert!(is_elf_payload(b"\x7FELF\x02\x01"));
        assert!(is_pe_payload(b"MZ\x90\x00"));
        assert!(is_macho_payload(&[0xcf, 0xfa, 0xed, 0xfe]));
        assert!(is_msi_payload(&[
            0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1
        ]));

        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Clustivo.app");
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(app.join("Contents/MacOS/clustivo"), b"macho").unwrap();
        std::fs::write(
            app.join("Contents/Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>dev.clustivo.app</string></dict></plist>",
        )
        .unwrap();
        assert!(validate_app_bundle(&app, "clustivo", CLUSTIVO_BUNDLE_ID).is_ok());
        assert!(validate_app_bundle(&app, "clustivo", "com.evil.app").is_err());
    }

    #[test]
    fn release_minisign_pubkey_resolution_prefers_env_then_default_fallback() {
        assert_eq!(
            resolve_release_minisign_pubkey_str(Some("  RWenvkey  "), Some("RWdefault")),
            Some("RWenvkey")
        );
        assert_eq!(
            resolve_release_minisign_pubkey_str(Some("   "), Some("  RWdefault  ")),
            Some("RWdefault")
        );
        assert_eq!(
            resolve_release_minisign_pubkey_str(None, Some("RWdefault")),
            Some("RWdefault")
        );
        assert_eq!(resolve_release_minisign_pubkey_str(None, None), None);
    }

    #[test]
    fn verify_sha256sums_minisig_rejects_mismatched_trusted_comment_filename() {
        let kp = Ed25519Keypair::from_seed_bytes([0x55; 32]);
        let key_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let manifest =
            b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo.tar.xz\n";

        // Valid standard minisign file:SHA256SUMS binding passes
        let valid_file_kv = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "timestamp:1760000000\tfile:SHA256SUMS\thashed",
        );
        assert!(verify_sha256sums_minisig(manifest, &valid_file_kv, Some(&pubkey)).is_ok());

        // Valid release.yml custom trusted comment format passes
        let valid_release_fmt = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.2.0 SHA256SUMS",
        );
        assert!(verify_sha256sums_minisig(manifest, &valid_release_fmt, Some(&pubkey)).is_ok());

        // Cryptographically valid signatures with mismatched or missing filename binding MUST fail
        for bad_comment in [
            "timestamp:1760000000\tfile:OTHER_FILE",
            "timestamp:1760000000\tfile:SHA256SUMS.evil",
            "timestamp:1760000000\tfile:other.bin\tSHA256SUMS",
            "timestamp:1760000000",
            "clustivo v0.2.0 OTHER",
            "clustivo v0.2.0 SHA256SUMS_OTHER",
        ] {
            let bad_sig = sign_minisig_document(
                &kp,
                key_id,
                MinisignAlgorithm::PrehashedBlake2b,
                manifest,
                "clustivo",
                bad_comment,
            );
            let err = verify_sha256sums_minisig(manifest, &bad_sig, Some(&pubkey))
                .expect_err(&format!("must reject trusted comment `{bad_comment}`"));
            assert!(
                err.message.contains("trusted comment"),
                "unexpected error for `{bad_comment}`: {err}"
            );
        }
    }

    #[test]
    fn archive_extraction_rejects_duplicate_binary_entries_excessive_entry_count_and_existing_symlink()
     {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Duplicate binary entries in tar must fail closed
        let mut dup_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut dup_tar);
            for path in ["a/clustivo", "b/clustivo"] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(4);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, path, &b"\x7FELF"[..])
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let dup_tar_path = tmp.path().join("dup.tar");
        std::fs::write(&dup_tar_path, &dup_tar).unwrap();
        let dup_tar_out = tmp.path().join("out-dup-tar");
        let err = extract_binary_from_archive_file_to_path(
            &dup_tar_path,
            "dup.tar",
            "clustivo",
            &dup_tar_out,
        )
        .unwrap_err();
        assert!(err.message.contains("multiple"), "got: {err}");
        assert!(!dup_tar_out.exists());

        // 2. Duplicate binary entries in zip must fail closed
        let dup_zip_path = tmp.path().join("dup.zip");
        {
            let f = std::fs::File::create(&dup_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            for path in ["a/clustivo", "b/clustivo"] {
                zw.start_file(path, zip::write::SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(b"MZ_BIN").unwrap();
            }
            zw.finish().unwrap();
        }
        let err = extract_binary_from_archive_file_to_path(
            &dup_zip_path,
            "dup.zip",
            "clustivo",
            &tmp.path().join("out-dup-zip"),
        )
        .unwrap_err();
        assert!(err.message.contains("multiple"), "got: {err}");

        // 3. Excessive entry count (> MAX_ARCHIVE_ENTRIES) in zip must fail closed
        let huge_zip_path = tmp.path().join("many.zip");
        {
            let f = std::fs::File::create(&huge_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for i in 0..=MAX_ARCHIVE_ENTRIES {
                zw.start_file(format!("f{i}.txt"), opts).unwrap();
            }
            zw.finish().unwrap();
        }
        let err = extract_binary_from_archive_file_to_path(
            &huge_zip_path,
            "many.zip",
            "clustivo",
            &tmp.path().join("out-many-zip"),
        )
        .unwrap_err();
        assert!(err.message.contains("entries"), "got: {err}");

        // 4. Existing target / symlink at dest_path must fail closed without overwriting target
        let good_zip_path = tmp.path().join("good.zip");
        {
            let f = std::fs::File::create(&good_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("clustivo", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"\x7FELF_NEW").unwrap();
            zw.finish().unwrap();
        }
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        #[cfg(unix)]
        {
            let symlink_dest = tmp.path().join("out-symlink");
            std::os::unix::fs::symlink(&victim, &symlink_dest).unwrap();
            assert!(
                extract_binary_from_archive_file_to_path(
                    &good_zip_path,
                    "good.zip",
                    "clustivo",
                    &symlink_dest,
                )
                .is_err()
            );
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        }
        // Existing regular file at dest_path also fails closed via create_new(true)
        assert!(
            extract_binary_from_archive_file_to_path(
                &good_zip_path,
                "good.zip",
                "clustivo",
                &victim,
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
    }

    #[test]
    fn verify_checksum_manifest_minisig_with_tag_supports_dynamic_filename_and_blocks_replay() {
        let kp = Ed25519Keypair::from_seed_bytes([0x61; 32]);
        let key_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let pubkey_str = pubkey.to_minisign_string();
        let manifest = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo-gui-x86_64-unknown-linux-gnu.tar.xz\n";

        // Dynamic checksum filename `sha256.sum` with matching Clustivo release tag passes
        let sig_sha256_sum = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.2.0 sha256.sum",
        );
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &sig_sha256_sum,
                "sha256.sum",
                Some("v0.2.0"),
                Some(&pubkey_str),
            )
            .is_ok()
        );
        // Normalized tag without leading 'v' also matches
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &sig_sha256_sum,
                "sha256.sum",
                Some("0.2.0"),
                Some(&pubkey_str),
            )
            .is_ok()
        );
        // Wrong filename fails closed even when tag matches
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &sig_sha256_sum,
                "SHA256SUMS",
                Some("v0.2.0"),
                Some(&pubkey_str),
            )
            .is_err()
        );

        // Cross-release replay: valid v0.1.0 signature presented for target v0.2.0 MUST fail
        let old_release_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.1.0 SHA256SUMS",
        );
        let replay_err = verify_checksum_manifest_minisig_with_tag(
            manifest,
            &old_release_sig,
            "SHA256SUMS",
            Some("v0.2.0"),
            Some(&pubkey_str),
        )
        .expect_err("must reject cross-release manifest replay");
        assert!(
            replay_err.message.contains("release tag"),
            "unexpected error: {replay_err}"
        );

        // Clustivo comment missing tag token MUST fail when expected_tag is Some
        let missing_tag_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo SHA256SUMS",
        );
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &missing_tag_sig,
                "SHA256SUMS",
                Some("v0.2.0"),
                Some(&pubkey_str),
            )
            .is_err()
        );

        // Non-Clustivo comment with an embedded mismatched vX.Y.Z token MUST fail
        let mismatched_semver_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "timestamp:1760000000\tfile:SHA256SUMS\tv0.1.0",
        );
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &mismatched_semver_sig,
                "SHA256SUMS",
                Some("v0.2.0"),
                Some(&pubkey_str),
            )
            .is_err()
        );

        // Non-Clustivo standard minisign comment without a version token still passes filename binding
        let generic_minisign_sig = sign_minisig_document(
            &kp,
            key_id,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "timestamp:1760000000\tfile:SHA256SUMS\thashed",
        );
        assert!(
            verify_checksum_manifest_minisig_with_tag(
                manifest,
                &generic_minisign_sig,
                "SHA256SUMS",
                Some("v0.2.0"),
                Some(&pubkey_str),
            )
            .is_ok()
        );
    }

    #[test]
    fn dual_key_rotation_resolves_and_verifies_both_active_and_next_keys() {
        let kp_old = Ed25519Keypair::from_seed_bytes([0x21; 32]);
        let key_id_old = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
        let pk_old = MinisignPublicKey::from_parts(key_id_old, kp_old.public_key());

        let kp_new = Ed25519Keypair::from_seed_bytes([0x22; 32]);
        let key_id_new = [0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8];
        let pk_new = MinisignPublicKey::from_parts(key_id_new, kp_new.public_key());

        let kp_rogue = Ed25519Keypair::from_seed_bytes([0x23; 32]);
        let key_id_rogue = [0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8];

        let old_str = pk_old.to_minisign_string();
        let new_str = pk_new.to_minisign_string();
        let resolved = resolve_release_minisign_pubkeys(
            Some(&old_str),
            Some(&old_str),
            &["  ", &new_str, &old_str],
        );
        assert_eq!(resolved, vec![old_str, new_str]);
        let rotation_keys: Vec<MinisignPublicKey> = resolved
            .iter()
            .map(|s| MinisignPublicKey::parse(s).unwrap())
            .collect();

        let manifest = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  clustivo-gui-x86_64-unknown-linux-gnu.tar.xz\n";

        let sig_old = sign_minisig_document(
            &kp_old,
            key_id_old,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.2.0 SHA256SUMS",
        );
        let sig_new = sign_minisig_document(
            &kp_new,
            key_id_new,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.3.0 SHA256SUMS",
        );
        let sig_rogue = sign_minisig_document(
            &kp_rogue,
            key_id_rogue,
            MinisignAlgorithm::PrehashedBlake2b,
            manifest,
            "clustivo",
            "clustivo v0.3.0 SHA256SUMS",
        );

        assert!(
            verify_checksum_manifest_minisig_with_keys(
                manifest,
                &sig_old,
                "SHA256SUMS",
                Some("v0.2.0"),
                &rotation_keys,
            )
            .is_ok()
        );
        assert!(
            verify_checksum_manifest_minisig_with_keys(
                manifest,
                &sig_new,
                "SHA256SUMS",
                Some("v0.3.0"),
                &rotation_keys,
            )
            .is_ok()
        );
        let err = verify_checksum_manifest_minisig_with_keys(
            manifest,
            &sig_rogue,
            "SHA256SUMS",
            Some("v0.3.0"),
            &rotation_keys,
        )
        .expect_err("rogue key must be rejected");
        assert!(
            err.message.contains("key ID mismatch"),
            "unexpected error: {err}"
        );
    }
}

//! Encrypted offline `.clustivo-case` incident bundle I/O (`P2-3`) and bounded local file reads.
//!
//! Security invariants:
//! - Passphrase-based AEAD uses audited pure-Rust `age v0.13` (`scrypt` + `ChaCha20-Poly1305`)
//!   with `max_work_factor = 22` on decrypt to prevent memory/CPU DoS on untrusted files.
//! - Passphrases are accepted only via [`RedactedSecret`], copied into `age::secrecy::SecretString`
//!   (zeroized on drop), and NEVER logged, persisted, or included in error messages.
//! - Export fails closed unless `secrets_excluded == true`, `snapshot.read_only == true`, zero
//!   Kubernetes `Secret` records remain in `snapshot.resources_by_kind`, magic/schema match, and
//!   passphrase meets [`MIN_CASE_PASSPHRASE_LEN`].
//! - Import verifies the full AEAD stream before any gzip decompression, caps encrypted input at
//!   [`MAX_CASE_FILE_BYTES`] (`32 MiB`), caps decompressed JSON at [`MAX_CASE_UNCOMPRESSED_BYTES`]
//!   (`64 MiB`, zip-bomb guard via `take(MAX + 1)`), rejects symlinks and non-regular files, and
//!   unconditionally forces `snapshot.read_only = true` on return.
//! - File writes are atomic (sibling temp file + `sync_all` + rename) with `0o600` permissions on
//!   Unix and refuse symlink targets / symlinked parent directories.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use age::secrecy::SecretString;
use clustivo_types::{
    AppError, CASE_BUNDLE_FORMAT_MAGIC, CASE_BUNDLE_SCHEMA_VERSION, ErrorKind, IncidentCaseBundle,
    RedactedSecret,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use zeroize::Zeroizing;

use crate::os_utils::write_export_file_atomic;
use crate::paths::enforce_private_file_permissions;

/// Maximum allowed size of an encrypted `.clustivo-case` file on disk (`32 MiB`).
pub const MAX_CASE_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum allowed size of decompressed `.clustivo-case` JSON (`64 MiB`, zip-bomb defense).
pub const MAX_CASE_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum allowed size of a local Cloud Billing CSV file (`32 MiB`).
pub const MAX_BILLING_CSV_BYTES: u64 = 32 * 1024 * 1024;

/// Minimum passphrase length required when exporting a `.clustivo-case` bundle.
pub const MIN_CASE_PASSPHRASE_LEN: usize = 8;

/// Maximum accepted `age` scrypt work factor (`N = 2^22`) when opening untrusted bundles.
pub const MAX_AGE_SCRYPT_WORK_FACTOR: u8 = 22;

/// Canonical file extension for encrypted offline incident case bundles.
pub const CASE_FILE_EXTENSION: &str = "clustivo-case";

/// Reads a local regular non-symlink file into memory, strictly rejecting symlinks, directories,
/// special files, and files larger than `max_bytes` (including TOCTOU growth via `take(max + 1)`).
pub fn read_bounded_local_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AppError> {
    let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => {
            AppError::not_found(format!("file not found: `{}`", path.display()))
        }
        _ => AppError::storage(format!("failed inspecting `{}`: {e}", path.display())),
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing to read symlink `{}`",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "refusing to read non-regular file `{}`",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(AppError::validation(format!(
            "file `{}` ({} bytes) exceeds maximum allowed size of {max_bytes} bytes",
            path.display(),
            meta.len()
        )));
    }

    let file = fs::File::open(path)
        .map_err(|e| AppError::storage(format!("failed opening `{}`: {e}", path.display())))?;
    let initial_cap = usize::try_from(meta.len().min(max_bytes).min(1024 * 1024)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| AppError::storage(format!("failed reading `{}`: {e}", path.display())))?;

    if (buf.len() as u64) > max_bytes {
        return Err(AppError::validation(format!(
            "file `{}` exceeded maximum allowed size of {max_bytes} bytes while reading",
            path.display()
        )));
    }
    Ok(buf)
}

/// Validates bundle metadata and safety invariants before serialization and encryption.
fn validate_bundle_for_seal(bundle: &IncidentCaseBundle) -> Result<(), AppError> {
    if bundle.format_magic != CASE_BUNDLE_FORMAT_MAGIC {
        return Err(AppError::validation(format!(
            "invalid case bundle format magic: expected `{CASE_BUNDLE_FORMAT_MAGIC}`"
        )));
    }
    if bundle.schema_version != CASE_BUNDLE_SCHEMA_VERSION {
        return Err(AppError::validation(format!(
            "unsupported case bundle schema version: {} (expected {CASE_BUNDLE_SCHEMA_VERSION})",
            bundle.schema_version
        )));
    }
    if !bundle.redaction_report.secrets_excluded {
        return Err(AppError::validation(
            "refusing to seal incident case bundle without secrets_excluded = true",
        ));
    }
    if !bundle.snapshot.read_only {
        return Err(AppError::validation(
            "refusing to seal incident case bundle whose snapshot is not marked read_only",
        ));
    }
    for (canonical_key, records) in &bundle.snapshot.resources_by_kind {
        let key_kind = canonical_key.rsplit('/').next().unwrap_or(canonical_key);
        if key_kind.eq_ignore_ascii_case("secret") && !records.is_empty() {
            return Err(AppError::validation(
                "refusing to seal incident case bundle containing Kubernetes Secret objects",
            ));
        }
        if records.iter().any(|rec| {
            rec.key.kind.kind.eq_ignore_ascii_case("secret")
                || rec.key.kind.plural.eq_ignore_ascii_case("secrets")
        }) {
            return Err(AppError::validation(
                "refusing to seal incident case bundle containing Kubernetes Secret records",
            ));
        }
    }
    Ok(())
}

/// Compresses and encrypts `bundle` as an `age-encryption.org/v1` scrypt passphrase payload.
pub fn seal_case_bundle_bytes(
    bundle: &IncidentCaseBundle,
    passphrase: &RedactedSecret,
) -> Result<Vec<u8>, AppError> {
    let raw_pass = passphrase.expose_secret();
    if raw_pass.is_empty() {
        return Err(AppError::validation(
            "case bundle passphrase must not be empty",
        ));
    }
    if raw_pass.chars().count() < MIN_CASE_PASSPHRASE_LEN {
        return Err(AppError::validation(format!(
            "case bundle passphrase must be at least {MIN_CASE_PASSPHRASE_LEN} characters"
        )));
    }

    let recipient = age::scrypt::Recipient::new(SecretString::from(raw_pass.to_owned()));
    seal_with_recipient(bundle, &recipient)
}

fn seal_with_recipient(
    bundle: &IncidentCaseBundle,
    recipient: &age::scrypt::Recipient,
) -> Result<Vec<u8>, AppError> {
    validate_bundle_for_seal(bundle)?;

    let json_bytes = Zeroizing::new(serde_json::to_vec(bundle).map_err(|e| {
        AppError::validation(format!("failed serializing incident case bundle: {e}"))
    })?);
    if json_bytes.len() > MAX_CASE_UNCOMPRESSED_BYTES {
        return Err(AppError::validation(format!(
            "incident case bundle JSON ({} bytes) exceeds {MAX_CASE_UNCOMPRESSED_BYTES}-byte limit",
            json_bytes.len()
        )));
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&json_bytes)
        .map_err(|e| AppError::internal(format!("failed compressing incident case bundle: {e}")))?;
    let compressed = Zeroizing::new(encoder.finish().map_err(|e| {
        AppError::internal(format!("failed finalizing gzip case bundle stream: {e}"))
    })?);

    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
            .map_err(|e| AppError::internal(format!("failed initializing age encryptor: {e}")))?;

    let mut encrypted = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|e| AppError::internal(format!("failed wrapping age encryption stream: {e}")))?;
    writer
        .write_all(&compressed)
        .map_err(|e| AppError::internal(format!("failed encrypting case bundle payload: {e}")))?;
    writer
        .finish()
        .map_err(|e| AppError::internal(format!("failed finalizing age ciphertext: {e}")))?;

    if encrypted.len() > MAX_CASE_FILE_BYTES {
        return Err(AppError::validation(format!(
            "encrypted incident case bundle ({} bytes) exceeds {MAX_CASE_FILE_BYTES}-byte limit",
            encrypted.len()
        )));
    }

    Ok(encrypted)
}

/// Decrypts, verifies, decompresses (zip-bomb guarded), and validates an encrypted `.clustivo-case`
/// byte slice.
///
/// The full `age` AEAD stream is authenticated before any gzip decompression or JSON parsing
/// begins, and `bundle.snapshot.read_only` is unconditionally forced to `true` on success.
pub fn open_case_bundle_bytes(
    encrypted_bytes: &[u8],
    passphrase: &RedactedSecret,
) -> Result<IncidentCaseBundle, AppError> {
    let raw_pass = passphrase.expose_secret();
    if raw_pass.is_empty() {
        return Err(AppError::new(
            ErrorKind::Auth,
            "case bundle passphrase is required",
        ));
    }
    if encrypted_bytes.is_empty() {
        return Err(AppError::validation("case bundle file is empty"));
    }
    if encrypted_bytes.len() > MAX_CASE_FILE_BYTES {
        return Err(AppError::validation(format!(
            "encrypted case bundle ({} bytes) exceeds {MAX_CASE_FILE_BYTES}-byte limit",
            encrypted_bytes.len()
        )));
    }

    let decryptor = age::Decryptor::new_buffered(encrypted_bytes).map_err(|e| {
        AppError::validation(format!("invalid or truncated .clustivo-case header: {e}"))
    })?;

    let mut identity = age::scrypt::Identity::new(SecretString::from(raw_pass.to_owned()));
    identity.set_max_work_factor(MAX_AGE_SCRYPT_WORK_FACTOR);

    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| {
            AppError::new(
                ErrorKind::Auth,
                format!("failed authenticating .clustivo-case bundle: {e}"),
            )
        })?;

    // Drain and verify the entire AEAD stream BEFORE gzip decompression or JSON parsing.
    let mut compressed = Zeroizing::new(Vec::new());
    let encrypted_limit = (MAX_CASE_FILE_BYTES as u64).saturating_add(1);
    reader
        .take(encrypted_limit)
        .read_to_end(&mut compressed)
        .map_err(|e| {
            AppError::new(
                ErrorKind::Auth,
                format!("case bundle authentication or integrity check failed: {e}"),
            )
        })?;
    if compressed.len() > MAX_CASE_FILE_BYTES {
        return Err(AppError::validation(format!(
            "decrypted case bundle stream exceeds {MAX_CASE_FILE_BYTES}-byte limit"
        )));
    }

    // Bounded gzip decompression (zip-bomb defense via take(MAX + 1)).
    let decoder = GzDecoder::new(compressed.as_slice());
    let mut json_bytes = Zeroizing::new(Vec::new());
    let uncompressed_limit = (MAX_CASE_UNCOMPRESSED_BYTES as u64).saturating_add(1);
    decoder
        .take(uncompressed_limit)
        .read_to_end(&mut json_bytes)
        .map_err(|e| AppError::validation(format!("invalid gzip payload in case bundle: {e}")))?;
    if json_bytes.len() > MAX_CASE_UNCOMPRESSED_BYTES {
        return Err(AppError::validation(format!(
            "decompressed case bundle exceeds {MAX_CASE_UNCOMPRESSED_BYTES}-byte limit"
        )));
    }

    let mut bundle: IncidentCaseBundle = serde_json::from_slice(&json_bytes)
        .map_err(|e| AppError::validation(format!("invalid case bundle JSON payload: {e}")))?;

    if bundle.format_magic != CASE_BUNDLE_FORMAT_MAGIC {
        return Err(AppError::validation(format!(
            "invalid case bundle format magic (expected `{CASE_BUNDLE_FORMAT_MAGIC}`)"
        )));
    }
    if bundle.schema_version != CASE_BUNDLE_SCHEMA_VERSION {
        return Err(AppError::validation(format!(
            "unsupported case bundle schema version: {} (expected {CASE_BUNDLE_SCHEMA_VERSION})",
            bundle.schema_version
        )));
    }
    if !bundle.redaction_report.secrets_excluded {
        return Err(AppError::validation(
            "refusing to open case bundle without secrets_excluded = true",
        ));
    }

    // Offline replay bundles are strictly read-only regardless of serialized fields.
    bundle.snapshot.read_only = true;
    Ok(bundle)
}

/// Seals `bundle` and writes it atomically to `path` (refusing symlink targets/parents) with
/// `0o600` permissions on Unix. Returns the number of encrypted bytes written.
pub fn write_case_bundle_file(
    path: &Path,
    bundle: &IncidentCaseBundle,
    passphrase: &RedactedSecret,
) -> Result<usize, AppError> {
    let encrypted = seal_case_bundle_bytes(bundle, passphrase)?;
    write_export_file_atomic(path, &encrypted)?;
    enforce_private_file_permissions(path)?;
    Ok(encrypted.len())
}

/// Reads a bounded non-symlink `.clustivo-case` file from `path`, verifies AEAD authentication,
/// decompresses safely, and validates bundle invariants.
pub fn read_case_bundle_file(
    path: &Path,
    passphrase: &RedactedSecret,
) -> Result<IncidentCaseBundle, AppError> {
    let encrypted = read_bounded_local_file(path, MAX_CASE_FILE_BYTES as u64)?;
    open_case_bundle_bytes(&encrypted, passphrase)
}

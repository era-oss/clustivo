//! Pure-Rust authenticated encryption primitives and AWS SigV4 request signing for opt-in
//! Encrypted Team/Org Sync (`F-23.1`).
//!
//! Guarantees:
//! - **Zero `unsafe` code** and **zero new external crates** (reuses `Sha256Hasher`, `fill_os_random`,
//!   and `zeroize`).
//! - **Zero S-box table lookups**: constant-time ARX ChaCha20 (RFC 8439 §2.4) paired with
//!   Encrypt-then-MAC `HMAC-SHA256` (RFC 2104), `PBKDF2-HMAC-SHA256` (RFC 8018 / OWASP 600k),
//!   and `HKDF-SHA256` (RFC 5869).
//! - Constant-time MAC verification **before** decryption; tampered ciphertext, swapped AAD
//!   (`space_id` / `revision`), low KDF iterations, or wrong passphrase fail closed with
//!   [`ErrorKind::Auth`] or [`ErrorKind::Validation`].

use clustivo_types::{AppError, EncryptedSyncEnvelope, ErrorKind};
use zeroize::Zeroizing;

use crate::os_utils::fill_os_random;
use crate::updater::crypto::{Sha256Hasher, decode_base64, encode_base64, encode_hex, sha256_hex};

/// OWASP 2023+ PBKDF2-HMAC-SHA256 iteration baseline for team sync envelopes (`F-23.1`).
pub const DEFAULT_SYNC_KDF_ITERATIONS: u32 = 600_000;

/// Hard fail-closed minimum PBKDF2-HMAC-SHA256 iteration floor on production seal/open.
pub const MIN_SYNC_KDF_ITERATIONS: u32 = 100_000;

/// Hard fail-closed maximum PBKDF2-HMAC-SHA256 iteration ceiling on seal/open to prevent CPU DoS.
pub const MAX_SYNC_KDF_ITERATIONS: u32 = 2_000_000;

/// Envelope magic version tag (`"CLVSYNC1"`).
pub const SYNC_ENVELOPE_MAGIC: &str = "CLVSYNC1";

/// Envelope KDF algorithm identifier.
pub const SYNC_ENVELOPE_KDF: &str = "pbkdf2-hmac-sha256";

/// Envelope authenticated cipher identifier.
pub const SYNC_ENVELOPE_CIPHER: &str = "chacha20-hmac-sha256-etm";

const SHA256_BLOCK_SIZE: usize = 64;
const SYNC_SALT_LEN: usize = 16;
const SYNC_NONCE_LEN: usize = 12;
const SYNC_MAC_LEN: usize = 32;
const HKDF_INFO_ENC: &[u8] = b"clustivo-sync-v1-enc";
const HKDF_INFO_MAC: &[u8] = b"clustivo-sync-v1-mac";

/// Precomputed HMAC-SHA256 key-pad state for fast repeated MAC rounds (e.g. PBKDF2).
struct HmacSha256State {
    ipad_hasher: Sha256Hasher,
    opad_hasher: Sha256Hasher,
}

impl HmacSha256State {
    fn new(key: &[u8]) -> Self {
        let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_SIZE]);
        if key.len() > SHA256_BLOCK_SIZE {
            let mut h = Sha256Hasher::new();
            h.update(key);
            let digest = h.finalize_bytes();
            key_block[..32].copy_from_slice(&digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_SIZE]);
        let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_SIZE]);
        for i in 0..SHA256_BLOCK_SIZE {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut ipad_hasher = Sha256Hasher::new();
        ipad_hasher.update(&*ipad);
        let mut opad_hasher = Sha256Hasher::new();
        opad_hasher.update(&*opad);

        Self {
            ipad_hasher,
            opad_hasher,
        }
    }

    fn mac(&self, data: &[u8]) -> [u8; 32] {
        let mut inner = self.ipad_hasher.clone();
        inner.update(data);
        let inner_digest = inner.finalize_bytes();

        let mut outer = self.opad_hasher.clone();
        outer.update(&inner_digest);
        outer.finalize_bytes()
    }

    fn mac_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut inner = self.ipad_hasher.clone();
        for part in parts {
            inner.update(part);
        }
        let inner_digest = inner.finalize_bytes();

        let mut outer = self.opad_hasher.clone();
        outer.update(&inner_digest);
        outer.finalize_bytes()
    }
}

/// Computes RFC 2104 `HMAC-SHA256(key, data)`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    HmacSha256State::new(key).mac(data)
}

/// Derives a 32-byte key via RFC 8018 `PBKDF2-HMAC-SHA256`.
///
/// Returns an all-zero key if `iterations == 0`; production callers must enforce
/// [`MIN_SYNC_KDF_ITERATIONS`].
#[must_use]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    if iterations == 0 {
        return Zeroizing::new([0u8; 32]);
    }
    let hmac = HmacSha256State::new(password);
    let block_index = 1u32.to_be_bytes();
    let mut u = hmac.mac_parts(&[salt, &block_index]);
    let mut acc = Zeroizing::new(u);

    for _ in 1..iterations {
        u = hmac.mac(&u);
        for (dst, src) in acc.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    acc
}

/// RFC 5869 `HKDF-Extract` using HMAC-SHA256.
#[must_use]
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let actual_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256(actual_salt, ikm))
}

/// RFC 5869 `HKDF-Expand` (SHA-256) deriving a 32-byte subkey (`T(1) = HMAC(PRK, info || 0x01)`).
#[must_use]
pub fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hmac = HmacSha256State::new(prk);
    Zeroizing::new(hmac.mac_parts(&[info, &[1u8]]))
}

/// RFC 5869 `HKDF-Expand` (SHA-256) producing arbitrary output length `len <= 255 * 32`.
pub fn hkdf_expand_sha256_len(
    prk: &[u8; 32],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if len > 255 * 32 {
        return Err(AppError::validation(
            "HKDF-SHA256 requested output length exceeds 255 * 32 bytes",
        ));
    }
    let hmac = HmacSha256State::new(prk);
    let mut okm = Zeroizing::new(Vec::with_capacity(len));
    let mut prev: Option<[u8; 32]> = None;
    let mut counter = 1u8;
    while okm.len() < len {
        let block = match prev {
            Some(ref t) => hmac.mac_parts(&[t.as_slice(), info, &[counter]]),
            None => hmac.mac_parts(&[info, &[counter]]),
        };
        let need = (len - okm.len()).min(32);
        okm.extend_from_slice(&block[..need]);
        prev = Some(block);
        counter = counter.wrapping_add(1);
    }
    Ok(okm)
}

#[inline]
fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CONSTANTS);
    for (idx, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        initial[4 + idx] = u32::from_le_bytes(*chunk);
    }
    initial[12] = counter;
    for (idx, chunk) in nonce.as_chunks::<4>().0.iter().enumerate() {
        initial[13 + idx] = u32::from_le_bytes(*chunk);
    }

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Applies RFC 8439 §2.4 ChaCha20 keystream XOR to `input`.
#[must_use]
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut block_counter = counter;
    for chunk in input.chunks(64) {
        let keystream = chacha20_block(key, block_counter, nonce);
        block_counter = block_counter.wrapping_add(1);
        for (&plain, &ks) in chunk.iter().zip(keystream.iter()) {
            out.push(plain ^ ks);
        }
    }
    out
}

/// Constant-time byte-slice equality comparison (never short-circuits on equal-length slices).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn format_sync_aad(space_id: &str, revision: u64) -> String {
    format!("clustivo-sync:v1:{space_id}:{revision}")
}

fn compute_sync_mac(
    mac_key: &[u8; 32],
    iterations: u32,
    salt: &[u8; SYNC_SALT_LEN],
    nonce: &[u8; SYNC_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; SYNC_MAC_LEN], AppError> {
    let aad_len = u32::try_from(aad.len())
        .map_err(|_| AppError::validation("sync envelope AAD length exceeded u32::MAX"))?;
    let iter_be = iterations.to_be_bytes();
    let aad_len_be = aad_len.to_be_bytes();
    let hmac = HmacSha256State::new(mac_key);
    Ok(hmac.mac_parts(&[
        SYNC_ENVELOPE_MAGIC.as_bytes(),
        &iter_be,
        salt,
        nonce,
        &aad_len_be,
        aad,
        ciphertext,
    ]))
}

/// Encrypts and authenticates `plaintext_json` into an [`EncryptedSyncEnvelope`] using
/// `PBKDF2-HMAC-SHA256` + `HKDF-SHA256` + `ChaCha20` + Encrypt-then-MAC `HMAC-SHA256`.
///
/// Enforces `MIN_SYNC_KDF_ITERATIONS <= iterations <= MAX_SYNC_KDF_ITERATIONS`.
pub fn seal_sync_envelope(
    space_id: &str,
    revision: u64,
    updated_at_epoch_ms: i64,
    plaintext_json: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<EncryptedSyncEnvelope, AppError> {
    seal_sync_envelope_inner(
        space_id,
        revision,
        updated_at_epoch_ms,
        plaintext_json,
        passphrase,
        iterations,
        MIN_SYNC_KDF_ITERATIONS,
    )
}

fn seal_sync_envelope_inner(
    space_id: &str,
    revision: u64,
    updated_at_epoch_ms: i64,
    plaintext_json: &[u8],
    passphrase: &str,
    iterations: u32,
    min_iterations: u32,
) -> Result<EncryptedSyncEnvelope, AppError> {
    if space_id.trim().is_empty() {
        return Err(AppError::validation("sync space_id cannot be empty"));
    }
    if passphrase.is_empty() {
        return Err(AppError::new(
            ErrorKind::Auth,
            "team sync passphrase cannot be empty",
        ));
    }
    if iterations < min_iterations {
        return Err(AppError::validation(format!(
            "sync KDF iterations {iterations} below minimum safe floor {min_iterations}"
        )));
    }
    if iterations > MAX_SYNC_KDF_ITERATIONS {
        return Err(AppError::validation(format!(
            "sync KDF iterations {iterations} exceeds maximum safe ceiling {MAX_SYNC_KDF_ITERATIONS}"
        )));
    }

    let mut salt = [0u8; SYNC_SALT_LEN];
    let mut nonce = [0u8; SYNC_NONCE_LEN];
    fill_os_random(&mut salt)?;
    fill_os_random(&mut nonce)?;

    let master = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations);
    let enc_key = hkdf_expand_sha256(&master, HKDF_INFO_ENC);
    let mac_key = hkdf_expand_sha256(&master, HKDF_INFO_MAC);

    let aad = format_sync_aad(space_id, revision);
    let ciphertext = chacha20_xor(&enc_key, &nonce, 1, plaintext_json);
    let mac = compute_sync_mac(
        &mac_key,
        iterations,
        &salt,
        &nonce,
        aad.as_bytes(),
        &ciphertext,
    )?;

    Ok(EncryptedSyncEnvelope {
        magic: SYNC_ENVELOPE_MAGIC.to_owned(),
        kdf: SYNC_ENVELOPE_KDF.to_owned(),
        kdf_iterations: iterations,
        cipher: SYNC_ENVELOPE_CIPHER.to_owned(),
        space_id: space_id.to_owned(),
        revision,
        updated_at_epoch_ms,
        salt_b64: encode_base64(&salt),
        nonce_b64: encode_base64(&nonce),
        aad,
        ciphertext_b64: encode_base64(&ciphertext),
        mac_b64: encode_base64(&mac),
    })
}

/// Verifies and decrypts an [`EncryptedSyncEnvelope`].
///
/// Validates algorithm identifiers, KDF iteration bounds
/// (`MIN_SYNC_KDF_ITERATIONS..=MAX_SYNC_KDF_ITERATIONS`), AAD binding, and constant-time MAC
/// **before** decrypting ciphertext.
pub fn open_sync_envelope(
    envelope: &EncryptedSyncEnvelope,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    open_sync_envelope_inner(envelope, passphrase, MIN_SYNC_KDF_ITERATIONS)
}

fn open_sync_envelope_inner(
    envelope: &EncryptedSyncEnvelope,
    passphrase: &str,
    min_iterations: u32,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if passphrase.is_empty() {
        return Err(AppError::new(
            ErrorKind::Auth,
            "team sync passphrase cannot be empty",
        ));
    }
    if envelope.magic != SYNC_ENVELOPE_MAGIC {
        return Err(AppError::validation(format!(
            "unsupported sync envelope magic `{}`",
            envelope.magic
        )));
    }
    if envelope.kdf != SYNC_ENVELOPE_KDF {
        return Err(AppError::validation(format!(
            "unsupported sync envelope KDF `{}`",
            envelope.kdf
        )));
    }
    if envelope.cipher != SYNC_ENVELOPE_CIPHER {
        return Err(AppError::validation(format!(
            "unsupported sync envelope cipher `{}`",
            envelope.cipher
        )));
    }
    if envelope.kdf_iterations < min_iterations {
        return Err(AppError::validation(format!(
            "sync envelope KDF iterations {} below minimum floor {min_iterations}",
            envelope.kdf_iterations
        )));
    }
    if envelope.kdf_iterations > MAX_SYNC_KDF_ITERATIONS {
        return Err(AppError::validation(format!(
            "sync envelope KDF iterations {} exceeds maximum ceiling {MAX_SYNC_KDF_ITERATIONS}",
            envelope.kdf_iterations
        )));
    }

    let expected_aad = format_sync_aad(&envelope.space_id, envelope.revision);
    if !constant_time_eq(envelope.aad.as_bytes(), expected_aad.as_bytes()) {
        return Err(AppError::new(
            ErrorKind::Auth,
            "sync envelope AAD does not match space_id/revision metadata",
        ));
    }

    let salt_vec = decode_base64(&envelope.salt_b64)?;
    let salt: [u8; SYNC_SALT_LEN] = salt_vec.as_slice().try_into().map_err(|_| {
        AppError::validation(format!(
            "invalid sync envelope salt length: expected {SYNC_SALT_LEN}, got {}",
            salt_vec.len()
        ))
    })?;

    let nonce_vec = decode_base64(&envelope.nonce_b64)?;
    let nonce: [u8; SYNC_NONCE_LEN] = nonce_vec.as_slice().try_into().map_err(|_| {
        AppError::validation(format!(
            "invalid sync envelope nonce length: expected {SYNC_NONCE_LEN}, got {}",
            nonce_vec.len()
        ))
    })?;

    let mac_vec = decode_base64(&envelope.mac_b64)?;
    let mac: [u8; SYNC_MAC_LEN] = mac_vec.as_slice().try_into().map_err(|_| {
        AppError::validation(format!(
            "invalid sync envelope MAC length: expected {SYNC_MAC_LEN}, got {}",
            mac_vec.len()
        ))
    })?;

    let ciphertext = decode_base64(&envelope.ciphertext_b64)?;

    let master = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, envelope.kdf_iterations);
    let enc_key = hkdf_expand_sha256(&master, HKDF_INFO_ENC);
    let mac_key = hkdf_expand_sha256(&master, HKDF_INFO_MAC);

    let expected_mac = compute_sync_mac(
        &mac_key,
        envelope.kdf_iterations,
        &salt,
        &nonce,
        envelope.aad.as_bytes(),
        &ciphertext,
    )?;

    if !constant_time_eq(&expected_mac, &mac) {
        return Err(AppError::new(
            ErrorKind::Auth,
            "sync envelope authentication failed (wrong passphrase or tampered payload)",
        ));
    }

    let plaintext = chacha20_xor(&enc_key, &nonce, 1, &ciphertext);
    Ok(Zeroizing::new(plaintext))
}

/// Computes pure-Rust AWS Signature Version 4 headers (`Host`, `x-amz-date`,
/// `x-amz-content-sha256`, `Authorization`) for S3-compatible sync requests (`F-23.1`).
///
/// `amz_date` must be formatted as `YYYYMMDDTHHMMSSZ` (UTC).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload_sha256: &str,
    amz_date: &str,
) -> Vec<(String, String)> {
    let method_upper = method.trim().to_ascii_uppercase();
    let host_trimmed = host.trim();
    let host_lower = host_trimmed.to_ascii_lowercase();
    let date_stamp = amz_date.get(..8).unwrap_or(amz_date);
    let (uri_path, canonical_query) = canonical_uri.split_once('?').unwrap_or((canonical_uri, ""));
    let normalized_path = if uri_path.is_empty() { "/" } else { uri_path };

    let canonical_headers = format!(
        "host:{host_lower}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method_upper}\n{normalized_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, b"s3"));
    let k_signing = Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request"));

    let signature = encode_hex(&hmac_sha256(&*k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    vec![
        ("Host".to_owned(), host_trimmed.to_owned()),
        ("x-amz-date".to_owned(), amz_date.to_owned()),
        ("x-amz-content-sha256".to_owned(), payload_sha256.to_owned()),
        ("Authorization".to_owned(), authorization),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_test(hex: &str) -> Vec<u8> {
        let clean: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc2104_rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let mac1 = hmac_sha256(&key1, b"Hi There");
        assert_eq!(
            encode_hex(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            encode_hex(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 3
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        let mac3 = hmac_sha256(&key3, &data3);
        assert_eq!(
            encode_hex(&mac3),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // RFC 4231 Test Case 6 (key > 64-byte block size)
        let key6 = [0xaau8; 131];
        let mac6 = hmac_sha256(
            &key6,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            encode_hex(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn rfc6070_pbkdf2_hmac_sha256_vectors() {
        // Standard PBKDF2-HMAC-SHA256 vectors (RFC 6070 inputs with SHA-256 PRF / RFC 7914 §11)
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            encode_hex(&*dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            encode_hex(&*dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        let dk4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096);
        assert_eq!(
            encode_hex(&*dk4096),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_vector() {
        // RFC 5869 Appendix A.1 (Test Case 1)
        let ikm = [0x0bu8; 22];
        let salt = decode_hex_test("000102030405060708090a0b0c");
        let info = decode_hex_test("f0f1f2f3f4f5f6f7f8f9");

        let prk = hkdf_extract_sha256(&salt, &ikm);
        assert_eq!(
            encode_hex(&*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );

        let okm42 = hkdf_expand_sha256_len(&prk, &info, 42).unwrap();
        assert_eq!(
            encode_hex(&okm42),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // 32-byte helper matches first 32 bytes of OKM
        let okm32 = hkdf_expand_sha256(&prk, &info);
        assert_eq!(&okm32[..], &okm42[..32]);
    }

    #[test]
    fn rfc8439_section_2_4_2_chacha20_vector() {
        let key: [u8; 32] =
            decode_hex_test("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = decode_hex_test("000000000000004a00000000")
            .try_into()
            .unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = decode_hex_test(
            "6e2e359a2568f98041ba0728dd0d6981\
             e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b357\
             1639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e\
             52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42\
             874d",
        );

        let ct = chacha20_xor(&key, &nonce, 1, plaintext);
        assert_eq!(ct, expected_ct);

        let roundtrip = chacha20_xor(&key, &nonce, 1, &ct);
        assert_eq!(roundtrip, plaintext);
    }

    #[test]
    fn aws_sigv4_s3_canonical_vector() {
        // Official AWS S3 SigV4 Example (GET /?lifecycle on examplebucket.s3.amazonaws.com):
        // Host: examplebucket.s3.amazonaws.com
        // x-amz-date: 20130524T000000Z
        // x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let headers = sign_aws_sigv4_headers(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/?lifecycle=",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            empty_hash,
            "20130524T000000Z",
        );
        let auth = headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );
    }

    #[test]
    fn sync_envelope_roundtrip_tamper_aad_swap_and_unique_nonce() {
        let plaintext = br#"{"schema_version":1,"space_id":"platform-team","revision":7}"#;
        let pass = "correct-horse-battery-staple-42";

        // Production floor rejects low iterations
        let low_err =
            seal_sync_envelope("platform-team", 7, 1_770_000_000_000, plaintext, pass, 10)
                .expect_err("iterations below MIN_SYNC_KDF_ITERATIONS must be rejected");
        assert_eq!(low_err.kind, ErrorKind::Validation);

        // Production minimum iterations round-trip
        let env_prod = seal_sync_envelope(
            "platform-team",
            7,
            1_770_000_000_000,
            plaintext,
            pass,
            MIN_SYNC_KDF_ITERATIONS,
        )
        .unwrap();
        let opened_prod = open_sync_envelope(&env_prod, pass).unwrap();
        assert_eq!(opened_prod.as_slice(), plaintext);

        // Fast-iteration internal test cases for non-determinism, bit-flip, AAD swap, wrong pass
        let env_a = seal_sync_envelope_inner(
            "platform-team",
            7,
            1_770_000_000_000,
            plaintext,
            pass,
            2_000,
            1_000,
        )
        .unwrap();
        let env_b = seal_sync_envelope_inner(
            "platform-team",
            7,
            1_770_000_000_000,
            plaintext,
            pass,
            2_000,
            1_000,
        )
        .unwrap();
        assert_ne!(env_a.salt_b64, env_b.salt_b64);
        assert_ne!(env_a.nonce_b64, env_b.nonce_b64);
        assert_ne!(env_a.ciphertext_b64, env_b.ciphertext_b64);
        assert_ne!(env_a.mac_b64, env_b.mac_b64);

        // Wrong passphrase -> Auth error
        let wrong_pass = open_sync_envelope_inner(&env_a, "wrong-passphrase", 1_000)
            .expect_err("wrong passphrase must fail");
        assert_eq!(wrong_pass.kind, ErrorKind::Auth);

        // Ciphertext 1-bit flip -> MAC rejection
        let mut ct_bytes = decode_base64(&env_a.ciphertext_b64).unwrap();
        ct_bytes[0] ^= 0x01;
        let mut flipped_ct = env_a.clone();
        flipped_ct.ciphertext_b64 = encode_base64(&ct_bytes);
        let ct_err = open_sync_envelope_inner(&flipped_ct, pass, 1_000)
            .expect_err("ciphertext bit flip must fail MAC");
        assert_eq!(ct_err.kind, ErrorKind::Auth);

        // MAC 1-bit flip -> rejection
        let mut mac_bytes = decode_base64(&env_a.mac_b64).unwrap();
        mac_bytes[31] ^= 0x80;
        let mut flipped_mac = env_a.clone();
        flipped_mac.mac_b64 = encode_base64(&mac_bytes);
        let mac_err = open_sync_envelope_inner(&flipped_mac, pass, 1_000)
            .expect_err("MAC bit flip must fail");
        assert_eq!(mac_err.kind, ErrorKind::Auth);

        // AAD swap (revision or space_id changed) -> rejection
        let mut swapped_rev = env_a.clone();
        swapped_rev.revision = 8;
        assert_eq!(
            open_sync_envelope_inner(&swapped_rev, pass, 1_000)
                .unwrap_err()
                .kind,
            ErrorKind::Auth
        );
        swapped_rev.aad = format_sync_aad("platform-team", 8);
        assert_eq!(
            open_sync_envelope_inner(&swapped_rev, pass, 1_000)
                .unwrap_err()
                .kind,
            ErrorKind::Auth
        );

        let mut swapped_space = env_a.clone();
        swapped_space.space_id = "other-team".to_owned();
        swapped_space.aad = format_sync_aad("other-team", 7);
        assert_eq!(
            open_sync_envelope_inner(&swapped_space, pass, 1_000)
                .unwrap_err()
                .kind,
            ErrorKind::Auth
        );

        // Production open rejects envelopes below MIN_SYNC_KDF_ITERATIONS
        assert_eq!(
            open_sync_envelope(&env_a, pass).unwrap_err().kind,
            ErrorKind::Validation
        );
    }

    #[test]
    fn sync_envelope_rejects_kdf_iterations_above_max_ceiling() {
        let plaintext = br#"{"ok":true}"#;
        let pass = "correct-horse-battery-staple-42";

        for bad_iters in [MAX_SYNC_KDF_ITERATIONS + 1, u32::MAX] {
            let seal_err = seal_sync_envelope(
                "platform-team",
                1,
                1_770_000_000_000,
                plaintext,
                pass,
                bad_iters,
            )
            .expect_err("seal must reject iterations above MAX_SYNC_KDF_ITERATIONS");
            assert_eq!(seal_err.kind, ErrorKind::Validation);

            let mut env = seal_sync_envelope_inner(
                "platform-team",
                1,
                1_770_000_000_000,
                plaintext,
                pass,
                2_000,
                1_000,
            )
            .unwrap();
            env.kdf_iterations = bad_iters;
            let open_err = open_sync_envelope(&env, pass)
                .expect_err("open must reject iterations above MAX_SYNC_KDF_ITERATIONS");
            assert_eq!(open_err.kind, ErrorKind::Validation);
        }
    }

    #[test]
    fn constant_time_eq_behaves_correctly() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(constant_time_eq(b"", b""));
    }
}

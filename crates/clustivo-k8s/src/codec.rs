//! Pure-Rust Base64, YAML (`serde-saphyr`), Secret encoding, metadata stripping, and RFC3339
//! timestamp helpers for `clustivo-k8s`.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_types::{AppError, ErrorKind};
use serde_json::{Map, Value};

const B64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes raw bytes using standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ENCODE_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ENCODE_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ENCODE_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ENCODE_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 Base64 (ignoring ASCII whitespace).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, AppError> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if !filtered.len().is_multiple_of(4) {
        return Err(AppError::validation(
            "invalid base64 length (must be a multiple of 4)",
        ));
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for (idx, chunk) in filtered.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == filtered.len();
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';

        if (p2 || p3) && !is_last {
            return Err(AppError::validation("unexpected base64 padding before end"));
        }
        if p2 && !p3 {
            return Err(AppError::validation("invalid base64 padding sequence"));
        }

        let v2 = if p2 { 0 } else { decode_b64_char(chunk[2])? };
        let v3 = if p3 { 0 } else { decode_b64_char(chunk[3])? };

        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);

        out.push(((triple >> 16) & 0xFF) as u8);
        if !p2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !p3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn decode_b64_char(byte: u8) -> Result<u8, AppError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        other => Err(AppError::validation(format!(
            "invalid base64 character `{}`",
            other as char
        ))),
    }
}

/// Serializes any JSON value into clean Kubernetes YAML using `serde-saphyr`.
pub fn json_to_yaml(value: &Value) -> Result<String, AppError> {
    serde_saphyr::to_string(value).map_err(|err| {
        AppError::new(
            ErrorKind::Validation,
            format!("YAML serialization failed: {err}"),
        )
    })
}

/// Parses one or more YAML documents (separated by `---`) into JSON values using `serde-saphyr`.
pub fn parse_yaml_documents(yaml: &str) -> Result<Vec<Value>, AppError> {
    let trimmed = yaml.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("YAML input is empty"));
    }
    let docs: Vec<Value> = serde_saphyr::from_str_multiple(trimmed).map_err(|err| {
        AppError::new(
            ErrorKind::Validation,
            format!("invalid YAML document: {err}"),
        )
    })?;
    let non_null: Vec<Value> = docs.into_iter().filter(|v| !v.is_null()).collect();
    if non_null.is_empty() {
        return Err(AppError::validation("YAML contained no Kubernetes objects"));
    }
    Ok(non_null)
}

/// Removes `metadata.managedFields` from a Kubernetes JSON object in place.
pub fn strip_managed_fields_in_place(value: &mut Value) {
    if let Some(meta) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("managedFields");
    }
}

/// Strips volatile cluster-assigned fields (`managedFields`, `resourceVersion`, `uid`,
/// `creationTimestamp`, `generation`, `selfLink`, and `status`) for clean semantic diffing.
pub fn strip_volatile_metadata_in_place(value: &mut Value) {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("status");
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("managedFields");
            meta.remove("resourceVersion");
            meta.remove("uid");
            meta.remove("creationTimestamp");
            meta.remove("generation");
            meta.remove("selfLink");
            if let Some(ann) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
                ann.remove("kubectl.kubernetes.io/last-applied-configuration");
            }
        }
    }
}

/// Strips cluster-assigned and ephemeral fields in place for clean GitOps-ready `Neat` YAML
/// export (`F-06.10`):
/// - top-level `status`
/// - `metadata.uid`, `metadata.resourceVersion`, `metadata.generation`,
///   `metadata.creationTimestamp`, `metadata.managedFields`, `metadata.selfLink`
/// - `metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]` (removing
///   `metadata.annotations` entirely if it becomes empty)
/// - ephemeral `spec.clusterIP` and `spec.clusterIPs`, **preserving** `spec.clusterIP: "None"`
///   on headless `Service` objects.
pub fn strip_neat_gitops_fields_in_place(value: &mut Value) {
    strip_volatile_metadata_in_place(value);
    if let Some(obj) = value.as_object_mut() {
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            let empty_annotations = meta
                .get("annotations")
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty);
            if empty_annotations {
                meta.remove("annotations");
            }
        }

        if let Some(spec) = obj.get_mut("spec").and_then(Value::as_object_mut) {
            let is_headless = spec
                .get("clusterIP")
                .and_then(Value::as_str)
                .is_some_and(|ip| ip.eq_ignore_ascii_case("None"));
            if !is_headless {
                spec.remove("clusterIP");
            }
            spec.remove("clusterIPs");
        }
    }
}

/// Returns a cloned Kubernetes JSON object with cluster-assigned and ephemeral fields stripped
/// for clean GitOps-ready `Neat` YAML export (`F-06.10`), preserving `clusterIP: None` on
/// headless Services.
#[must_use]
pub fn strip_neat_gitops_fields(value: &Value) -> Value {
    let mut cleaned = value.clone();
    strip_neat_gitops_fields_in_place(&mut cleaned);
    cleaned
}

/// Parses single- or multi-document Kubernetes YAML, applies [`strip_neat_gitops_fields_in_place`]
/// to each object, and renders clean GitOps-ready YAML (`F-06.10`).
pub fn strip_neat_gitops_yaml(yaml: &str) -> Result<String, AppError> {
    let mut docs = parse_yaml_documents(yaml)?;
    let mut rendered = Vec::with_capacity(docs.len());
    for doc in &mut docs {
        strip_neat_gitops_fields_in_place(doc);
        rendered.push(json_to_yaml(doc)?.trim_end().to_owned());
    }
    Ok(rendered.join("\n---\n"))
}

/// Binary-safe representation of a single Kubernetes `Secret` `.data` / `.stringData` entry
/// preserving pristine RFC 4648 Base64 bytes alongside optional UTF-8 text (`BUG-P1-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSecretEntry {
    pub key: String,
    pub raw_base64: String,
    pub utf8_text: Option<String>,
    pub byte_len: usize,
    pub is_binary: bool,
}

/// Decodes a Kubernetes `Secret` `.data` and `.stringData` maps into binary-safe
/// [`DecodedSecretEntry`] records sorted deterministically by key (`BUG-P1-01`).
///
/// Non-UTF-8 binary values (such as `.p12`/`.jks` keystores or gzipped Helm payloads) preserve
/// their exact Base64 payload in `raw_base64` with `utf8_text: None` and `is_binary: true`
/// instead of being replaced by a lossy placeholder string.
#[must_use]
pub fn decode_secret_entries(raw: &Value) -> Vec<DecodedSecretEntry> {
    let mut entries: BTreeMap<String, DecodedSecretEntry> = BTreeMap::new();
    if let Some(data_obj) = raw.get("data").and_then(Value::as_object) {
        for (key, val) in data_obj {
            if let Some(b64) = val.as_str() {
                let entry = match base64_decode(b64) {
                    Ok(bytes) => {
                        let byte_len = bytes.len();
                        let canonical_b64 = base64_encode(&bytes);
                        match String::from_utf8(bytes) {
                            Ok(utf8) => DecodedSecretEntry {
                                key: key.clone(),
                                raw_base64: canonical_b64,
                                utf8_text: Some(utf8),
                                byte_len,
                                is_binary: false,
                            },
                            Err(_) => DecodedSecretEntry {
                                key: key.clone(),
                                raw_base64: canonical_b64,
                                utf8_text: None,
                                byte_len,
                                is_binary: true,
                            },
                        }
                    }
                    Err(_) => DecodedSecretEntry {
                        key: key.clone(),
                        raw_base64: b64.to_owned(),
                        utf8_text: None,
                        byte_len: 0,
                        is_binary: true,
                    },
                };
                entries.insert(key.clone(), entry);
            }
        }
    }
    if let Some(string_data) = raw.get("stringData").and_then(Value::as_object) {
        for (key, val) in string_data {
            if let Some(s) = val.as_str() {
                let bytes = s.as_bytes();
                entries.insert(
                    key.clone(),
                    DecodedSecretEntry {
                        key: key.clone(),
                        raw_base64: base64_encode(bytes),
                        utf8_text: Some(s.to_owned()),
                        byte_len: bytes.len(),
                        is_binary: false,
                    },
                );
            }
        }
    }
    entries.into_values().collect()
}

/// Decodes a Kubernetes `Secret` `.data` map from Base64 into UTF-8 strings (non-UTF-8 binary
/// values are preserved as `<binary: N bytes>` with hex/base64 indicator so nothing panics).
pub fn decode_secret_data_map(secret_json: &Value) -> Result<BTreeMap<String, String>, AppError> {
    let mut decoded = BTreeMap::new();
    if let Some(data_obj) = secret_json.get("data").and_then(Value::as_object) {
        for (key, val) in data_obj {
            if let Some(b64) = val.as_str() {
                let raw = base64_decode(b64)?;
                let text = match String::from_utf8(raw) {
                    Ok(utf8) => utf8,
                    Err(err) => {
                        let len = err.into_bytes().len();
                        format!("<binary:{len} bytes>")
                    }
                };
                decoded.insert(key.clone(), text);
            }
        }
    }
    if let Some(string_data) = secret_json.get("stringData").and_then(Value::as_object) {
        for (key, val) in string_data {
            if let Some(s) = val.as_str() {
                decoded.insert(key.clone(), s.to_owned());
            }
        }
    }
    Ok(decoded)
}

/// Builds a binary-safe JSON Merge Patch updating Secret `.data` keys from pre-encoded RFC 4648
/// Base64 payloads (validating Base64 without requiring UTF-8) and setting any keys in `removals`
/// to `null` so Kubernetes deletes them in place (`BUG-P1-01`).
pub fn build_secret_data_patch_raw(
    updates_base64: &BTreeMap<String, String>,
    removals: &[String],
) -> Result<Value, AppError> {
    let mut data_patch = Map::new();
    for (k, b64) in updates_base64 {
        let raw_bytes = base64_decode(b64).map_err(|err| {
            AppError::validation(format!("invalid base64 for secret key `{k}`: {err}"))
        })?;
        data_patch.insert(k.clone(), Value::String(base64_encode(&raw_bytes)));
    }
    for k in removals {
        data_patch.insert(k.clone(), Value::Null);
    }
    Ok(serde_json::json!({ "data": Value::Object(data_patch) }))
}

/// Builds a JSON Merge Patch updating Secret `.data` keys (encoding plain UTF-8 values to Base64)
/// and setting any keys in `remove_keys` to `null` so Kubernetes deletes them in place.
#[must_use]
pub fn build_secret_data_patch(
    updates: &BTreeMap<String, String>,
    remove_keys: &[String],
) -> Value {
    let mut data_patch = Map::new();
    for (k, v) in updates {
        data_patch.insert(k.clone(), Value::String(base64_encode(v.as_bytes())));
    }
    for k in remove_keys {
        data_patch.insert(k.clone(), Value::Null);
    }
    serde_json::json!({ "data": Value::Object(data_patch) })
}

/// Returns the current UNIX epoch time in milliseconds.
#[must_use]
pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Formats a UNIX epoch millisecond timestamp as an RFC3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_rfc3339_utc(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parses an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z` or `±HH:MM`) into epoch millis.
#[must_use]
pub fn parse_rfc3339_to_epoch_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;

    if year < 0
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let frac = &after_dot[..frac_len];
        let mut ms_str = frac.chars().take(3).collect::<String>();
        while ms_str.len() < 3 {
            ms_str.push('0');
        }
        millis = ms_str.parse().ok()?;
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
        && rest.as_bytes()[1..3].iter().all(u8::is_ascii_digit)
        && rest.as_bytes()[4..6].iter().all(u8::is_ascii_digit)
    {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let tz_h: i64 = rest[1..3].parse().ok()?;
        let tz_m: i64 = rest[4..6].parse().ok()?;
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs;
    Some(secs * 1000 + millis)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil-from-days / days-from-civil algorithms (public domain).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Pure-Rust SHA-1 (RFC 3174) used solely by `fakekube` for the RFC 6455 WebSocket
/// `Sec-WebSocket-Accept` handshake header.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello world!",
            b"\x00\xFF\x80\x7F\x10\x20",
        ] {
            let enc = base64_encode(sample);
            let dec = base64_decode(&enc).unwrap();
            assert_eq!(dec, sample);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9v\nYmFy").unwrap(), b"foobar");
    }

    #[test]
    fn secret_decode_and_patch_round_trip() {
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "db-creds", "namespace": "default" },
            "data": {
                "username": base64_encode(b"admin"),
                "password": base64_encode(b"s3cr3t!"),
                "binary": base64_encode(&[0xFF, 0xFE, 0x00])
            }
        });

        let decoded = decode_secret_data_map(&secret).unwrap();
        assert_eq!(decoded.get("username").map(String::as_str), Some("admin"));
        assert_eq!(decoded.get("password").map(String::as_str), Some("s3cr3t!"));
        assert_eq!(
            decoded.get("binary").map(String::as_str),
            Some("<binary:3 bytes>")
        );

        let mut updates = BTreeMap::new();
        updates.insert("password".to_owned(), "new-pass".to_owned());
        let patch = build_secret_data_patch(&updates, &["old_key".to_owned()]);
        assert_eq!(
            patch["data"]["password"].as_str(),
            Some(base64_encode(b"new-pass").as_str())
        );
        assert!(patch["data"]["old_key"].is_null());
    }

    #[test]
    fn binary_safe_secret_entries_and_raw_patch_preserve_p12_and_gzip_bytes() {
        // Non-UTF-8 PKCS#12 header + gzip magic bytes (`BUG-P1-01`).
        let p12_bytes: &[u8] = &[0x30, 0x82, 0x05, 0xA1, 0x02, 0x01, 0x03, 0xFF, 0xFE, 0x00];
        let gzip_bytes: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
        let p12_b64 = base64_encode(p12_bytes);
        let gzip_b64 = base64_encode(gzip_bytes);

        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "tls-bundle", "namespace": "prod" },
            "data": {
                "keystore.p12": p12_b64,
                "release.gz": gzip_b64,
                "password": base64_encode(b"hunter2")
            }
        });

        let entries = decode_secret_entries(&secret);
        assert_eq!(entries.len(), 3);

        let ks = entries.iter().find(|e| e.key == "keystore.p12").unwrap();
        assert!(ks.is_binary);
        assert_eq!(ks.utf8_text, None);
        assert_eq!(ks.byte_len, p12_bytes.len());
        assert_eq!(ks.raw_base64, p12_b64);
        assert_eq!(base64_decode(&ks.raw_base64).unwrap(), p12_bytes);

        let gz = entries.iter().find(|e| e.key == "release.gz").unwrap();
        assert!(gz.is_binary);
        assert_eq!(gz.utf8_text, None);
        assert_eq!(gz.byte_len, gzip_bytes.len());
        assert_eq!(base64_decode(&gz.raw_base64).unwrap(), gzip_bytes);

        let pw = entries.iter().find(|e| e.key == "password").unwrap();
        assert!(!pw.is_binary);
        assert_eq!(pw.utf8_text.as_deref(), Some("hunter2"));
        assert_eq!(pw.byte_len, 7);

        // Patch raw binary bytes directly (with embedded whitespace normalized) without UTF-8 rejection.
        let mut raw_updates = BTreeMap::new();
        raw_updates.insert("keystore.p12".to_owned(), format!(" {p12_b64}\n"));
        raw_updates.insert("release.gz".to_owned(), gzip_b64.clone());
        let patch = build_secret_data_patch_raw(&raw_updates, &["stale".to_owned()]).unwrap();
        assert_eq!(
            patch["data"]["keystore.p12"].as_str(),
            Some(p12_b64.as_str())
        );
        assert_eq!(
            patch["data"]["release.gz"].as_str(),
            Some(gzip_b64.as_str())
        );
        assert!(patch["data"]["stale"].is_null());

        // Invalid base64 must be rejected cleanly with Validation error.
        let mut bad = BTreeMap::new();
        bad.insert("broken".to_owned(), "!!!not-base64!!!".to_owned());
        let err = build_secret_data_patch_raw(&bad, &[]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Validation);
    }

    #[test]
    fn rfc3339_round_trip() {
        let ts = "2025-02-28T14:35:22Z";
        let ms = parse_rfc3339_to_epoch_ms(ts).unwrap();
        assert_eq!(format_rfc3339_utc(ms), ts);

        let ms_frac = parse_rfc3339_to_epoch_ms("2025-02-28T14:35:22.450Z").unwrap();
        assert_eq!(ms_frac - ms, 450);

        let ms_tz = parse_rfc3339_to_epoch_ms("2025-02-28T16:35:22+02:00").unwrap();
        assert_eq!(ms_tz, ms);
    }

    #[test]
    fn sha1_matches_rfc6455_websocket_vector() {
        let input = b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        let accept = base64_encode(&sha1_digest(input));
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn yaml_multi_doc_and_strip_managed_fields() {
        let yaml = r"
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm-a
  managedFields:
    - manager: kubectl
data:
  k: v
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm-b
";
        let mut docs = parse_yaml_documents(yaml).unwrap();
        assert_eq!(docs.len(), 2);
        strip_managed_fields_in_place(&mut docs[0]);
        assert!(docs[0]["metadata"].get("managedFields").is_none());
        let rendered = json_to_yaml(&docs[0]).unwrap();
        assert!(rendered.contains("cm-a"));
        assert!(!rendered.contains("managedFields"));
    }

    #[test]
    fn strip_neat_gitops_fields_cleans_volatile_and_ephemeral_service_ips() {
        let svc = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "web",
                "namespace": "prod",
                "uid": "1234-5678",
                "resourceVersion": "9981",
                "generation": 3,
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "selfLink": "/api/v1/namespaces/prod/services/web",
                "managedFields": [{ "manager": "kubectl" }],
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"kind\":\"Service\"}",
                    "service.beta.kubernetes.io/aws-load-balancer-type": "nlb"
                }
            },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.42.10",
                "clusterIPs": ["10.96.42.10"],
                "ports": [{ "port": 80, "targetPort": 8080 }],
                "selector": { "app": "web" }
            },
            "status": {
                "loadBalancer": {}
            }
        });

        let cleaned = strip_neat_gitops_fields(&svc);
        assert!(cleaned.get("status").is_none());
        let meta = cleaned["metadata"].as_object().unwrap();
        assert_eq!(meta.get("name").and_then(Value::as_str), Some("web"));
        assert_eq!(meta.get("namespace").and_then(Value::as_str), Some("prod"));
        for removed in [
            "uid",
            "resourceVersion",
            "generation",
            "creationTimestamp",
            "managedFields",
            "selfLink",
        ] {
            assert!(meta.get(removed).is_none(), "expected {removed} stripped");
        }
        let ann = meta["annotations"].as_object().unwrap();
        assert!(
            !ann.contains_key("kubectl.kubernetes.io/last-applied-configuration"),
            "last-applied-configuration must be stripped"
        );
        assert_eq!(
            ann.get("service.beta.kubernetes.io/aws-load-balancer-type")
                .and_then(Value::as_str),
            Some("nlb")
        );

        let spec = cleaned["spec"].as_object().unwrap();
        assert!(spec.get("clusterIP").is_none());
        assert!(spec.get("clusterIPs").is_none());
        assert_eq!(spec.get("type").and_then(Value::as_str), Some("ClusterIP"));
    }

    #[test]
    fn strip_neat_gitops_fields_preserves_headless_service_cluster_ip_none() {
        let headless = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "postgres-headless",
                "namespace": "db",
                "uid": "abc",
                "resourceVersion": "42",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{}"
                }
            },
            "spec": {
                "clusterIP": "None",
                "clusterIPs": ["None"],
                "selector": { "app": "postgres" },
                "ports": [{ "port": 5432 }]
            },
            "status": { "loadBalancer": {} }
        });

        let cleaned = strip_neat_gitops_fields(&headless);
        assert!(cleaned.get("status").is_none());
        // Empty annotations map should be removed completely once last-applied is stripped.
        assert!(cleaned["metadata"].get("annotations").is_none());
        assert_eq!(
            cleaned["spec"].get("clusterIP").and_then(Value::as_str),
            Some("None"),
            "headless service clusterIP: None MUST be preserved"
        );
        assert!(cleaned["spec"].get("clusterIPs").is_none());
        assert_eq!(
            cleaned["spec"]["selector"]["app"].as_str(),
            Some("postgres")
        );

        let yaml = json_to_yaml(&headless).unwrap();
        let neat_yaml = strip_neat_gitops_yaml(&yaml).unwrap();
        assert!(neat_yaml.contains("clusterIP: None"));
        assert!(!neat_yaml.contains("resourceVersion"));
        assert!(!neat_yaml.contains("last-applied-configuration"));
    }

    #[test]
    fn parse_rfc3339_rejects_non_ascii_and_invalid_calendar_ranges() {
        // DOM-06: must never panic on multi-byte UTF-8 characters inside timestamp slices.
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-01-01T00:00:0é+00:00"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-01-01T00:00:00+0é:00"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("202é-01-01T00:00:00Z"), None);
        // Negative year, impossible timezone offset, invalid days in month.
        assert_eq!(parse_rfc3339_to_epoch_ms("-123-01-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-01-01T00:00:00+99:99"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-01-01T00:00:00+24:00"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-01-01T00:00:00+00:60"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch_ms("2025-04-31T00:00:00Z"), None);
        // Valid leap day and timezone offset still parse cleanly.
        assert!(parse_rfc3339_to_epoch_ms("2024-02-29T12:30:45.125+02:30").is_some());
        assert_eq!(parse_rfc3339_to_epoch_ms("1970-01-01T00:00:00Z"), Some(0));
    }
}

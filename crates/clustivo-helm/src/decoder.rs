//! Pure-Rust Helm v3 Secret/ConfigMap release decoder with zip-bomb protection.

use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
};
use clustivo_types::{
    AppError, ClusterId, ErrorKind, HelmHookSummary, HelmReleaseDetail, HelmReleaseSummary,
    HelmStorageDriver,
};
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::Value;

/// Maximum decompressed Helm v3 release payload size (`64 MiB`) guarding against zip bombs.
pub const MAX_HELM_RELEASE_BYTES: u64 = 64 * 1024 * 1024;

/// Prefix used by Helm v3 for Secret and ConfigMap release object names.
pub const HELM_RELEASE_NAME_PREFIX: &str = "sh.helm.release.v1.";

/// Decoded Helm v3 release detail paired with the chart's embedded `values.schema.json`
/// (`chart.schema`), when present (`F-12.5`, T1-20).
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedHelmRelease {
    pub detail: HelmReleaseDetail,
    pub values_schema_json: Option<Value>,
}

/// Parses a Helm v3 storage object name (`sh.helm.release.v1.<release>.v<revision>`).
#[must_use]
pub fn parse_helm_storage_name(object_name: &str) -> Option<(String, u32)> {
    let rest = object_name.strip_prefix(HELM_RELEASE_NAME_PREFIX)?;
    let (release_name, rev_str) = rest.rsplit_once(".v")?;
    if release_name.is_empty() || rev_str.is_empty() || !rev_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let revision = rev_str.parse::<u32>().ok()?;
    if revision == 0 {
        return None;
    }
    Some((release_name.to_owned(), revision))
}

/// Decodes a Helm v3 release stored in a Kubernetes Secret (`double-base64 + gzip + JSON`).
pub fn decode_helm_secret_data(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
) -> Result<HelmReleaseDetail, AppError> {
    decode_helm_secret_data_with_limit(cluster_id, b64_bytes, MAX_HELM_RELEASE_BYTES)
}

/// Decodes a Helm v3 Secret release payload with an explicit decompressed byte limit.
pub fn decode_helm_secret_data_with_limit(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    max_bytes: u64,
) -> Result<HelmReleaseDetail, AppError> {
    decode_helm_secret_data_with_schema_limit(cluster_id, b64_bytes, max_bytes).map(|r| r.detail)
}

/// Decodes a Helm v3 Secret release payload together with its optional `chart.schema` (`F-12.5`, T1-20).
pub fn decode_helm_secret_data_with_schema(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
) -> Result<DecodedHelmRelease, AppError> {
    decode_helm_secret_data_with_schema_limit(cluster_id, b64_bytes, MAX_HELM_RELEASE_BYTES)
}

/// Decodes a Helm v3 Secret release payload + optional `chart.schema` with an explicit byte limit (`F-12.5`, T1-20).
pub fn decode_helm_secret_data_with_schema_limit(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    max_bytes: u64,
) -> Result<DecodedHelmRelease, AppError> {
    let outer_decoded = decode_base64_trimmed(b64_bytes, "outer secret base64")?;
    decode_single_b64_gzip_json_with_schema(
        cluster_id,
        &outer_decoded,
        HelmStorageDriver::Secret,
        max_bytes,
    )
}

/// Decodes a Helm v3 release stored in a Kubernetes ConfigMap (`single-base64 + gzip + JSON`).
pub fn decode_helm_configmap_data(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    driver: HelmStorageDriver,
) -> Result<HelmReleaseDetail, AppError> {
    decode_helm_configmap_data_with_limit(cluster_id, b64_bytes, driver, MAX_HELM_RELEASE_BYTES)
}

/// Decodes a Helm v3 ConfigMap release payload with an explicit decompressed byte limit.
pub fn decode_helm_configmap_data_with_limit(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    driver: HelmStorageDriver,
    max_bytes: u64,
) -> Result<HelmReleaseDetail, AppError> {
    decode_helm_configmap_data_with_schema_limit(cluster_id, b64_bytes, driver, max_bytes)
        .map(|r| r.detail)
}

/// Decodes a Helm v3 ConfigMap release payload together with its optional `chart.schema` (`F-12.5`, T1-20).
pub fn decode_helm_configmap_data_with_schema(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    driver: HelmStorageDriver,
) -> Result<DecodedHelmRelease, AppError> {
    decode_helm_configmap_data_with_schema_limit(
        cluster_id,
        b64_bytes,
        driver,
        MAX_HELM_RELEASE_BYTES,
    )
}

/// Decodes a Helm v3 ConfigMap release payload + optional `chart.schema` with an explicit byte limit (`F-12.5`, T1-20).
pub fn decode_helm_configmap_data_with_schema_limit(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    driver: HelmStorageDriver,
    max_bytes: u64,
) -> Result<DecodedHelmRelease, AppError> {
    decode_single_b64_gzip_json_with_schema(cluster_id, b64_bytes, driver, max_bytes)
}

/// Decodes a Helm v3 release directly from a Kubernetes Secret or ConfigMap JSON object.
///
/// Expects `data.release` to hold the encoded payload:
/// - `Secret`: Kubernetes API returns base64-encoded `data.release`, whose decoded bytes are
///   Helm's own base64-encoded gzip JSON payload (double base64 total).
/// - `ConfigMap`: `data.release` holds Helm's single base64-encoded gzip JSON payload.
pub fn decode_helm_storage_object(
    cluster_id: &ClusterId,
    object: &Value,
) -> Result<HelmReleaseDetail, AppError> {
    decode_helm_storage_object_with_schema(cluster_id, object).map(|r| r.detail)
}

/// Decodes a Helm v3 Secret or ConfigMap JSON object together with its embedded `chart.schema`
/// (`values.schema.json`), when present (`F-12.5`, T1-20).
pub fn decode_helm_storage_object_with_schema(
    cluster_id: &ClusterId,
    object: &Value,
) -> Result<DecodedHelmRelease, AppError> {
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Secret");
    let driver = if kind.eq_ignore_ascii_case("ConfigMap") {
        HelmStorageDriver::ConfigMap
    } else {
        HelmStorageDriver::Secret
    };

    let release_b64 = object
        .pointer("/data/release")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::new(
                ErrorKind::Helm,
                format!("Helm {kind} object is missing string field data.release"),
            )
        })?;

    let mut decoded = match driver {
        HelmStorageDriver::Secret => {
            decode_helm_secret_data_with_schema(cluster_id, release_b64.as_bytes())?
        }
        HelmStorageDriver::ConfigMap => {
            decode_helm_configmap_data_with_schema(cluster_id, release_b64.as_bytes(), driver)?
        }
    };

    if decoded.detail.summary.namespace.is_empty()
        && let Some(ns) = object
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
    {
        decoded.detail.summary.namespace = ns.to_owned();
    }

    if let Some(obj_name) = object.pointer("/metadata/name").and_then(Value::as_str)
        && let Some((name, rev)) = parse_helm_storage_name(obj_name)
    {
        if decoded.detail.summary.name.is_empty() {
            decoded.detail.summary.name = name;
        }
        if decoded.detail.summary.revision == 0 {
            decoded.detail.summary.revision = rev;
        }
    }

    Ok(decoded)
}

/// Extracts only the embedded `chart.schema` (`values.schema.json`) JSON object from a Helm v3
/// release Secret or ConfigMap object, returning `Ok(None)` when the chart has no schema (`F-12.5`, T1-20).
pub fn extract_helm_release_schema(object: &Value) -> Result<Option<Value>, AppError> {
    let placeholder_cluster = ClusterId::from("");
    decode_helm_storage_object_with_schema(&placeholder_cluster, object)
        .map(|decoded| decoded.values_schema_json)
}

/// Standard gzip header magic bytes (`RFC 1952`, deflate method `0x08`) checked by Helm v3.
const GZIP_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];

fn decode_single_b64_gzip_json_with_schema(
    cluster_id: &ClusterId,
    b64_bytes: &[u8],
    driver: HelmStorageDriver,
    max_bytes: u64,
) -> Result<DecodedHelmRelease, AppError> {
    let payload = decode_base64_trimmed(b64_bytes, "release base64")?;
    let json_bytes = if payload.starts_with(&GZIP_MAGIC) {
        inflate_gzip_bounded(&payload, max_bytes)?
    } else {
        if payload.len() as u64 > max_bytes {
            return Err(AppError::new(
                ErrorKind::Helm,
                format!(
                    "Helm release payload exceeds maximum decompressed size limit of {max_bytes} bytes"
                ),
            ));
        }
        payload
    };
    parse_helm_release_json(cluster_id, &json_bytes, driver)
}

fn decode_base64_trimmed(input: &[u8], label: &str) -> Result<Vec<u8>, AppError> {
    let cleaned_buf: Vec<u8>;
    let slice: &[u8] = if input.iter().any(u8::is_ascii_whitespace) {
        cleaned_buf = input
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        &cleaned_buf
    } else {
        input
    };
    if slice.is_empty() {
        return Err(AppError::new(
            ErrorKind::Helm,
            format!("empty Helm {label} payload"),
        ));
    }
    BASE64_STANDARD
        .decode(slice)
        .map_err(|err| AppError::new(ErrorKind::Helm, format!("invalid Helm {label}: {err}")))
}

fn inflate_gzip_bounded(gz_bytes: &[u8], max_bytes: u64) -> Result<Vec<u8>, AppError> {
    let decoder = GzDecoder::new(gz_bytes);
    let mut limited = decoder.take(max_bytes.saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out).map_err(|err| {
        AppError::new(
            ErrorKind::Helm,
            format!("failed to decompress Helm gzip payload: {err}"),
        )
    })?;
    if out.len() as u64 > max_bytes {
        return Err(AppError::new(
            ErrorKind::Helm,
            format!(
                "Helm release payload exceeds maximum decompressed size limit of {max_bytes} bytes"
            ),
        ));
    }
    Ok(out)
}

fn parse_helm_release_json(
    cluster_id: &ClusterId,
    json_bytes: &[u8],
    driver: HelmStorageDriver,
) -> Result<DecodedHelmRelease, AppError> {
    let raw: RawHelmRelease = serde_json::from_slice(json_bytes).map_err(|err| {
        AppError::new(ErrorKind::Helm, format!("invalid Helm release JSON: {err}"))
    })?;

    let info = raw.info.unwrap_or_default();
    let chart_meta = raw
        .chart
        .as_ref()
        .and_then(|c| c.metadata.as_ref())
        .cloned()
        .unwrap_or_default();
    let default_values = raw
        .chart
        .as_ref()
        .and_then(|c| c.values.clone())
        .unwrap_or(Value::Null);
    let values_schema_json = raw
        .chart
        .as_ref()
        .and_then(|c| parse_chart_schema(c.schema.as_ref()));
    let user_values = raw.config.clone().unwrap_or(Value::Null);
    let computed_values = merge_values(&default_values, &user_values);

    let updated_epoch_ms = parse_rfc3339_epoch_ms(&info.last_deployed)
        .or_else(|| parse_rfc3339_epoch_ms(&info.first_deployed))
        .unwrap_or(0);

    let hooks = raw
        .hooks
        .unwrap_or_default()
        .into_iter()
        .map(|h| HelmHookSummary {
            name: h.name,
            kind: h.kind,
            path: h.path,
            events: h.events,
            weight: h.weight,
        })
        .collect();

    let detail = HelmReleaseDetail {
        summary: HelmReleaseSummary {
            cluster_id: cluster_id.clone(),
            namespace: raw.namespace,
            name: raw.name,
            revision: raw.version,
            status: info.status,
            chart_name: chart_meta.name,
            chart_version: chart_meta.version,
            app_version: chart_meta.app_version,
            updated_epoch_ms,
            storage_driver: driver,
        },
        description: info.description,
        notes: info.notes,
        first_deployed: info.first_deployed,
        last_deployed: info.last_deployed,
        user_values_yaml: json_value_to_yaml(&user_values),
        default_values_yaml: json_value_to_yaml(&default_values),
        computed_values_yaml: json_value_to_yaml(&computed_values),
        manifest_yaml: raw.manifest,
        hooks,
        available_revisions: vec![raw.version],
    };

    Ok(DecodedHelmRelease {
        detail,
        values_schema_json,
    })
}

/// Parses Helm v3 `chart.schema` into a JSON Schema object, supporting Go's standard base64-encoded
/// `[]byte` string, raw JSON string, direct JSON object, or JSON byte array representations.
fn parse_chart_schema(raw: Option<&Value>) -> Option<Value> {
    let val = raw?;
    match val {
        Value::Null => None,
        Value::Object(map) => {
            if map.is_empty() {
                None
            } else {
                Some(Value::Object(map.clone()))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('{')
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                && parsed.is_object()
            {
                return Some(parsed);
            }
            let cleaned: Vec<u8> = trimmed
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            let decoded = BASE64_STANDARD
                .decode(&cleaned)
                .or_else(|_| BASE64_STANDARD_NO_PAD.decode(&cleaned))
                .ok()?;
            serde_json::from_slice::<Value>(&decoded)
                .ok()
                .filter(Value::is_object)
        }
        Value::Array(items) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                let n = item.as_u64()?;
                let byte = u8::try_from(n).ok()?;
                bytes.push(byte);
            }
            serde_json::from_slice::<Value>(&bytes)
                .ok()
                .filter(Value::is_object)
        }
        _ => None,
    }
}

fn json_value_to_yaml(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Object(map) if map.is_empty() => String::new(),
        _ => serde_saphyr::to_string(value)
            .unwrap_or_else(|_| serde_json::to_string_pretty(value).unwrap_or_default()),
    }
}

/// Deep-merges Helm user values (`overrides`) on top of chart default values (`base`).
///
/// Mirrors Helm's coalescing semantics: nested JSON objects merge recursively, while
/// `null` in `overrides` removes the key from the merged result.
#[must_use]
fn merge_values(base: &Value, overrides: &Value) -> Value {
    match (base, overrides) {
        (Value::Null, other) => other.clone(),
        (other, Value::Null) => other.clone(),
        (Value::Object(base_map), Value::Object(over_map)) => {
            let mut merged = base_map.clone();
            for (k, v) in over_map {
                if v.is_null() {
                    merged.remove(k);
                } else if let Some(existing) = merged.get(k) {
                    merged.insert(k.clone(), merge_values(existing, v));
                } else {
                    merged.insert(k.clone(), v.clone());
                }
            }
            Value::Object(merged)
        }
        (_, other) => other.clone(),
    }
}

/// Parses an RFC 3339 timestamp string (e.g. `2025-03-14T09:26:53.123Z` or with `±HH:MM` offset)
/// into Unix epoch milliseconds without pulling in `chrono`/`time`.
#[must_use]
pub fn parse_rfc3339_epoch_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }

    let year = s.get(0..4)?.parse::<i64>().ok()?;
    let month = s.get(5..7)?.parse::<u32>().ok()?;
    let day = s.get(8..10)?.parse::<u32>().ok()?;
    let hour = s.get(11..13)?.parse::<i64>().ok()?;
    let minute = s.get(14..16)?.parse::<i64>().ok()?;
    let second = s.get(17..19)?.parse::<i64>().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        let frac = after_dot.get(..digits_len)?;
        let mut scale = 100i64;
        for b in frac.bytes().take(3) {
            millis += i64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = after_dot.get(digits_len..)?;
    }

    let offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if let Some(off) = rest.strip_prefix('+') {
        parse_tz_offset_secs(off)?
    } else {
        let off = rest.strip_prefix('-')?;
        -parse_tz_offset_secs(off)?
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?
        .checked_sub(offset_secs)?;
    total_secs.checked_mul(1_000)?.checked_add(millis)
}

fn parse_tz_offset_secs(off: &str) -> Option<i64> {
    if off.len() != 5 || off.as_bytes().get(2) != Some(&b':') {
        return None;
    }
    let h = off.get(0..2)?.parse::<i64>().ok()?;
    let m = off.get(3..5)?.parse::<i64>().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(h * 3_600 + m * 60)
}

/// Howard Hinnant's Gregorian civil-to-days-since-Unix-epoch algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = i64::from(m);
    let d = i64::from(d);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Default, Deserialize)]
struct RawHelmRelease {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    namespace: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    version: u32,
    #[serde(default)]
    info: Option<RawHelmInfo>,
    #[serde(default)]
    chart: Option<RawHelmChart>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    manifest: String,
    #[serde(default)]
    hooks: Option<Vec<RawHelmHook>>,
}

#[derive(Debug, Default, Deserialize)]
struct RawHelmInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    first_deployed: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    last_deployed: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    description: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    status: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    notes: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawHelmChart {
    #[serde(default)]
    metadata: Option<RawHelmChartMetadata>,
    #[serde(default)]
    values: Option<Value>,
    #[serde(default)]
    schema: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RawHelmChartMetadata {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    version: String,
    #[serde(
        default,
        rename = "appVersion",
        deserialize_with = "deserialize_null_default"
    )]
    app_version: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawHelmHook {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    kind: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    events: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    weight: i32,
}

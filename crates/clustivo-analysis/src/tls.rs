//! Pure-Rust Structured X.509 TLS Certificate Inspector (`F-05.4`).
//!
//! Parses DER- and PEM-encoded X.509 certificates entirely in memory without external crypto
//! dependencies, extracting Subject CN/O, Issuer CN/O, DNS & IP SANs, NotBefore, NotAfter,
//! self-signed status, days remaining, and correlating `cert-manager.io` `Certificate` and
//! `Issuer`/`ClusterIssuer` CRDs.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use clustivo_types::{
    ClusterId, ClusterSnapshot, ObjectKey, PodCertRequestState, PodCertificateRequestInfo,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, TlsCertInfo, TlsCertStatus,
};
use serde_json::Value;

use crate::helpers::{
    decode_base64, json_at, json_str, parse_asn1_time_ms, parse_rfc3339_epoch_ms, read_der_tlv,
    resources_of_kind,
};

const MS_PER_DAY: i64 = 86_400_000;

/// Default warning window before expiry (`30` days).
pub const DEFAULT_TLS_EXPIRY_WARN_DAYS: i64 = 30;

type IssuerReadyMap = BTreeMap<(Option<String>, String, String), (bool, Option<String>)>;

// Standard X.500 AttributeType OIDs (DER value bytes)
const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3 commonName
const OID_C: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6 countryName
const OID_O: &[u8] = &[0x55, 0x04, 0x0A]; // 2.5.4.10 organizationName
const OID_OU: &[u8] = &[0x55, 0x04, 0x0B]; // 2.5.4.11 organizationalUnitName
// X.509 v3 Subject Alternative Name extension OID: 2.5.29.17
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

/// Detailed parsed X.509 certificate metadata extracted from DER/PEM bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedX509Certificate {
    pub subject_cn: Option<String>,
    pub subject_org: Option<String>,
    pub subject_dn: String,
    pub issuer_cn: Option<String>,
    pub issuer_org: Option<String>,
    pub issuer_dn: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<String>,
    pub uri_sans: Vec<String>,
    pub not_before_epoch_ms: i64,
    pub not_after_epoch_ms: i64,
    pub is_self_signed: bool,
    pub serial_hex: String,
    pub chain_length: usize,
}

impl ParsedX509Certificate {
    /// Returns all SANs formatted cleanly (DNS names verbatim, IPs as `IP:<addr>`, URIs as `URI:<uri>`).
    #[must_use]
    pub fn combined_sans(&self) -> Vec<String> {
        let mut out =
            Vec::with_capacity(self.dns_sans.len() + self.ip_sans.len() + self.uri_sans.len());
        out.extend(self.dns_sans.iter().cloned());
        for ip in &self.ip_sans {
            out.push(format!("IP:{ip}"));
        }
        for uri in &self.uri_sans {
            out.push(format!("URI:{uri}"));
        }
        out
    }

    /// Computes whole days remaining relative to `now_epoch_ms` (negative when expired).
    #[must_use]
    pub const fn days_remaining(&self, now_epoch_ms: i64) -> i64 {
        self.not_after_epoch_ms.saturating_sub(now_epoch_ms) / MS_PER_DAY
    }

    /// Classifies certificate health relative to `now_epoch_ms` and `warn_days`.
    #[must_use]
    pub const fn status(&self, now_epoch_ms: i64, warn_days: i64) -> TlsCertStatus {
        if self.not_after_epoch_ms <= now_epoch_ms {
            TlsCertStatus::Expired
        } else if self.days_remaining(now_epoch_ms) < warn_days {
            TlsCertStatus::ExpiringSoon
        } else {
            TlsCertStatus::Valid
        }
    }
}

/// Minimum recommended RSA modulus length in bits.
pub const MIN_RECOMMENDED_RSA_KEY_BITS: usize = 2048;

/// Extracts `(rsa_key_bits_if_rsa, is_weak_sha1_or_md5)` from raw DER/PEM certificate bytes.
#[must_use]
pub fn inspect_cert_strength(raw: &[u8]) -> (Option<usize>, bool) {
    let Ok(certs) = extract_der_certificates(raw) else {
        return (None, false);
    };
    let Some(leaf) = certs.first() else {
        return (None, false);
    };
    let Some((0x30, cert_content, _)) = read_der_tlv(leaf) else {
        return (None, false);
    };
    let Some((0x30, tbs_content, _)) = read_der_tlv(cert_content) else {
        return (None, false);
    };
    let mut rest = tbs_content;
    if let Some((0xA0, _, next)) = read_der_tlv(rest) {
        rest = next;
    }
    let Some((_, _, rest)) = read_der_tlv(rest) else {
        return (None, false);
    };
    // signature AlgorithmIdentifier
    let Some((0x30, sig_alg_bytes, rest)) = read_der_tlv(rest) else {
        return (None, false);
    };
    const OID_SHA1_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
    const OID_MD5_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
    const OID_ECDSA_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
    let weak_sig = read_der_tlv(sig_alg_bytes).is_some_and(|(tag, oid, _)| {
        tag == 0x06 && (oid == OID_SHA1_RSA || oid == OID_MD5_RSA || oid == OID_ECDSA_SHA1)
    });
    // Skip issuer, validity, subject
    let Some((_, _, rest)) = read_der_tlv(rest) else {
        return (None, weak_sig);
    };
    let Some((_, _, rest)) = read_der_tlv(rest) else {
        return (None, weak_sig);
    };
    let Some((_, _, rest)) = read_der_tlv(rest) else {
        return (None, weak_sig);
    };
    // subjectPublicKeyInfo
    let Some((0x30, spki, _)) = read_der_tlv(rest) else {
        return (None, weak_sig);
    };
    let Some((0x30, alg, after_alg)) = read_der_tlv(spki) else {
        return (None, weak_sig);
    };
    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let is_rsa = read_der_tlv(alg).is_some_and(|(t, o, _)| t == 0x06 && o == OID_RSA_ENC);
    if !is_rsa {
        return (None, weak_sig);
    }
    let rsa_bits = read_der_tlv(after_alg).and_then(|(tag, bitstr, _)| {
        if tag != 0x03 || bitstr.is_empty() {
            return None;
        }
        let (seq_tag, rsa_seq, _) = read_der_tlv(&bitstr[1..])?;
        if seq_tag != 0x30 {
            return None;
        }
        let (mod_tag, modulus, _) = read_der_tlv(rsa_seq)?;
        if mod_tag != 0x02 {
            return None;
        }
        let trimmed = modulus
            .iter()
            .position(|&b| b != 0)
            .map_or(&[][..], |i| &modulus[i..]);
        if trimmed.is_empty() {
            return Some(0);
        }
        Some((trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize))
    });
    (rsa_bits, weak_sig)
}

/// Checks whether a certificate's `subject_cn` is missing from its DNS SANs (RFC 6125 single-label wildcard matching).
#[must_use]
pub fn has_cn_san_mismatch(cert: &ParsedX509Certificate) -> bool {
    let Some(cn) = cert.subject_cn.as_deref() else {
        return false;
    };
    if cert.dns_sans.is_empty() || !cn.contains('.') || cn.contains(' ') {
        return false;
    }
    let cn_lower = cn.to_ascii_lowercase();
    !cert.dns_sans.iter().any(|san| {
        let san_lower = san.to_ascii_lowercase();
        if san_lower == cn_lower {
            return true;
        }
        if let Some(rest) = san_lower.strip_prefix("*.") {
            // Require leading dot boundary and exactly one non-empty label on the left.
            let dot_suffix = format!(".{rest}");
            if let Some(prefix) = cn_lower.strip_suffix(&dot_suffix) {
                return !prefix.is_empty() && !prefix.contains('.');
            }
        }
        false
    })
}

/// Parses a DER-encoded, PEM-encoded, or Base64-wrapped PEM/DER X.509 certificate.
///
/// When a PEM bundle contains multiple certificates (leaf + intermediates), parses the leaf
/// certificate and records `chain_length`.
pub fn parse_x509_certificate(raw: &[u8]) -> Result<ParsedX509Certificate, String> {
    let certs_der = extract_der_certificates(raw)?;
    let leaf = certs_der
        .first()
        .ok_or_else(|| "no certificate bytes found".to_owned())?;
    let mut parsed = parse_single_der_certificate(leaf)?;
    parsed.chain_length = certs_der.len();
    Ok(parsed)
}

/// Inspects all TLS Secrets and `cert-manager.io` `Certificate` CRDs in a [`ClusterSnapshot`].
#[must_use]
pub fn inspect_tls_certs(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    now_epoch_ms: i64,
    warn_days: i64,
) -> Vec<TlsCertInfo> {
    let effective_warn_days = warn_days.max(1);

    // 1. Index cert-manager.io Certificate & Issuer/ClusterIssuer CRDs
    let mut cm_certs_by_secret: BTreeMap<(String, String), &ResourceRecord> = BTreeMap::new();
    let cm_certs = resources_of_kind(snapshot, "Certificate");
    for cert in &cm_certs {
        if let Some(ns_filter) = namespace
            && cert.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }
        let ns = cert
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        if let Some(secret_name) = cert
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["spec", "secretName"]))
        {
            cm_certs_by_secret.insert((ns, secret_name.to_owned()), *cert);
        }
    }

    let mut issuer_ready: IssuerReadyMap = BTreeMap::new();
    for kind in ["Issuer", "ClusterIssuer"] {
        for iss in resources_of_kind(snapshot, kind) {
            let ns = if kind == "Issuer" {
                iss.key.namespace.clone()
            } else {
                None
            };
            let (ready, msg) = extract_ready_condition(iss.summary_json.as_deref());
            issuer_ready.insert((ns, kind.to_owned(), iss.key.name.clone()), (ready, msg));
        }
    }

    let mut results: Vec<TlsCertInfo> = Vec::new();
    let mut covered_cm_secrets: HashSet<(String, String)> = HashSet::new();

    // 2. Scan TLS Secrets
    for secret in resources_of_kind(snapshot, "Secret") {
        if let Some(ns_filter) = namespace
            && secret.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }
        let ns = secret
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let secret_type = secret
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["type"]))
            .unwrap_or("");
        let cm_cert = cm_certs_by_secret
            .get(&(ns.clone(), secret.key.name.clone()))
            .copied();
        let is_cert_manager = cm_cert.is_some()
            || secret
                .annotations
                .contains_key("cert-manager.io/certificate-name");

        let cert_entries = extract_secret_cert_entries(secret);
        let is_tls_secret = secret_type == "kubernetes.io/tls" || !cert_entries.is_empty();

        if !is_tls_secret && cm_cert.is_none() {
            continue;
        }

        if cm_cert.is_some() {
            covered_cm_secrets.insert((ns.clone(), secret.key.name.clone()));
        }

        if cert_entries.is_empty() {
            // Secret payload may be stripped in list views; fall back to correlated cert-manager CRD.
            if let Some(cm) = cm_cert {
                let mut info = build_info_from_cert_manager_crd(
                    cm,
                    Some(secret.key.clone()),
                    &issuer_ready,
                    now_epoch_ms,
                    effective_warn_days,
                );
                info.is_cert_manager = true;
                results.push(info);
            } else {
                results.push(TlsCertInfo {
                    key: secret.key.clone(),
                    secret_key: "tls.crt".to_owned(),
                    subject: secret.key.name.clone(),
                    issuer: String::new(),
                    sans: Vec::new(),
                    not_before_epoch_ms: None,
                    not_after_epoch_ms: None,
                    days_remaining: None,
                    status: TlsCertStatus::ParseError,
                    is_cert_manager,
                    error: Some(
                        "TLS Secret payload not loaded in snapshot; reveal Secret to inspect X.509."
                            .to_owned(),
                    ),
                });
            }
            continue;
        }

        for (secret_key, raw_bytes) in cert_entries {
            match parse_x509_certificate(&raw_bytes) {
                Ok(parsed) => {
                    let days = parsed.days_remaining(now_epoch_ms);
                    let status = parsed.status(now_epoch_ms, effective_warn_days);
                    let mut error = None;
                    if let Some(cm) = cm_cert {
                        let (ready, msg) = extract_ready_condition(cm.summary_json.as_deref());
                        if !ready {
                            error = Some(msg.unwrap_or_else(|| {
                                format!("cert-manager Certificate '{}' is not Ready", cm.key.name)
                            }));
                        } else if let Some(iss_err) =
                            check_cert_manager_issuer_issue(cm, &issuer_ready)
                        {
                            error = Some(iss_err);
                        }
                    }

                    let (rsa_bits, weak_sig) = inspect_cert_strength(&raw_bytes);
                    if let Some(bits) = rsa_bits
                        && bits < MIN_RECOMMENDED_RSA_KEY_BITS
                    {
                        let note =
                            format!("Weak RSA key ({bits} bits < {MIN_RECOMMENDED_RSA_KEY_BITS})");
                        error = Some(match error {
                            Some(prev) => format!("{prev}; {note}"),
                            None => note,
                        });
                    }
                    if weak_sig {
                        let note = "Weak certificate signature algorithm (SHA-1/MD5)".to_owned();
                        error = Some(match error {
                            Some(prev) => format!("{prev}; {note}"),
                            None => note,
                        });
                    }
                    if has_cn_san_mismatch(&parsed) {
                        let note = format!(
                            "CN '{}' is not covered by DNS SANs",
                            parsed.subject_cn.as_deref().unwrap_or("")
                        );
                        error = Some(match error {
                            Some(prev) => format!("{prev}; {note}"),
                            None => note,
                        });
                    }

                    let issuer_display = if parsed.is_self_signed && !parsed.issuer_dn.is_empty() {
                        format!("{} (self-signed)", parsed.issuer_dn)
                    } else if parsed.is_self_signed {
                        "self-signed".to_owned()
                    } else {
                        parsed.issuer_dn.clone()
                    };

                    results.push(TlsCertInfo {
                        key: secret.key.clone(),
                        secret_key,
                        subject: parsed.subject_dn.clone(),
                        issuer: issuer_display,
                        sans: parsed.combined_sans(),
                        not_before_epoch_ms: Some(parsed.not_before_epoch_ms),
                        not_after_epoch_ms: Some(parsed.not_after_epoch_ms),
                        days_remaining: Some(days),
                        status,
                        is_cert_manager,
                        error,
                    });
                }
                Err(err) => {
                    results.push(TlsCertInfo {
                        key: secret.key.clone(),
                        secret_key,
                        subject: String::new(),
                        issuer: String::new(),
                        sans: Vec::new(),
                        not_before_epoch_ms: None,
                        not_after_epoch_ms: None,
                        days_remaining: None,
                        status: TlsCertStatus::ParseError,
                        is_cert_manager,
                        error: Some(err),
                    });
                }
            }
        }
    }

    // 3. Emit standalone cert-manager Certificate CRDs not already backed by a Secret in snapshot
    for cert in cm_certs {
        if let Some(ns_filter) = namespace
            && cert.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }
        let ns = cert
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let secret_name = cert
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["spec", "secretName"]))
            .unwrap_or("");
        if !secret_name.is_empty() && covered_cm_secrets.contains(&(ns, secret_name.to_owned())) {
            continue;
        }
        results.push(build_info_from_cert_manager_crd(
            cert,
            None,
            &issuer_ready,
            now_epoch_ms,
            effective_warn_days,
        ));
    }

    // Sort: Expired -> ParseError -> ExpiringSoon -> Valid, then lowest days remaining
    results.sort_by(|a, b| {
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then_with(|| {
                a.days_remaining
                    .unwrap_or(i64::MAX)
                    .cmp(&b.days_remaining.unwrap_or(i64::MAX))
            })
            .then_with(|| a.key.display_qualified().cmp(&b.key.display_qualified()))
            .then_with(|| a.secret_key.cmp(&b.secret_key))
    });

    results
}

fn build_info_from_cert_manager_crd(
    cert: &ResourceRecord,
    secret_key_override: Option<ObjectKey>,
    issuer_ready: &IssuerReadyMap,
    now_epoch_ms: i64,
    warn_days: i64,
) -> TlsCertInfo {
    let j = cert.summary_json.as_ref();
    let secret_name = j
        .and_then(|v| json_str(v, &["spec", "secretName"]))
        .unwrap_or("tls.crt");
    let cn = j
        .and_then(|v| json_str(v, &["spec", "commonName"]))
        .map(|s| format!("CN={s}"));
    let mut sans = Vec::new();
    if let Some(dns) = j
        .and_then(|v| json_at(v, &["spec", "dnsNames"]))
        .and_then(Value::as_array)
    {
        for d in dns.iter().filter_map(Value::as_str) {
            sans.push(d.to_owned());
        }
    }
    if let Some(ips) = j
        .and_then(|v| json_at(v, &["spec", "ipAddresses"]))
        .and_then(Value::as_array)
    {
        for ip in ips.iter().filter_map(Value::as_str) {
            sans.push(format!("IP:{ip}"));
        }
    }

    let subject = cn
        .or_else(|| sans.first().map(|s| format!("CN={s}")))
        .unwrap_or_else(|| cert.key.name.clone());

    let issuer_kind = j
        .and_then(|v| json_str(v, &["spec", "issuerRef", "kind"]))
        .unwrap_or("Issuer");
    let issuer_name = j
        .and_then(|v| json_str(v, &["spec", "issuerRef", "name"]))
        .unwrap_or("unknown");
    let issuer = format!("{issuer_kind}/{issuer_name}");

    let not_before = j
        .and_then(|v| json_str(v, &["status", "notBefore"]))
        .and_then(parse_rfc3339_epoch_ms);
    let not_after = j
        .and_then(|v| json_str(v, &["status", "notAfter"]))
        .and_then(parse_rfc3339_epoch_ms);
    let days_remaining = not_after.map(|na| na.saturating_sub(now_epoch_ms) / MS_PER_DAY);

    let (ready, ready_msg) = extract_ready_condition(j.map(std::sync::Arc::as_ref));
    let issuer_err = check_cert_manager_issuer_issue(cert, issuer_ready);

    let status = match not_after {
        Some(na) if na <= now_epoch_ms => TlsCertStatus::Expired,
        Some(_) if days_remaining.is_some_and(|d| d < warn_days) => TlsCertStatus::ExpiringSoon,
        Some(_) => TlsCertStatus::Valid,
        None => TlsCertStatus::ParseError,
    };

    let error = if !ready {
        Some(ready_msg.unwrap_or_else(|| {
            format!("cert-manager Certificate '{}' is not Ready", cert.key.name)
        }))
    } else {
        issuer_err
    };

    TlsCertInfo {
        key: secret_key_override.unwrap_or_else(|| cert.key.clone()),
        secret_key: if secret_name.is_empty() {
            "tls.crt".to_owned()
        } else {
            format!("{secret_name}:tls.crt")
        },
        subject,
        issuer,
        sans,
        not_before_epoch_ms: not_before,
        not_after_epoch_ms: not_after,
        days_remaining,
        status,
        is_cert_manager: true,
        error,
    }
}

fn check_cert_manager_issuer_issue(
    cert: &ResourceRecord,
    issuer_ready: &IssuerReadyMap,
) -> Option<String> {
    let j = cert.summary_json.as_ref()?;
    let issuer_name = json_str(j, &["spec", "issuerRef", "name"])?;
    let issuer_kind = json_str(j, &["spec", "issuerRef", "kind"]).unwrap_or("Issuer");
    let ns = if issuer_kind == "ClusterIssuer" {
        None
    } else {
        cert.key.namespace.clone()
    };
    let (ready, msg) = issuer_ready.get(&(ns, issuer_kind.to_owned(), issuer_name.to_owned()))?;
    if *ready {
        None
    } else {
        Some(format!(
            "{issuer_kind} '{issuer_name}' is not Ready{}",
            msg.as_deref().map(|m| format!(": {m}")).unwrap_or_default()
        ))
    }
}

fn extract_ready_condition(json: Option<&Value>) -> (bool, Option<String>) {
    let Some(conds) = json
        .and_then(|j| json_at(j, &["status", "conditions"]))
        .and_then(Value::as_array)
    else {
        return (true, None);
    };
    for cond in conds {
        if cond.get("type").and_then(Value::as_str) == Some("Ready") {
            let status = cond.get("status").and_then(Value::as_str).unwrap_or("");
            let msg = cond
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return (status.eq_ignore_ascii_case("True"), msg);
        }
    }
    (true, None)
}

fn extract_secret_cert_entries(secret: &ResourceRecord) -> Vec<(String, Vec<u8>)> {
    let Some(j) = secret.summary_json.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();

    for section in ["data", "stringData", "publicCerts"] {
        if let Some(map) = j.get(section).and_then(Value::as_object) {
            for (k, v) in map {
                if k == "tls.key" {
                    continue;
                }
                let is_cert_key = section == "publicCerts"
                    || matches!(
                        k.as_str(),
                        "tls.crt" | "ca.crt" | "cert.pem" | "certificate.crt" | "server.crt"
                    )
                    || k.ends_with(".crt")
                    || k.ends_with(".pem");
                if !is_cert_key {
                    continue;
                }
                if let Some(s) = v.as_str()
                    && !s.trim().is_empty()
                    && seen_keys.insert(k.clone())
                {
                    out.push((k.clone(), s.as_bytes().to_vec()));
                }
            }
        }
    }
    out
}

fn extract_der_certificates(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if raw.is_empty() {
        return Err("empty certificate input".to_owned());
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        let pems = extract_pem_blocks(text);
        if !pems.is_empty() {
            return Ok(pems);
        }
        // Try Base64 decoding (Kubernetes Secret.data stores base64(PEM) or base64(DER)).
        if let Some(decoded) = decode_base64(text) {
            if let Ok(inner_text) = std::str::from_utf8(&decoded) {
                let inner_pems = extract_pem_blocks(inner_text);
                if !inner_pems.is_empty() {
                    return Ok(inner_pems);
                }
            }
            if decoded.first() == Some(&0x30) {
                return Ok(vec![decoded]);
            }
        }
    }

    if raw.first() == Some(&0x30) {
        return Ok(vec![raw.to_vec()]);
    }

    Err("input is neither valid PEM nor ASN.1 DER X.509 certificate".to_owned())
}

fn extract_pem_blocks(text: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let body_start = start + BEGIN.len();
        let after_begin = &rest[body_start..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64 = &after_begin[..end];
        if let Some(der) = decode_base64(b64)
            && !der.is_empty()
        {
            blocks.push(der);
        }
        rest = &after_begin[end + END.len()..];
    }
    blocks
}

fn parse_single_der_certificate(der: &[u8]) -> Result<ParsedX509Certificate, String> {
    let (cert_tag, cert_content, _) =
        read_der_tlv(der).ok_or_else(|| "invalid outer Certificate DER TLV".to_owned())?;
    if cert_tag != 0x30 {
        return Err(format!(
            "expected Certificate SEQUENCE (0x30), got 0x{cert_tag:02x}"
        ));
    }

    let (tbs_tag, tbs_content, _) =
        read_der_tlv(cert_content).ok_or_else(|| "invalid tbsCertificate DER TLV".to_owned())?;
    if tbs_tag != 0x30 {
        return Err(format!(
            "expected tbsCertificate SEQUENCE (0x30), got 0x{tbs_tag:02x}"
        ));
    }

    let mut rest = tbs_content;
    // Optional [0] EXPLICIT version (tag 0xA0)
    if let Some((tag, _, next)) = read_der_tlv(rest)
        && tag == 0xA0
    {
        rest = next;
    }

    // serialNumber (INTEGER 0x02)
    let (_, serial_bytes, rest) =
        read_der_tlv(rest).ok_or_else(|| "missing serialNumber".to_owned())?;
    let serial_hex = format_hex(serial_bytes);

    // signature AlgorithmIdentifier
    let (_, _, rest) =
        read_der_tlv(rest).ok_or_else(|| "missing signature AlgorithmIdentifier".to_owned())?;

    // issuer Name
    let (issuer_tag, issuer_bytes, rest) =
        read_der_tlv(rest).ok_or_else(|| "missing issuer Name".to_owned())?;
    if issuer_tag != 0x30 {
        return Err("issuer is not a SEQUENCE".to_owned());
    }
    let issuer_name = parse_x509_name(issuer_bytes);

    // validity SEQUENCE
    let (val_tag, val_content, rest) =
        read_der_tlv(rest).ok_or_else(|| "missing validity SEQUENCE".to_owned())?;
    if val_tag != 0x30 {
        return Err("validity is not a SEQUENCE".to_owned());
    }
    let (nb_tag, nb_bytes, after_nb) =
        read_der_tlv(val_content).ok_or_else(|| "missing notBefore".to_owned())?;
    let nb_str = std::str::from_utf8(nb_bytes).map_err(|_| "non-UTF8 notBefore time".to_owned())?;
    let not_before_epoch_ms = parse_asn1_time_ms(nb_tag, nb_str)
        .ok_or_else(|| format!("invalid notBefore ASN.1 time '{nb_str}'"))?;

    let (na_tag, na_bytes, _) =
        read_der_tlv(after_nb).ok_or_else(|| "missing notAfter".to_owned())?;
    let na_str = std::str::from_utf8(na_bytes).map_err(|_| "non-UTF8 notAfter time".to_owned())?;
    let not_after_epoch_ms = parse_asn1_time_ms(na_tag, na_str)
        .ok_or_else(|| format!("invalid notAfter ASN.1 time '{na_str}'"))?;

    // subject Name
    let (subj_tag, subj_bytes, mut rest) =
        read_der_tlv(rest).ok_or_else(|| "missing subject Name".to_owned())?;
    if subj_tag != 0x30 {
        return Err("subject is not a SEQUENCE".to_owned());
    }
    let subject_name = parse_x509_name(subj_bytes);
    let is_self_signed = !subj_bytes.is_empty() && subj_bytes == issuer_bytes;

    // subjectPublicKeyInfo
    if let Some((_, _, next)) = read_der_tlv(rest) {
        rest = next;
    } else {
        rest = &[];
    }

    // Optional fields: [1] issuerUniqueID (0x81), [2] subjectUniqueID (0x82), [3] extensions (0xA3)
    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    let mut uri_sans = Vec::new();

    while let Some((tag, content, next)) = read_der_tlv(rest) {
        if tag == 0xA3 {
            parse_extensions(content, &mut dns_sans, &mut ip_sans, &mut uri_sans);
            break;
        }
        rest = next;
    }

    Ok(ParsedX509Certificate {
        subject_cn: subject_name.cn,
        subject_org: subject_name.org,
        subject_dn: subject_name.dn,
        issuer_cn: issuer_name.cn,
        issuer_org: issuer_name.org,
        issuer_dn: issuer_name.dn,
        dns_sans,
        ip_sans,
        uri_sans,
        not_before_epoch_ms,
        not_after_epoch_ms,
        is_self_signed,
        serial_hex,
        chain_length: 1,
    })
}

struct ParsedDn {
    cn: Option<String>,
    org: Option<String>,
    dn: String,
}

fn parse_x509_name(mut input: &[u8]) -> ParsedDn {
    let mut cn: Option<String> = None;
    let mut org: Option<String> = None;
    let mut parts: Vec<String> = Vec::new();

    while let Some((set_tag, mut set_content, next_rdn)) = read_der_tlv(input) {
        input = next_rdn;
        if set_tag != 0x31 {
            continue;
        }
        while let Some((seq_tag, seq_content, next_atv)) = read_der_tlv(set_content) {
            set_content = next_atv;
            if seq_tag != 0x30 {
                continue;
            }
            let Some((oid_tag, oid_bytes, after_oid)) = read_der_tlv(seq_content) else {
                continue;
            };
            if oid_tag != 0x06 {
                continue;
            }
            let Some((val_tag, val_bytes, _)) = read_der_tlv(after_oid) else {
                continue;
            };
            let val = decode_asn1_string(val_tag, val_bytes);
            if oid_bytes == OID_CN {
                if cn.is_none() {
                    cn = Some(val.clone());
                }
                parts.push(format!("CN={val}"));
            } else if oid_bytes == OID_O {
                if org.is_none() {
                    org = Some(val.clone());
                }
                parts.push(format!("O={val}"));
            } else if oid_bytes == OID_OU {
                parts.push(format!("OU={val}"));
            } else if oid_bytes == OID_C {
                parts.push(format!("C={val}"));
            }
        }
    }

    ParsedDn {
        cn,
        org,
        dn: parts.join(", "),
    }
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> String {
    if tag == 0x1E {
        // ASN.1 BMPString: big-endian UTF-16 code units.
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_be_bytes(pair))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn parse_extensions(
    ext_wrapper: &[u8],
    dns_sans: &mut Vec<String>,
    ip_sans: &mut Vec<String>,
    uri_sans: &mut Vec<String>,
) {
    let Some((seq_tag, mut seq_content, _)) = read_der_tlv(ext_wrapper) else {
        return;
    };
    if seq_tag != 0x30 {
        return;
    }

    while let Some((ext_tag, ext_content, next_ext)) = read_der_tlv(seq_content) {
        seq_content = next_ext;
        if ext_tag != 0x30 {
            continue;
        }
        let Some((oid_tag, oid_bytes, mut after_oid)) = read_der_tlv(ext_content) else {
            continue;
        };
        if oid_tag != 0x06 || oid_bytes != OID_SAN {
            continue;
        }
        // Optional BOOLEAN critical (tag 0x01)
        if let Some((tag, _, next)) = read_der_tlv(after_oid)
            && tag == 0x01
        {
            after_oid = next;
        }
        // extnValue OCTET STRING (tag 0x04)
        let Some((oct_tag, oct_bytes, _)) = read_der_tlv(after_oid) else {
            continue;
        };
        if oct_tag != 0x04 {
            continue;
        }
        // GeneralNames SEQUENCE (tag 0x30)
        let Some((gn_tag, mut gn_content, _)) = read_der_tlv(oct_bytes) else {
            continue;
        };
        if gn_tag != 0x30 {
            continue;
        }
        while let Some((name_tag, name_bytes, next_gn)) = read_der_tlv(gn_content) {
            gn_content = next_gn;
            match name_tag {
                // dNSName [2] IMPLICIT IA5String
                0x82 => {
                    if let Ok(dns) = std::str::from_utf8(name_bytes) {
                        dns_sans.push(dns.to_owned());
                    }
                }
                // uniformResourceIdentifier [6] IMPLICIT IA5String
                0x86 => {
                    if let Ok(uri) = std::str::from_utf8(name_bytes) {
                        uri_sans.push(uri.to_owned());
                    }
                }
                // iPAddress [7] IMPLICIT OCTET STRING
                0x87 => {
                    if let Ok(octets) = <[u8; 4]>::try_from(name_bytes) {
                        ip_sans.push(Ipv4Addr::from(octets).to_string());
                    } else if let Ok(octets) = <[u8; 16]>::try_from(name_bytes) {
                        ip_sans.push(Ipv6Addr::from(octets).to_string());
                    }
                }
                _ => {}
            }
        }
    }
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

const fn status_rank(s: TlsCertStatus) -> u8 {
    match s {
        TlsCertStatus::Expired => 0,
        TlsCertStatus::ParseError => 1,
        TlsCertStatus::ExpiringSoon => 2,
        TlsCertStatus::Valid => 3,
    }
}

/// Analyzes K8s 1.35–1.36 `certificates.k8s.io` `PodCertificateRequest` objects (`P0-5`).
///
/// Extracts workload binding (`podName`, `podUID`, `nodeName`, `serviceAccountName`, `signerName`),
/// lifecycle state (`Pending`, `Issued`, `Denied`, `Failed`, `Expired`), optional PEM certificate
/// validity / SPIFFE URI SAN via [`parse_x509_certificate`], and sorts failures/expiring requests first.
#[must_use]
pub fn analyze_pod_certificate_requests(
    cluster_id: &ClusterId,
    raw_items: &[Value],
    now_epoch_ms: i64,
) -> Vec<PodCertificateRequestInfo> {
    let mut out = Vec::with_capacity(raw_items.len());

    for obj in raw_items {
        let name = json_str(obj, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let ns = json_str(obj, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_owned();
        let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
        let version = json_str(obj, &["apiVersion"])
            .and_then(|av| av.split_once('/').map(|(_, v)| v))
            .filter(|v| !v.is_empty())
            .unwrap_or("v1beta1");

        let pod_name = json_str(obj, &["spec", "podName"]).unwrap_or("").to_owned();
        let pod_uid = json_str(obj, &["spec", "podUID"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let node_name = json_str(obj, &["spec", "nodeName"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let service_account_name = json_str(obj, &["spec", "serviceAccountName"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let signer_name = json_str(obj, &["spec", "signerName"])
            .unwrap_or("")
            .to_owned();

        let mut spiffe_id: Option<String> = None;
        let mut not_before_epoch_ms: Option<i64> =
            json_str(obj, &["status", "notBefore"]).and_then(parse_rfc3339_epoch_ms);
        let mut not_after_epoch_ms: Option<i64> =
            json_str(obj, &["status", "notAfter"]).and_then(parse_rfc3339_epoch_ms);

        let cert_chain =
            json_str(obj, &["status", "certificateChain"]).filter(|s| !s.trim().is_empty());
        if let Some(chain_pem) = cert_chain
            && let Ok(parsed) = parse_x509_certificate(chain_pem.as_bytes())
        {
            spiffe_id = parsed
                .uri_sans
                .iter()
                .find(|u| u.starts_with("spiffe://"))
                .cloned();
            if not_before_epoch_ms.is_none() {
                not_before_epoch_ms = Some(parsed.not_before_epoch_ms);
            }
            if not_after_epoch_ms.is_none() {
                not_after_epoch_ms = Some(parsed.not_after_epoch_ms);
            }
        }

        let days_remaining =
            not_after_epoch_ms.map(|na| na.saturating_sub(now_epoch_ms) / MS_PER_DAY);

        let (state, condition_message) =
            classify_pcr_state(obj, cert_chain.is_some(), not_after_epoch_ms, now_epoch_ms);

        out.push(PodCertificateRequestInfo {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef {
                    group: "certificates.k8s.io".to_owned(),
                    version: version.to_owned(),
                    kind: "PodCertificateRequest".to_owned(),
                    plural: "podcertificaterequests".to_owned(),
                    namespaced: true,
                    short_names: vec!["pcr".to_owned()],
                    category: ResourceCategory::Rbac,
                },
                namespace: Some(ns),
                name,
                uid: ResourceUid::from(uid),
            },
            pod_name,
            pod_uid,
            node_name,
            service_account_name,
            signer_name,
            spiffe_id,
            state,
            not_before_epoch_ms,
            not_after_epoch_ms,
            days_remaining,
            condition_message,
        });
    }

    out.sort_by(|a, b| {
        pcr_state_rank(a.state)
            .cmp(&pcr_state_rank(b.state))
            .then_with(|| {
                a.days_remaining
                    .unwrap_or(i64::MAX)
                    .cmp(&b.days_remaining.unwrap_or(i64::MAX))
            })
            .then_with(|| a.key.display_qualified().cmp(&b.key.display_qualified()))
    });

    out
}

fn classify_pcr_state(
    obj: &Value,
    has_cert_chain: bool,
    not_after_epoch_ms: Option<i64>,
    now_epoch_ms: i64,
) -> (PodCertRequestState, Option<String>) {
    let mut denied_msg: Option<String> = None;
    let mut failed_msg: Option<String> = None;
    let mut issued_cond = false;
    let mut fallback_msg: Option<String> = None;

    if let Some(conds) = json_at(obj, &["status", "conditions"]).and_then(Value::as_array) {
        for c in conds {
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or("");
            let status = c.get("status").and_then(Value::as_str).unwrap_or("");
            let msg = c
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if fallback_msg.is_none() {
                fallback_msg.clone_from(&msg);
            }
            if ctype.eq_ignore_ascii_case("Denied") && status.eq_ignore_ascii_case("True") {
                denied_msg = msg.or_else(|| Some("PodCertificateRequest denied".to_owned()));
            } else if ctype.eq_ignore_ascii_case("Failed") && status.eq_ignore_ascii_case("True") {
                failed_msg = msg.or_else(|| Some("PodCertificateRequest failed".to_owned()));
            } else if ctype.eq_ignore_ascii_case("Issued") && status.eq_ignore_ascii_case("True") {
                issued_cond = true;
            }
        }
    }

    if let Some(msg) = failed_msg {
        return (PodCertRequestState::Failed, Some(msg));
    }
    if let Some(msg) = denied_msg {
        return (PodCertRequestState::Denied, Some(msg));
    }
    if let Some(na) = not_after_epoch_ms
        && na <= now_epoch_ms
    {
        return (
            PodCertRequestState::Expired,
            fallback_msg.or_else(|| Some("Issued certificate has expired".to_owned())),
        );
    }
    if issued_cond || has_cert_chain {
        return (PodCertRequestState::Issued, fallback_msg);
    }
    (PodCertRequestState::Pending, fallback_msg)
}

const fn pcr_state_rank(s: PodCertRequestState) -> u8 {
    match s {
        PodCertRequestState::Failed => 0,
        PodCertRequestState::Denied => 1,
        PodCertRequestState::Expired => 2,
        PodCertRequestState::Pending => 3,
        PodCertRequestState::Issued => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn dom32_parse_x509_name_decodes_bmp_string_utf16be() {
        let utf16be: Vec<u8> = "corp-ca"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let atv = tlv(0x30, &[tlv(0x06, OID_CN), tlv(0x1E, &utf16be)].concat());
        let rdn = tlv(0x31, &atv);
        let parsed = parse_x509_name(&rdn);
        assert_eq!(parsed.cn.as_deref(), Some("corp-ca"));
        assert_eq!(parsed.dn, "CN=corp-ca");
    }

    #[test]
    fn cert_strength_detects_weak_rsa_sha1_and_cn_san_mismatch() {
        let mut cert = ParsedX509Certificate {
            subject_cn: Some("api.internal.example".to_owned()),
            dns_sans: vec!["other.example".to_owned()],
            ..ParsedX509Certificate::default()
        };
        assert!(has_cn_san_mismatch(&cert));
        cert.dns_sans = vec!["*.example.com".to_owned()];
        cert.subject_cn = Some("evil-example.com".to_owned());
        assert!(has_cn_san_mismatch(&cert));
        cert.subject_cn = Some("a.b.example.com".to_owned());
        assert!(has_cn_san_mismatch(&cert));
        cert.subject_cn = Some("API.Example.com".to_owned());
        assert!(!has_cn_san_mismatch(&cert));

        // Synthetic minimal DER cert with SHA-1-with-RSA and 1024-bit (128-byte, MSB 0x80) RSA modulus
        let mut modulus = vec![0x00, 0x80];
        modulus.resize(130, 0xAB); // 129 significant bytes starting with 0x80 => 1032 bits
        // Trim to exact 128 significant bytes = 1024 bits (leading 0x00 sign pad + 128 bytes starting 0x80)
        modulus.truncate(129);
        let rsa_pub = tlv(
            0x30,
            &[tlv(0x02, &modulus), tlv(0x02, &[0x01, 0x00, 0x01])].concat(),
        );
        let mut bitstr = vec![0x00];
        bitstr.extend_from_slice(&rsa_pub);
        let spki = tlv(
            0x30,
            &[
                tlv(
                    0x30,
                    &tlv(
                        0x06,
                        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
                    ),
                ),
                tlv(0x03, &bitstr),
            ]
            .concat(),
        );
        let sig_alg = tlv(
            0x30,
            &tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05],
            ),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0x02, &[0x01]),
                sig_alg,
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                spki,
            ]
            .concat(),
        );
        let full = tlv(0x30, &tbs);
        let (bits, weak_sig) = inspect_cert_strength(&full);
        assert_eq!(bits, Some(1024));
        assert!(weak_sig);

        // ecdsa-with-SHA1 (1.2.840.10045.4.1) also detected as weak signature
        let ecdsa_sig = tlv(
            0x30,
            &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01]),
        );
        let tbs_ec = tlv(
            0x30,
            &[
                tlv(0x02, &[0x01]),
                ecdsa_sig,
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
            ]
            .concat(),
        );
        assert!(inspect_cert_strength(&tlv(0x30, &tbs_ec)).1);
    }
}

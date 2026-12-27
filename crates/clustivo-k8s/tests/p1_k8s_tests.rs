//! Integration and unit tests for P1 `clustivo-k8s` deliverables:
//! - `P1-2`: Bounded OpenAPI v3/v2 `raw_schema_json` (cycles, shared sibling `$ref`, caps)
//! - `P1-3`: Loopback HTTP/TLS diagnostic bench (SSRF rejection, no redirect follow, redaction,
//!   phase timings, X.509 DER summary parsing)
//! - `P1-4`: vCluster sleep/wakeup and DevPod bridge (argv safety, JSON parsers)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use clustivo_k8s::{
    MAX_RAW_SCHEMA_DEFS, MAX_RAW_SCHEMA_JSON_BYTES, build_devpod_delete_argv,
    build_devpod_ssh_argv, build_devpod_stop_argv, build_devpod_up_argv, build_vcluster_sleep_argv,
    build_vcluster_wakeup_argv, is_sensitive_response_header, parse_devpod_workspaces,
    parse_http1_response_head, parse_openapi_v2_document, parse_openapi_v3_document,
    parse_vcluster_sleep_statuses, parse_x509_cert_summary, redact_response_headers,
    resolve_verified_loopback_addr, run_http_diagnostic_bench, validate_local_target_name,
};
use clustivo_types::{ClusterId, HttpBenchmarkSpec, PortForwardId};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

// ============================================================================
// P1-2: Bounded OpenAPI v3 / v2 raw_schema_json
// ============================================================================

#[test]
fn p1_2_shared_sibling_refs_expand_and_cycles_terminate() {
    let v3 = json!({
        "openapi": "3.0.0",
        "components": {
            "schemas": {
                "io.example.v1.Port": {
                    "type": "object",
                    "properties": {
                        "number": { "type": "integer", "format": "int32" },
                        "protocol": { "type": "string", "enum": ["TCP", "UDP"] }
                    }
                },
                "io.example.v1.Node": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "next": { "$ref": "#/components/schemas/io.example.v1.Node" },
                        "alt": { "$ref": "#/components/schemas/io.example.v1.Other" }
                    }
                },
                "io.example.v1.Other": {
                    "type": "object",
                    "properties": {
                        "back": { "$ref": "#/components/schemas/io.example.v1.Node" }
                    }
                },
                "io.example.v1.Widget": {
                    "type": "object",
                    "description": "Widget CRD",
                    "x-kubernetes-group-version-kind": [
                        { "group": "example.io", "version": "v1", "kind": "Widget" }
                    ],
                    "properties": {
                        "primaryPort": { "$ref": "#/components/schemas/io.example.v1.Port" },
                        "backupPort": { "$ref": "#/components/schemas/io.example.v1.Port" },
                        "missing": { "$ref": "#/components/schemas/io.example.v1.DoesNotExist" },
                        "tree": { "$ref": "#/components/schemas/io.example.v1.Node" }
                    }
                }
            }
        }
    });

    let doc = parse_openapi_v3_document(&ClusterId::from("c1"), "example.io/v1", "Widget", &v3)
        .expect("widget schema should parse");

    let primary = doc
        .fields
        .iter()
        .find(|f| f.name == "primaryPort")
        .expect("primaryPort field");
    let backup = doc
        .fields
        .iter()
        .find(|f| f.name == "backupPort")
        .expect("backupPort field");
    assert_eq!(primary.children.len(), 2, "primaryPort must expand Port");
    assert_eq!(
        backup.children.len(),
        2,
        "backupPort must also expand shared sibling Port"
    );

    let raw = doc
        .raw_schema_json
        .as_ref()
        .expect("raw_schema_json must be populated");
    let bundled_defs = raw
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("bundled components.schemas");
    assert!(bundled_defs.contains_key("io.example.v1.Port"));
    assert!(bundled_defs.contains_key("io.example.v1.Node"));
    assert!(bundled_defs.contains_key("io.example.v1.Other"));
    assert!(!bundled_defs.contains_key("io.example.v1.DoesNotExist"));
    assert!(serde_json::to_vec(raw).expect("serialize raw").len() <= MAX_RAW_SCHEMA_JSON_BYTES);
}

#[test]
fn p1_2_enforces_max_def_count_and_serialized_size_cap() {
    // 1. Def count cap (> 256 referenced defs).
    let mut schemas = serde_json::Map::new();
    let mut root_props = serde_json::Map::new();
    for i in 0..320 {
        let def_name = format!("io.example.v1.Def{i:03}");
        schemas.insert(
            def_name.clone(),
            json!({
                "type": "object",
                "properties": { "val": { "type": "string" } }
            }),
        );
        root_props.insert(
            format!("f{i:03}"),
            json!({ "$ref": format!("#/components/schemas/{def_name}") }),
        );
    }
    schemas.insert(
        "io.example.v1.ManyRefs".to_owned(),
        json!({
            "type": "object",
            "x-kubernetes-group-version-kind": [
                { "group": "example.io", "version": "v1", "kind": "ManyRefs" }
            ],
            "properties": root_props
        }),
    );
    let many_doc = json!({ "components": { "schemas": schemas } });
    let parsed_many = parse_openapi_v3_document(
        &ClusterId::from("c1"),
        "example.io/v1",
        "ManyRefs",
        &many_doc,
    )
    .expect("many refs schema");
    let raw_many = parsed_many
        .raw_schema_json
        .as_ref()
        .expect("raw_schema_json present");
    let count = raw_many
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("schemas map")
        .len();
    assert!(
        count <= MAX_RAW_SCHEMA_DEFS,
        "expected <= {MAX_RAW_SCHEMA_DEFS} defs, got {count}"
    );
    assert!(serde_json::to_vec(raw_many).expect("serialize").len() <= MAX_RAW_SCHEMA_JSON_BYTES);

    // 2. Serialized byte size cap (> 512 KiB referenced defs).
    let huge_desc = "x".repeat(128 * 1024);
    let mut big_schemas = serde_json::Map::new();
    let mut big_props = serde_json::Map::new();
    for i in 0..8 {
        let def_name = format!("io.example.v1.Big{i}");
        big_schemas.insert(
            def_name.clone(),
            json!({
                "type": "object",
                "description": huge_desc,
                "properties": { "a": { "type": "string" } }
            }),
        );
        big_props.insert(
            format!("b{i}"),
            json!({ "$ref": format!("#/components/schemas/{def_name}") }),
        );
    }
    big_schemas.insert(
        "io.example.v1.HugeRoot".to_owned(),
        json!({
            "type": "object",
            "x-kubernetes-group-version-kind": [
                { "group": "example.io", "version": "v1", "kind": "HugeRoot" }
            ],
            "properties": big_props
        }),
    );
    let big_doc = json!({ "components": { "schemas": big_schemas } });
    let parsed_big = parse_openapi_v3_document(
        &ClusterId::from("c1"),
        "example.io/v1",
        "HugeRoot",
        &big_doc,
    )
    .expect("huge schema");
    let raw_big = parsed_big
        .raw_schema_json
        .as_ref()
        .expect("raw_schema_json bounded instead of panicking");
    let byte_len = serde_json::to_vec(raw_big).expect("serialize").len();
    assert!(
        byte_len <= MAX_RAW_SCHEMA_JSON_BYTES,
        "expected <= {MAX_RAW_SCHEMA_JSON_BYTES} bytes, got {byte_len}"
    );
}

#[test]
fn p1_2_v2_populates_raw_schema_json_with_definitions() {
    let v2 = json!({
        "swagger": "2.0",
        "definitions": {
            "io.k8s.api.core.v1.Nested": {
                "type": "object",
                "properties": { "ok": { "type": "boolean" } }
            },
            "io.k8s.api.core.v1.Simple": {
                "type": "object",
                "x-kubernetes-group-version-kind": [
                    { "group": "", "version": "v1", "kind": "Simple" }
                ],
                "properties": {
                    "nested": { "$ref": "#/definitions/io.k8s.api.core.v1.Nested" }
                }
            }
        }
    });
    let doc =
        parse_openapi_v2_document(&ClusterId::from("c1"), "v1", "Simple", &v2).expect("v2 schema");
    let raw = doc.raw_schema_json.as_ref().expect("v2 raw_schema_json");
    assert!(
        raw.pointer("/definitions/io.k8s.api.core.v1.Nested")
            .is_some()
    );
}

// ============================================================================
// P1-3: Loopback HTTP/TLS Diagnostic Bench
// ============================================================================

#[tokio::test]
async fn p1_3_rejects_ssrf_and_non_canonical_loopback_targets() {
    let spec = HttpBenchmarkSpec {
        port_forward_id: PortForwardId::new("pf-ssrf"),
        path: "/".to_owned(),
        method: "GET".to_owned(),
        total_requests: 1,
        concurrency: 1,
        timeout_ms: 500,
        headers: BTreeMap::new(),
        ..HttpBenchmarkSpec::default()
    };

    for bad_host in [
        "::ffff:169.254.169.254",
        "[::ffff:169.254.169.254]",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "0x7f000001",
        "127.1",
        "example.com",
        "127.0.0.1.nip.io",
        "0.0.0.0",
        "::",
        "[::2]",
        "[127.0.0.1]",
        "",
    ] {
        let err = resolve_verified_loopback_addr(bad_host, 8080)
            .await
            .expect_err("expected loopback rejection");
        assert!(
            err.message.contains("loopback"),
            "expected loopback message for `{bad_host}`, got: {}",
            err.message
        );
        let bench_err = run_http_diagnostic_bench(bad_host, 8080, &spec, CancellationToken::new())
            .await
            .expect_err("expected bench loopback rejection");
        assert!(bench_err.message.contains("loopback"));
    }

    assert_eq!(
        resolve_verified_loopback_addr("127.0.0.1", 8080)
            .await
            .expect("127.0.0.1 ok"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
    );
    assert_eq!(
        resolve_verified_loopback_addr("[::1]", 8080)
            .await
            .expect("[::1] ok"),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)
    );
}

#[tokio::test]
async fn p1_3_does_not_follow_302_and_redacts_sensitive_headers() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_port = target_listener.local_addr().expect("target addr").port();
    let cancel_srv = CancellationToken::new();

    let target_hits_bg = Arc::clone(&target_hits);
    let tok1 = cancel_srv.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                () = tok1.cancelled() => break,
                res = target_listener.accept() => res,
            };
            let Ok((mut s, _)) = acc else {
                break;
            };
            target_hits_bg.fetch_add(1, Ordering::AcqRel);
            drop(
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await,
            );
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect");
    let redirect_port = redirect_listener
        .local_addr()
        .expect("redirect addr")
        .port();
    let tok2 = cancel_srv.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                () = tok2.cancelled() => break,
                res = redirect_listener.accept() => res,
            };
            let Ok((mut s, _)) = acc else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                drop(s.read(&mut buf).await);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\n\
                     Location: http://127.0.0.1:{target_port}/secret\r\n\
                     Set-Cookie: session=super-secret\r\n\
                     Authorization: Bearer eyJhbGciOi\r\n\
                     Cookie: sid=abc\r\n\
                     x-auth-token: tok-123\r\n\
                     x-csrf-token: csrf-456\r\n\
                     X-Safe-Header: hello\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                drop(s.write_all(resp.as_bytes()).await);
                drop(s.flush().await);
            });
        }
    });

    let spec = HttpBenchmarkSpec {
        port_forward_id: PortForwardId::new("pf-diag-302"),
        path: "/start".to_owned(),
        method: "GET".to_owned(),
        total_requests: 3,
        concurrency: 1,
        timeout_ms: 2_000,
        headers: BTreeMap::new(),
        use_tls: false,
        tls_server_name: None,
        insecure_skip_tls_verify: false,
    };

    let result =
        run_http_diagnostic_bench("127.0.0.1", redirect_port, &spec, CancellationToken::new())
            .await
            .expect("diagnostic bench should succeed");
    cancel_srv.cancel();

    assert_eq!(result.base.succeeded, 3);
    assert_eq!(result.base.status_counts.get(&302).copied(), Some(3));
    assert_eq!(
        target_hits.load(Ordering::Acquire),
        0,
        "HTTP 302 redirect MUST NOT be followed"
    );
    assert!(result.tls.is_none());
    assert!(result.tls_handshake_ms.is_none());
    assert!(result.ttfb_p99_ms >= result.ttfb_p50_ms);
    assert!(result.base.p99_ms >= result.base.p50_ms);

    let find_hdr = |name: &str| -> Option<&str> {
        result
            .response_headers_preview
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(find_hdr("Set-Cookie"), Some("[REDACTED]"));
    assert_eq!(find_hdr("Authorization"), Some("[REDACTED]"));
    assert_eq!(find_hdr("Cookie"), Some("[REDACTED]"));
    assert_eq!(find_hdr("x-auth-token"), Some("[REDACTED]"));
    assert_eq!(find_hdr("x-csrf-token"), Some("[REDACTED]"));
    assert_eq!(find_hdr("X-Safe-Header"), Some("hello"));
    assert_eq!(
        find_hdr("Location"),
        Some(format!("http://127.0.0.1:{target_port}/secret").as_str())
    );
}

#[test]
fn p1_3_header_redaction_and_head_parser_unit() {
    for sensitive in [
        "Set-Cookie",
        "authorization",
        "COOKIE",
        "x-auth-token",
        "X-CSRF-TOKEN",
        "Proxy-Authorization",
        "WWW-Authenticate",
        "X-API-Key",
    ] {
        assert!(is_sensitive_response_header(sensitive));
    }
    assert!(!is_sensitive_response_header("Content-Type"));

    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nX-Auth-Token: leak\r\nServer: nginx";
    let (code, hdrs, cl) = parse_http1_response_head(raw).expect("parse head");
    assert_eq!(code, 200);
    assert_eq!(cl, Some(42));
    let redacted = redact_response_headers(&hdrs);
    assert_eq!(
        redacted,
        vec![
            ("Content-Length".to_owned(), "42".to_owned()),
            ("X-Auth-Token".to_owned(), "[REDACTED]".to_owned()),
            ("Server".to_owned(), "nginx".to_owned()),
        ]
    );
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_rdn(oid: &[u8], val: &str) -> Vec<u8> {
    let mut atv = der_tlv(0x06, oid);
    atv.extend(der_tlv(0x0c, val.as_bytes()));
    der_tlv(0x31, &der_tlv(0x30, &atv))
}

#[test]
fn p1_3_parses_x509_der_subject_issuer_expiry_and_sans() {
    let oid_cn = &[0x55, 0x04, 0x03];
    let oid_o = &[0x55, 0x04, 0x0a];
    let oid_san = &[0x55, 0x1d, 0x11];

    let mut issuer_body = der_rdn(oid_cn, "local-ca");
    issuer_body.extend(der_rdn(oid_o, "Clustivo"));
    let issuer = der_tlv(0x30, &issuer_body);

    let mut subj_body = der_rdn(oid_cn, "localhost");
    subj_body.extend(der_rdn(oid_o, "Dev"));
    let subject = der_tlv(0x30, &subj_body);

    let mut validity_body = der_tlv(0x17, b"250101000000Z");
    validity_body.extend(der_tlv(0x17, b"300615123456Z"));
    let validity = der_tlv(0x30, &validity_body);

    // SAN extension: dNSName("localhost") + iPAddress(127.0.0.1)
    let mut gn = der_tlv(0x82, b"localhost");
    gn.extend(der_tlv(0x87, &[127, 0, 0, 1]));
    let san_oct = der_tlv(0x04, &der_tlv(0x30, &gn));
    let mut san_ext = der_tlv(0x06, oid_san);
    san_ext.extend(san_oct);
    let extensions = der_tlv(0xa3, &der_tlv(0x30, &der_tlv(0x30, &san_ext)));

    let mut tbs = der_tlv(0xa0, &der_tlv(0x02, &[2])); // v3
    tbs.extend(der_tlv(0x02, &[1])); // serial
    tbs.extend(der_tlv(0x30, &[])); // sig alg
    tbs.extend(issuer);
    tbs.extend(validity);
    tbs.extend(subject);
    tbs.extend(der_tlv(0x30, &[])); // spki
    tbs.extend(extensions);

    let cert = der_tlv(0x30, &der_tlv(0x30, &tbs));
    let (subj, iss, not_after, sans) =
        parse_x509_cert_summary(&cert).expect("parse synthetic X.509 DER cert");
    assert_eq!(subj, "CN=localhost, O=Dev");
    assert_eq!(iss, "CN=local-ca, O=Clustivo");
    assert_eq!(not_after.as_deref(), Some("2030-06-15T12:34:56Z"));
    assert_eq!(sans, vec!["localhost", "127.0.0.1"]);
}

// ============================================================================
// P1-4: vCluster Sleep / WakeUp & DevPod Bridge
// ============================================================================

#[test]
fn p1_4_rejects_flag_injection_and_invalid_names() {
    for bad in [
        "",
        "-flag",
        "--delete",
        "bad name",
        "bad;id",
        "../escape",
        "UPPER",
        "-leading",
        "trailing-",
        "line\nbreak",
    ] {
        assert!(
            validate_local_target_name(bad, "test").is_err(),
            "expected rejection for `{bad:?}`"
        );
        assert!(build_vcluster_sleep_argv(bad, "default").is_err());
        assert!(build_vcluster_wakeup_argv("vc1", bad).is_err());
        assert!(build_devpod_up_argv(bad).is_err());
        assert!(build_devpod_stop_argv(bad).is_err());
        assert!(build_devpod_delete_argv(bad).is_err());
        assert!(build_devpod_ssh_argv(bad, None).is_err());
    }
}

#[test]
fn p1_4_builds_safe_vcluster_and_devpod_argv() {
    assert_eq!(
        build_vcluster_sleep_argv("dev-vc", "team-a").expect("sleep argv"),
        (
            "vcluster",
            vec![
                "sleep".to_owned(),
                "dev-vc".to_owned(),
                "--namespace".to_owned(),
                "team-a".to_owned(),
            ]
        )
    );
    assert_eq!(
        build_vcluster_wakeup_argv("dev-vc", "team-a").expect("wakeup argv"),
        (
            "vcluster",
            vec![
                "wakeup".to_owned(),
                "dev-vc".to_owned(),
                "--namespace".to_owned(),
                "team-a".to_owned(),
            ]
        )
    );
    assert_eq!(
        build_devpod_up_argv("my-ws").expect("up argv"),
        ("devpod", vec!["up".to_owned(), "my-ws".to_owned()])
    );
    assert_eq!(
        build_devpod_stop_argv("my-ws").expect("stop argv"),
        ("devpod", vec!["stop".to_owned(), "my-ws".to_owned()])
    );
    assert_eq!(
        build_devpod_delete_argv("my-ws").expect("delete argv"),
        ("devpod", vec!["delete".to_owned(), "my-ws".to_owned()])
    );
    assert_eq!(
        build_devpod_ssh_argv("my-ws", None).expect("ssh argv bare"),
        ("devpod", vec!["ssh".to_owned(), "my-ws".to_owned()])
    );
    let cmd = vec![
        "/bin/sh".to_owned(),
        "-lc".to_owned(),
        "uname -a".to_owned(),
    ];
    assert_eq!(
        build_devpod_ssh_argv("my-ws", Some(&cmd)).expect("ssh argv cmd"),
        (
            "devpod",
            vec![
                "ssh".to_owned(),
                "my-ws".to_owned(),
                "--".to_owned(),
                "/bin/sh".to_owned(),
                "-lc".to_owned(),
                "uname -a".to_owned(),
            ]
        )
    );
    let bad_cmd = vec!["echo\nrm".to_owned()];
    assert!(build_devpod_ssh_argv("my-ws", Some(&bad_cmd)).is_err());
}

#[test]
fn p1_4_parses_vcluster_and_devpod_json_outputs() {
    let vc_json = r#"[
        {"Name":"vc-a","Namespace":"ns-1","Status":"Running"},
        {"name":"vc-b","namespace":"ns-2","status":"Sleeping"},
        {"Name":"vc-c","Namespace":"ns-3","Status":"Paused","Sleeping":true}
    ]"#;
    let vcs = parse_vcluster_sleep_statuses(vc_json).expect("parse vclusters");
    assert_eq!(vcs.len(), 3);
    assert!(!vcs[0].sleeping);
    assert!(vcs[1].sleeping);
    assert!(vcs[2].sleeping);
    assert_eq!(vcs[2].namespace, "ns-3");

    let dp_json = r#"[
        {"id":"ws-1","provider":"docker","status":"Running","source":"github.com/org/repo","ide":"vscode"},
        {"id":"ws-2","provider":{"name":"kubernetes"},"status":"Stopped","source":{"localFolder":"/tmp/proj"},"ide":{"name":"none"}}
    ]"#;
    let dps = parse_devpod_workspaces(dp_json).expect("parse devpod");
    assert_eq!(dps.len(), 2);
    assert_eq!(dps[0].provider, "docker");
    assert_eq!(dps[0].source, "github.com/org/repo");
    assert_eq!(dps[0].ide, "vscode");
    assert_eq!(dps[1].provider, "kubernetes");
    assert_eq!(dps[1].source, "/tmp/proj");
    assert_eq!(dps[1].ide, "none");
}

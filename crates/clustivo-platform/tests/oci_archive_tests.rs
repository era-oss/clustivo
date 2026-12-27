#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use clustivo_platform::oci_archive::{
    OciPullCredentials, discover_local_oci_credentials_from_paths, fetch_oci_image_from_registry,
    parse_local_oci_tar_archive,
};
use clustivo_platform::updater::crypto::{encode_base64, sha256_hex};
use flate2::Compression;
use flate2::write::GzEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tar::{Builder, Header};

fn append_tar_bytes(builder: &mut Builder<Vec<u8>>, path: &str, data: &[u8]) {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, path, data).unwrap();
}

fn build_layer_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = Builder::new(Vec::new());
    for (path, content) in files {
        append_tar_bytes(&mut builder, path, content);
    }
    builder.into_inner().unwrap()
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn zstd_bytes(raw: &[u8]) -> Vec<u8> {
    compress_to_vec(raw, CompressionLevel::Fastest)
}

#[test]
fn parses_docker_save_tar_with_uncompressed_gzip_and_zstd_layers() {
    let layer0_tar = build_layer_tar(&[("etc/app.conf", b"mode=prod\n")]);
    let layer1_gz = gzip_bytes(&build_layer_tar(&[("app/server", b"binary-bytes-here")]));
    let layer2_zst = zstd_bytes(&build_layer_tar(&[(
        "app/data.zst.txt",
        b"hello from zstd layer",
    )]));

    let config_json = serde_json::json!({
        "os": "linux",
        "architecture": "amd64",
        "config": {
            "User": "1000:1000",
            "Env": ["APP_ENV=prod", "DB_PASSWORD=super-secret"],
            "ExposedPorts": { "8080/tcp": {} },
            "Entrypoint": ["/app/server"]
        },
        "history": [
            { "created_by": "COPY etc/app.conf /etc/app.conf" },
            { "created_by": "RUN echo noop", "empty_layer": true },
            { "created_by": "COPY app/server /app/server" },
            { "created_by": "COPY app/data.zst.txt /app/data.zst.txt" }
        ]
    });
    let config_bytes = serde_json::to_vec(&config_json).unwrap();
    let manifest_json = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["ghcr.io/example/demo:v1.0.0"],
        "Layers": [
            "layer0/layer.tar",
            "layer1/layer.tar.gz",
            "layer2/layer.tar.zst"
        ]
    }]);
    let manifest_bytes = serde_json::to_vec(&manifest_json).unwrap();

    let mut outer = Builder::new(Vec::new());
    append_tar_bytes(&mut outer, "manifest.json", &manifest_bytes);
    append_tar_bytes(&mut outer, "config.json", &config_bytes);
    append_tar_bytes(&mut outer, "layer0/layer.tar", &layer0_tar);
    append_tar_bytes(&mut outer, "layer1/layer.tar.gz", &layer1_gz);
    append_tar_bytes(&mut outer, "layer2/layer.tar.zst", &layer2_zst);
    let archive_bytes = outer.into_inner().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let tar_path = dir.path().join("demo.tar");
    std::fs::write(&tar_path, &archive_bytes).unwrap();

    let parsed = parse_local_oci_tar_archive(&tar_path).unwrap();
    assert_eq!(parsed.image_ref, "ghcr.io/example/demo:v1.0.0");
    assert_eq!(parsed.default_user, "1000:1000");
    assert_eq!(
        parsed.env_vars_redacted,
        vec!["APP_ENV=prod", "DB_PASSWORD=[REDACTED]"]
    );
    assert_eq!(parsed.layers.len(), 3);
    assert_eq!(parsed.layers[0].entries[0].path, "etc/app.conf");
    assert_eq!(
        parsed.layers[0].entries[0].content_sha256,
        sha256_hex(b"mode=prod\n")
    );
    assert_eq!(parsed.layers[1].entries[0].path, "app/server");
    assert_eq!(parsed.layers[2].entries[0].path, "app/data.zst.txt");
    assert_eq!(
        parsed.layers[2].entries[0].content_sha256,
        sha256_hex(b"hello from zstd layer")
    );
    assert!(parsed.layers[2].decompression_skipped_reason.is_none());
    assert!(parsed.layers[2].created_by.contains("data.zst.txt"));
}

#[test]
fn parses_oci_layout_tar_and_verifies_blob_digests() {
    let layer_gz = zstd_bytes(&build_layer_tar(&[("usr/local/bin/tool", b"tool-bin")]));
    let layer_digest = format!("sha256:{}", sha256_hex(&layer_gz));
    let layer_hex = layer_digest.strip_prefix("sha256:").unwrap();

    let config_bytes = serde_json::to_vec(&serde_json::json!({
        "os": "linux",
        "architecture": "arm64",
        "config": { "User": "nonroot" },
        "history": [{ "created_by": "ADD tool /usr/local/bin/tool" }]
    }))
    .unwrap();
    let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));
    let config_hex = config_digest.strip_prefix("sha256:").unwrap();

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
            "digest": layer_digest,
            "size": layer_gz.len()
        }]
    }))
    .unwrap();
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let manifest_hex = manifest_digest.strip_prefix("sha256:").unwrap();

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest,
            "size": manifest_bytes.len()
        }]
    }))
    .unwrap();

    let mut outer = Builder::new(Vec::new());
    append_tar_bytes(
        &mut outer,
        "oci-layout",
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    );
    append_tar_bytes(&mut outer, "index.json", &index_bytes);
    append_tar_bytes(
        &mut outer,
        &format!("blobs/sha256/{manifest_hex}"),
        &manifest_bytes,
    );
    append_tar_bytes(
        &mut outer,
        &format!("blobs/sha256/{config_hex}"),
        &config_bytes,
    );
    append_tar_bytes(&mut outer, &format!("blobs/sha256/{layer_hex}"), &layer_gz);
    let archive_bytes = outer.into_inner().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let tar_path = dir.path().join("oci-layout.tar");
    std::fs::write(&tar_path, &archive_bytes).unwrap();

    let parsed = parse_local_oci_tar_archive(&tar_path).unwrap();
    assert_eq!(parsed.manifest_digest, manifest_digest);
    assert_eq!(parsed.architecture, "arm64");
    assert_eq!(parsed.default_user, "nonroot");
    assert_eq!(parsed.layers.len(), 1);
    assert_eq!(parsed.layers[0].entries[0].path, "usr/local/bin/tool");
}

#[test]
fn rejects_tar_path_traversal_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Path traversal inside outer tar (raw GNU header bytes to bypass builder checks).
    let mut raw_buf = Vec::new();
    raw_buf.extend_from_slice(&[0u8; 512]);
    let name = b"../escape.json";
    raw_buf[..name.len()].copy_from_slice(name);
    raw_buf[100..107].copy_from_slice(b"0000644");
    raw_buf[124..135].copy_from_slice(b"00000000002");
    raw_buf[136..147].copy_from_slice(b"00000000000");
    raw_buf[148..156].copy_from_slice(b"        ");
    raw_buf[156] = b'0';
    let cksum: u32 = raw_buf.iter().map(|&b| u32::from(b)).sum();
    let ck_str = format!("{cksum:06o}\0 ");
    raw_buf[148..156].copy_from_slice(ck_str.as_bytes());
    raw_buf.extend_from_slice(b"{}");
    raw_buf.extend_from_slice(&[0u8; 510]);
    raw_buf.extend_from_slice(&[0u8; 1024]);

    let traversal_path = dir.path().join("traversal.tar");
    std::fs::write(&traversal_path, &raw_buf).unwrap();
    let err = parse_local_oci_tar_archive(&traversal_path).unwrap_err();
    assert!(err.message.contains(".."), "unexpected error: {err}");

    // 2. Reject symlink on disk (Unix)
    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.tar");
        std::os::unix::fs::symlink(&traversal_path, &link_path).unwrap();
        let err = parse_local_oci_tar_archive(&link_path).unwrap_err();
        assert!(err.message.contains("symlink"), "unexpected error: {err}");
    }
}

#[test]
fn discovers_local_credentials_across_docker_and_podman_auth_files() {
    let dir = tempfile::tempdir().unwrap();
    let docker_cfg = dir.path().join("docker-config.json");
    let podman_auth = dir.path().join("podman-auth.json");

    let docker_b64 = encode_base64(b"alice:docker-pass");
    std::fs::write(
        &docker_cfg,
        serde_json::to_vec(&serde_json::json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": docker_b64 }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let podman_b64 = encode_base64(b"robot:podman-pass");
    std::fs::write(
        &podman_auth,
        serde_json::to_vec(&serde_json::json!({
            "auths": {
                "ghcr.io": { "auth": podman_b64 }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let paths = [docker_cfg, podman_auth];
    let docker_creds = discover_local_oci_credentials_from_paths("docker.io", &paths).unwrap();
    assert_eq!(docker_creds.username.as_deref(), Some("alice"));
    assert_eq!(docker_creds.password.as_deref(), Some("docker-pass"));

    let ghcr_creds = discover_local_oci_credentials_from_paths("ghcr.io", &paths).unwrap();
    assert_eq!(ghcr_creds.username.as_deref(), Some("robot"));
    assert_eq!(ghcr_creds.password.as_deref(), Some("podman-pass"));

    assert!(discover_local_oci_credentials_from_paths("quay.io", &paths).is_none());
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn send_http_response(
    stream: &mut std::net::TcpStream,
    status: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
}

#[test]
fn registry_pull_resolves_multiarch_and_strips_auth_on_cross_origin_redirect() {
    let layer_gz = gzip_bytes(&build_layer_tar(&[("srv/app", b"ok-payload")]));
    let layer_digest = format!("sha256:{}", sha256_hex(&layer_gz));

    let config_bytes = serde_json::to_vec(&serde_json::json!({
        "os": "linux",
        "architecture": "arm64",
        "config": { "User": "65532", "Env": ["SECRET_KEY=topsecret", "PORT=8080"] },
        "history": [{ "created_by": "COPY app /srv/app" }]
    }))
    .unwrap();
    let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));

    let child_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": layer_digest,
            "size": layer_gz.len()
        }]
    }))
    .unwrap();
    let child_digest = format!("sha256:{}", sha256_hex(&child_manifest));

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "size": 100,
                "platform": { "os": "linux", "architecture": "amd64" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": child_digest,
                "size": child_manifest.len(),
                "platform": { "os": "linux", "architecture": "arm64" }
            }
        ]
    }))
    .unwrap();

    // CDN server (different port => cross-origin!) MUST NOT receive Authorization header.
    let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdn_addr = cdn_listener.local_addr().unwrap();
    let layer_gz_cdn = layer_gz.clone();
    let cdn_handle = thread::spawn(move || {
        let (mut stream, _) = cdn_listener.accept().unwrap();
        let req = read_http_request(&mut stream);
        let saw_auth = req
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));
        send_http_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/octet-stream")],
            &layer_gz_cdn,
        );
        saw_auth
    });

    // Primary registry server
    let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_handle = thread::spawn(move || {
        let mut saw_auth_on_reg = true;
        for _ in 0..4 {
            let (mut stream, _) = reg_listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            saw_auth_on_reg &= req.lines().any(|l| {
                l.to_ascii_lowercase()
                    .starts_with("authorization: bearer secret-registry-token")
            });
            let first_line = req.lines().next().unwrap_or("");
            if first_line.contains("/manifests/v1 ") {
                send_http_response(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "application/vnd.oci.image.index.v1+json")],
                    &index_bytes,
                );
            } else if first_line.contains(&format!("/manifests/{child_digest}")) {
                send_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/vnd.oci.image.manifest.v1+json"),
                        ("Docker-Content-Digest", &child_digest),
                    ],
                    &child_manifest,
                );
            } else if first_line.contains(&format!("/blobs/{config_digest}")) {
                send_http_response(
                    &mut stream,
                    "200 OK",
                    &[("Content-Type", "application/vnd.oci.image.config.v1+json")],
                    &config_bytes,
                );
            } else if first_line.contains(&format!("/blobs/{layer_digest}")) {
                let loc = format!("http://{cdn_addr}/blob-redirect");
                send_http_response(
                    &mut stream,
                    "307 Temporary Redirect",
                    &[("Location", &loc)],
                    b"",
                );
            } else {
                send_http_response(&mut stream, "404 Not Found", &[], b"not found");
            }
        }
        saw_auth_on_reg
    });

    let creds = OciPullCredentials {
        bearer_token: Some("secret-registry-token".to_owned()),
        ..OciPullCredentials::default()
    };
    let parsed = fetch_oci_image_from_registry(
        &format!("http://{reg_addr}"),
        "org/app",
        "v1",
        Some("arm64"),
        Some(&creds),
        Duration::from_secs(5),
    )
    .unwrap();

    let reg_saw_auth = reg_handle.join().unwrap();
    let cdn_saw_auth = cdn_handle.join().unwrap();
    assert!(
        reg_saw_auth,
        "Authorization header should be sent to the origin registry"
    );
    assert!(
        !cdn_saw_auth,
        "Authorization header MUST be stripped on cross-origin redirect!"
    );
    assert_eq!(parsed.architecture, "arm64");
    assert_eq!(parsed.default_user, "65532");
    assert_eq!(
        parsed.env_vars_redacted,
        vec!["SECRET_KEY=[REDACTED]", "PORT=8080"]
    );
    assert_eq!(parsed.layers.len(), 1);
    assert_eq!(parsed.layers[0].entries[0].path, "srv/app");
}

#[test]
fn registry_pull_rejects_metadata_hosts_and_remote_plaintext_http() {
    for bad_registry in [
        "169.254.169.254",
        "metadata.google.internal",
        "http://ghcr.io",
        "https://user:pass@ghcr.io",
    ] {
        let err = fetch_oci_image_from_registry(
            bad_registry,
            "org/app",
            "latest",
            None,
            None,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(!err.message.is_empty());
    }
}

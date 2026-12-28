//! Pure container image reference parsing, read-only `~/.docker/config.json` auth lookup,
//! and OCI registry tag/semver comparison helpers (`F-21.1`).
//!
//! Network I/O stays in `clustivo-core` (via `ureq` on explicit opt-in online freshness checks);
//! this module performs zero outbound network requests and never logs registry credentials.

use std::path::PathBuf;

use clustivo_platform::read_bounded_local_file;

use crate::codec::base64_decode;

const MAX_REGISTRY_AUTH_FILE_BYTES: u64 = 1024 * 1024;

/// Parsed OCI / Docker container image reference (`F-21.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

/// Read-only registry credentials loaded from `~/.docker/config.json` (`F-21.1`).
///
/// The `Debug` implementation intentionally redacts `password` and `identity_token` so secrets
/// never appear in logs or error diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct DockerRegistryAuth {
    pub username: String,
    pub password: String,
    pub identity_token: Option<String>,
}

impl std::fmt::Debug for DockerRegistryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerRegistryAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "identity_token",
                &self.identity_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Parses a container image reference into `(registry, repository, tag, digest)`.
///
/// Normalizes Docker Hub short names:
/// - `"nginx:1.25"` -> `registry="registry-1.docker.io"`, `repository="library/nginx"`, `tag=Some("1.25")`
/// - `"org/app:v2.0.1@sha256:abc"` -> `registry="registry-1.docker.io"`, `repository="org/app"`, `tag=Some("v2.0.1")`, `digest=Some("sha256:abc")`
/// - `"ghcr.io/foo/bar:1.2.3"` -> `registry="ghcr.io"`, `repository="foo/bar"`, `tag=Some("1.2.3")`
/// - `"localhost:5000/myimg"` -> `registry="localhost:5000"`, `repository="myimg"`, `tag=None`
#[must_use]
pub fn parse_image_ref(raw: &str) -> ParsedImageRef {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedImageRef::default();
    }

    let (without_digest, digest) = match trimmed.split_once('@') {
        Some((left, right)) => {
            let d = right.trim();
            (left, (!d.is_empty()).then(|| d.to_owned()))
        }
        None => (trimmed, None),
    };

    // Split optional registry prefix (first segment contains `.` or `:` or equals `localhost`).
    let (registry, remainder) = match without_digest.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            let norm = if first == "docker.io" || first == "index.docker.io" {
                "registry-1.docker.io"
            } else {
                first
            };
            (norm.to_owned(), rest)
        }
        _ => ("registry-1.docker.io".to_owned(), without_digest),
    };

    // Split optional `:tag` ONLY after the last `/` so registry ports are never mistaken for tags.
    let (repo_raw, tag) = match remainder.rsplit_once(':') {
        Some((left, right)) if !right.contains('/') => {
            let t = right.trim();
            (left, (!t.is_empty()).then(|| t.to_owned()))
        }
        _ => (remainder, None),
    };

    let repository = if registry == "registry-1.docker.io" && !repo_raw.contains('/') {
        format!("library/{repo_raw}")
    } else {
        repo_raw.to_owned()
    };

    ParsedImageRef {
        registry,
        repository,
        tag,
        digest,
    }
}

fn docker_config_json_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("DOCKER_CONFIG")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir).join("config.json"));
    }
    clustivo_platform::resolve_os_home_dir().map(|home| home.join(".docker").join("config.json"))
}

fn registry_auth_keys_match(entry_key: &str, target_registry: &str) -> bool {
    let norm = |s: &str| {
        let s = s.trim();
        let s = s
            .strip_prefix("https://")
            .or_else(|| s.strip_prefix("http://"))
            .unwrap_or(s);
        let host = s.split('/').next().unwrap_or(s);
        if host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io" {
            "registry-1.docker.io".to_owned()
        } else {
            host.to_ascii_lowercase()
        }
    };
    norm(entry_key) == norm(target_registry)
}

/// Reads registry credentials for `registry` from `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`)
/// in strictly read-only mode. Never logs credentials or mutates the file.
#[must_use]
pub fn load_docker_registry_auth_readonly(registry: &str) -> Option<DockerRegistryAuth> {
    let path = docker_config_json_path()?;
    load_docker_registry_auth_from_path(&path, registry)
}

fn local_container_auth_candidate_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(docker_cfg) = docker_config_json_path() {
        paths.push(docker_cfg);
    }
    if let Some(explicit) = std::env::var_os("REGISTRY_AUTH_FILE")
        && !explicit.is_empty()
    {
        paths.push(PathBuf::from(explicit));
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        paths.push(
            PathBuf::from(runtime_dir)
                .join("containers")
                .join("auth.json"),
        );
    }
    if let Some(home) = clustivo_platform::resolve_os_home_dir() {
        paths.push(home.join(".config").join("containers").join("auth.json"));
    }
    paths
}

fn load_local_container_registry_auth_from_paths(
    paths: &[PathBuf],
    registry: &str,
) -> Option<DockerRegistryAuth> {
    for path in paths {
        if let Some(auth) = load_docker_registry_auth_from_path(path, registry) {
            return Some(auth);
        }
    }
    None
}

/// Searches read-only local container runtime auth files in standard priority order:
/// 1. `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`
/// 2. `$REGISTRY_AUTH_FILE`
/// 3. `$XDG_RUNTIME_DIR/containers/auth.json` (Podman)
/// 4. `~/.config/containers/auth.json` (Podman / Buildah / Skopeo / containerd)
///
/// Never mutates any file and never logs credentials.
#[must_use]
pub fn load_local_container_registry_auth_readonly(registry: &str) -> Option<DockerRegistryAuth> {
    let candidates = local_container_auth_candidate_paths();
    load_local_container_registry_auth_from_paths(&candidates, registry)
}

fn load_docker_registry_auth_from_path(
    path: &std::path::Path,
    registry: &str,
) -> Option<DockerRegistryAuth> {
    let raw_bytes = read_bounded_local_file(path, MAX_REGISTRY_AUTH_FILE_BYTES).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&raw_bytes).ok()?;
    let auths = json.get("auths")?.as_object()?;
    for (key, entry) in auths {
        if !registry_auth_keys_match(key, registry) {
            continue;
        }
        let identity_token = entry
            .get("identitytoken")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(auth_b64) = entry.get("auth").and_then(serde_json::Value::as_str)
            && !auth_b64.is_empty()
            && let Ok(decoded) = base64_decode(auth_b64)
            && let Ok(pair) = String::from_utf8(decoded)
            && let Some((user, pass)) = pair.split_once(':')
        {
            return Some(DockerRegistryAuth {
                username: user.to_owned(),
                password: pass.to_owned(),
                identity_token,
            });
        }
        if identity_token.is_some() {
            return Some(DockerRegistryAuth {
                username: String::new(),
                password: String::new(),
                identity_token,
            });
        }
    }
    None
}

/// Parses an OCI Distribution Spec `/v2/<repo>/tags/list` JSON payload into its `tags` array.
#[must_use]
pub fn parse_oci_tags_json(body: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    val.get("tags")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemverCore {
    major: u64,
    minor: u64,
    patch: u64,
}

fn parse_semver_tag(tag: &str) -> Option<(SemverCore, String)> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
    // Reject pre-release / build suffixes when picking stable latest upgrade candidates.
    if no_v.contains('-') || no_v.contains('+') {
        return None;
    }
    let parts: Vec<&str> = no_v.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some((
        SemverCore {
            major,
            minor,
            patch,
        },
        trimmed.to_owned(),
    ))
}

/// Given the currently deployed `current` tag and a list of registry `tags`, returns the highest
/// stable semver tag strictly newer than `current` (matching `v`-prefix convention when present).
#[must_use]
pub fn pick_latest_semver_tag(current: &str, tags: &[String]) -> Option<String> {
    let (cur_ver, _) = parse_semver_tag(current)?;
    let mut best: Option<(SemverCore, String)> = None;
    for tag in tags {
        let Some((ver, raw)) = parse_semver_tag(tag) else {
            continue;
        };
        if ver <= cur_ver {
            continue;
        }
        match &best {
            Some((best_ver, _)) if ver <= *best_ver => {}
            _ => best = Some((ver, raw)),
        }
    }
    best.map(|(_, raw)| raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_hub_ghcr_port_and_digest_refs() {
        let nginx = parse_image_ref("nginx:1.25.4");
        assert_eq!(nginx.registry, "registry-1.docker.io");
        assert_eq!(nginx.repository, "library/nginx");
        assert_eq!(nginx.tag.as_deref(), Some("1.25.4"));
        assert_eq!(nginx.digest, None);

        let ghcr = parse_image_ref("ghcr.io/clustivo/agent:v0.2.0@sha256:deadbeef");
        assert_eq!(ghcr.registry, "ghcr.io");
        assert_eq!(ghcr.repository, "clustivo/agent");
        assert_eq!(ghcr.tag.as_deref(), Some("v0.2.0"));
        assert_eq!(ghcr.digest.as_deref(), Some("sha256:deadbeef"));

        let local = parse_image_ref("localhost:5000/team/svc");
        assert_eq!(local.registry, "localhost:5000");
        assert_eq!(local.repository, "team/svc");
        assert_eq!(local.tag, None);
    }

    #[test]
    fn parses_oci_tags_and_picks_latest_stable_semver() {
        let tags = parse_oci_tags_json(
            r#"{"name":"library/nginx","tags":["1.24.0","1.25.3","1.26.1-alpine","1.26.0","latest"]}"#,
        );
        assert_eq!(
            pick_latest_semver_tag("1.25.0", &tags),
            Some("1.26.0".to_owned())
        );
        assert_eq!(pick_latest_semver_tag("1.26.0", &tags), None);
        assert_eq!(pick_latest_semver_tag("latest", &tags), None);
    }

    #[test]
    fn loads_docker_config_auth_readonly_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        // base64("alice:s3cr3t") == "YWxpY2U6czNjcjN0"
        std::fs::write(
            &cfg_path,
            r#"{"auths":{"https://index.docker.io/v1/":{"auth":"YWxpY2U6czNjcjN0"}}}"#,
        )
        .unwrap();

        let auth = load_docker_registry_auth_from_path(&cfg_path, "registry-1.docker.io")
            .expect("should match docker hub alias");
        assert_eq!(auth.username, "alice");
        assert_eq!(auth.password, "s3cr3t");
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("s3cr3t"));
    }

    #[test]
    fn loads_local_container_registry_auth_in_priority_order() {
        let dir = tempfile::tempdir().unwrap();
        let docker_cfg = dir.path().join("docker-config.json");
        let podman_cfg = dir.path().join("podman-auth.json");
        // base64("podman-user:podman-pass") == "cG9kbWFuLXVzZXI6cG9kbWFuLXBhc3M="
        // base64("docker-user:docker-pass") == "ZG9ja2VyLXVzZXI6ZG9ja2VyLXBhc3M="
        std::fs::write(
            &docker_cfg,
            r#"{"auths":{"ghcr.io":{"auth":"ZG9ja2VyLXVzZXI6ZG9ja2VyLXBhc3M="}}}"#,
        )
        .unwrap();
        std::fs::write(
            &podman_cfg,
            r#"{"auths":{"quay.io":{"auth":"cG9kbWFuLXVzZXI6cG9kbWFuLXBhc3M="},"ghcr.io":{"auth":"cG9kbWFuLXVzZXI6cG9kbWFuLXBhc3M="}}}"#,
        )
        .unwrap();

        let paths = vec![dir.path().join("nonexistent.json"), docker_cfg, podman_cfg];

        // Priority 1 (Docker) wins over Podman for ghcr.io.
        let ghcr = load_local_container_registry_auth_from_paths(&paths, "ghcr.io")
            .expect("ghcr.io auth should resolve");
        assert_eq!(ghcr.username, "docker-user");

        // Falls through to Podman auth.json for quay.io.
        let quay = load_local_container_registry_auth_from_paths(&paths, "quay.io")
            .expect("quay.io auth should fall through to podman auth.json");
        assert_eq!(quay.username, "podman-user");
        let dbg = format!("{quay:?}");
        assert!(!dbg.contains("podman-pass"));

        assert!(load_local_container_registry_auth_from_paths(&paths, "gcr.io").is_none());
    }
}

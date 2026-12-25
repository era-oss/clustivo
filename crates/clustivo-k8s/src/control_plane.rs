//! Control Plane Health Strip probe (`/version`, `/livez?verbose`, `/readyz?verbose`,
//! and `kube-system` component pods with honest `NotVisible` fallback on managed clusters).

use clustivo_types::{
    AppError, ControlPlaneComponent, ControlPlaneComponentStatus, ControlPlaneHealth,
    ControlPlaneProbeState,
};
use http::Request;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, ListParams};

use crate::error::map_kube_error;

/// Probes Kubernetes control-plane liveness, readiness, version, and system components.
#[derive(Clone, Debug, Default)]
pub struct ControlPlaneProber;

impl ControlPlaneProber {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Probes `/version`, `/livez?verbose`, `/readyz?verbose`, and `kube-system` pods for
    /// `etcd`, `kube-scheduler`, `kube-controller-manager`, `coredns`, and `kube-proxy`.
    /// Components absent or forbidden on managed clouds (EKS/GKE/AKS) are reported honestly as
    /// [`ControlPlaneComponentStatus::NotVisible`].
    pub async fn probe(
        &self,
        client: &Client,
        api_server_url: &str,
    ) -> Result<ControlPlaneHealth, AppError> {
        let version_info = client
            .apiserver_version()
            .await
            .map_err(|err| map_kube_error("GET /version", &err))?;
        let version = if version_info.git_version.is_empty() {
            format!("v{}.{}", version_info.major, version_info.minor)
        } else {
            version_info.git_version
        };

        let mut failing_checks = Vec::new();
        let (livez_state, livez_fails) = probe_health_endpoint(client, "/livez?verbose").await;
        for f in livez_fails {
            failing_checks.push(format!("livez:{f}"));
        }

        let (readyz_state, readyz_fails) = probe_health_endpoint(client, "/readyz?verbose").await;
        for f in readyz_fails {
            failing_checks.push(format!("readyz:{f}"));
        }

        let components = probe_system_components(client).await;

        Ok(ControlPlaneHealth {
            api_server_url: api_server_url.to_owned(),
            version,
            livez_ok: livez_state == ControlPlaneProbeState::Ok,
            readyz_ok: readyz_state == ControlPlaneProbeState::Ok,
            livez_state: Some(livez_state),
            readyz_state: Some(readyz_state),
            failing_checks,
            components,
        })
    }
}

async fn probe_health_endpoint(
    client: &Client,
    path: &str,
) -> (ControlPlaneProbeState, Vec<String>) {
    let Ok(req) = Request::builder()
        .method("GET")
        .uri(path)
        .body(kube::client::Body::empty())
    else {
        return (
            ControlPlaneProbeState::Failing,
            vec![format!("invalid probe path `{path}`")],
        );
    };

    match client.send(req).await {
        Ok(resp) => {
            let status = resp.status();
            let code = status.as_u16();
            if code == 403 || code == 404 {
                // Endpoint hidden by RBAC or older API server; report honestly as NotVisible.
                return (ControlPlaneProbeState::NotVisible, Vec::new());
            }
            let body = match resp.into_body().collect_bytes().await {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(err) => return (ControlPlaneProbeState::Failing, vec![err.to_string()]),
            };
            let fails = parse_verbose_health_failures(&body);
            if status.is_success() {
                let ok = fails.is_empty()
                    && (body.contains(" ok") || body.trim().eq_ignore_ascii_case("ok"));
                let state = if ok {
                    ControlPlaneProbeState::Ok
                } else {
                    ControlPlaneProbeState::Failing
                };
                (state, fails)
            } else if !fails.is_empty() {
                (ControlPlaneProbeState::Failing, fails)
            } else {
                let detail = body.lines().next().map(str::trim).unwrap_or_default();
                if detail.is_empty() {
                    (
                        ControlPlaneProbeState::Failing,
                        vec![format!("HTTP {code}")],
                    )
                } else {
                    (
                        ControlPlaneProbeState::Failing,
                        vec![format!("HTTP {code}: {detail}")],
                    )
                }
            }
        }
        Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => {
            // Endpoint hidden by RBAC or older API server; report honestly as NotVisible.
            (ControlPlaneProbeState::NotVisible, Vec::new())
        }
        Err(err) => (ControlPlaneProbeState::Failing, vec![err.to_string()]),
    }
}

/// Parses Kubernetes `/livez?verbose` or `/readyz?verbose` lines (`[+]check ok` / `[-]check failed`)
/// returning `(passed_count, failing_check_names)`.
#[must_use]
pub fn parse_verbose_health_summary(body: &str) -> (usize, Vec<String>) {
    let mut passed = 0_usize;
    let mut failures = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("[+]") {
            passed += 1;
        } else if let Some(rest) = trimmed.strip_prefix("[-]") {
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or("unknown")
                .to_owned();
            failures.push(name);
        }
    }
    (passed, failures)
}

/// Parses Kubernetes `/livez?verbose` or `/readyz?verbose` lines (`[+]check ok` / `[-]check failed`).
#[must_use]
pub fn parse_verbose_health_failures(body: &str) -> Vec<String> {
    parse_verbose_health_summary(body).1
}

async fn probe_system_components(client: &Client) -> Vec<ControlPlaneComponent> {
    const TARGET_COMPONENTS: [(&str, &[&str]); 5] = [
        ("etcd", &["etcd"]),
        ("kube-scheduler", &["kube-scheduler"]),
        ("kube-controller-manager", &["kube-controller-manager"]),
        ("coredns", &["coredns", "kube-dns"]),
        ("kube-proxy", &["kube-proxy"]),
    ];

    let pods_api: Api<Pod> = Api::namespaced(client.clone(), "kube-system");
    let pods = match pods_api.list(&ListParams::default()).await {
        Ok(list) => list.items,
        Err(kube::Error::Api(status)) if status.code == 403 => {
            return TARGET_COMPONENTS
                .iter()
                .map(|(name, _)| ControlPlaneComponent {
                    name: (*name).to_owned(),
                    status: ControlPlaneComponentStatus::NotVisible,
                    detail: Some("kube-system pods not visible (RBAC 403)".to_owned()),
                })
                .collect();
        }
        Err(_) => {
            return TARGET_COMPONENTS
                .iter()
                .map(|(name, _)| ControlPlaneComponent {
                    name: (*name).to_owned(),
                    status: ControlPlaneComponentStatus::NotVisible,
                    detail: Some("managed control plane or unreachable".to_owned()),
                })
                .collect();
        }
    };

    TARGET_COMPONENTS
        .iter()
        .map(|(canonical, patterns)| evaluate_component_pods(canonical, patterns, &pods))
        .collect()
}

fn pod_matches_component(pod: &Pod, pat: &str) -> bool {
    let labels = pod.metadata.labels.as_ref();
    if let Some(l) = labels {
        if l.get("component").is_some_and(|v| v == pat)
            || l.get("k8s-app").is_some_and(|v| v == pat)
            || l.get("app.kubernetes.io/name").is_some_and(|v| v == pat)
        {
            return true;
        }
        // If standard component/app labels identify another workload, do not guess by name.
        if l.contains_key("component")
            || l.contains_key("k8s-app")
            || l.contains_key("app.kubernetes.io/name")
        {
            return false;
        }
    }

    let pod_name = pod
        .metadata
        .name
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if pod_name == pat {
        return true;
    }
    let Some(rest) = pod_name.strip_prefix(&format!("{pat}-")) else {
        return false;
    };
    const AUX_PREFIXES: &[&str] = &[
        "backup",
        "restore",
        "snapshot",
        "defrag",
        "operator",
        "exporter",
        "metrics",
        "autoscaler",
        "cronjob",
        "check",
        "test",
        "proxy",
    ];
    !AUX_PREFIXES
        .iter()
        .any(|aux| rest == *aux || rest.starts_with(&format!("{aux}-")))
}

fn extract_image_version_tag(image: &str) -> &str {
    let (without_digest, digest_opt) = match image.split_once('@') {
        Some((base, digest)) => (base, Some(digest)),
        None => (image, None),
    };
    let last_segment = without_digest.rsplit('/').next().unwrap_or(without_digest);
    if let Some((_, tag)) = last_segment.split_once(':')
        && !tag.is_empty()
    {
        return tag;
    }
    if let Some(digest) = digest_opt
        && !digest.is_empty()
    {
        return digest;
    }
    last_segment
}

fn evaluate_component_pods(
    canonical_name: &str,
    patterns: &[&str],
    pods: &[Pod],
) -> ControlPlaneComponent {
    let matching: Vec<&Pod> = pods
        .iter()
        .filter(|pod| patterns.iter().any(|pat| pod_matches_component(pod, pat)))
        .collect();

    if matching.is_empty() {
        return ControlPlaneComponent {
            name: canonical_name.to_owned(),
            status: ControlPlaneComponentStatus::NotVisible,
            detail: Some("not exposed in kube-system (managed control plane)".to_owned()),
        };
    }

    let total = matching.len();
    let ready_count = matching.iter().filter(|p| is_pod_ready(p)).count();
    let total_restarts: i32 = matching
        .iter()
        .filter_map(|p| p.status.as_ref()?.container_statuses.as_ref())
        .flatten()
        .map(|cs| cs.restart_count)
        .sum();
    let mut image_versions: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for pod in &matching {
        if let Some(spec) = pod.spec.as_ref() {
            for c in &spec.containers {
                if let Some(img) = c.image.as_deref()
                    && !img.is_empty()
                {
                    image_versions.insert(extract_image_version_tag(img));
                }
            }
        }
    }

    let status = if ready_count == total {
        ControlPlaneComponentStatus::Healthy
    } else if ready_count > 0 {
        ControlPlaneComponentStatus::Degraded
    } else {
        ControlPlaneComponentStatus::Unhealthy
    };

    let mut detail_parts = vec![format!("{ready_count}/{total} pods ready")];
    if total_restarts > 0 {
        detail_parts.push(format!("{total_restarts} restarts"));
    }
    if image_versions.len() > 1 {
        let tags: Vec<&str> = image_versions.into_iter().collect();
        detail_parts.push(format!("version skew: {}", tags.join(" vs ")));
    } else if let Some(only) = image_versions.into_iter().next() {
        detail_parts.push(only.to_owned());
    }

    ControlPlaneComponent {
        name: canonical_name.to_owned(),
        status,
        detail: Some(detail_parts.join(" · ")),
    }
}

fn is_pod_ready(pod: &Pod) -> bool {
    let Some(status) = &pod.status else {
        return false;
    };
    if status.phase.as_deref() != Some("Running") {
        return false;
    }
    status.conditions.as_ref().is_some_and(|conds| {
        conds
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verbose_livez_and_readyz_failures() {
        let body = "\
[+]ping ok
[+]etcd ok
[-]informer-sync failed: reason withheld
[-]poststarthook/rbac failed
readyz check failed
";
        let fails = parse_verbose_health_failures(body);
        assert_eq!(fails, vec!["informer-sync", "poststarthook/rbac"]);

        let ok_body = "[+]ping ok\n[+]etcd ok\nlivez check passed\n";
        assert!(parse_verbose_health_failures(ok_body).is_empty());
    }

    #[test]
    fn evaluate_component_pods_ignores_auxiliary_etcd_backup_cronjob_pods() {
        // DOM-14: auxiliary pods like `etcd-backup-cronjob-xyz` must NOT be matched as `etcd`.
        let backup_pod: Pod = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "etcd-backup-cronjob-28901-abc", "namespace": "kube-system" },
            "status": { "phase": "Failed" }
        }))
        .unwrap();
        let comp = evaluate_component_pods("etcd", &["etcd"], &[backup_pod]);
        assert_eq!(comp.status, ControlPlaneComponentStatus::NotVisible);

        let real_etcd: Pod = serde_json::from_value(serde_json::json!({
            "metadata": {
                "name": "etcd-control-plane-1",
                "namespace": "kube-system",
                "labels": { "component": "etcd" }
            },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }))
        .unwrap();
        let comp2 = evaluate_component_pods("etcd", &["etcd"], &[real_etcd]);
        assert_eq!(comp2.status, ControlPlaneComponentStatus::Healthy);
    }

    #[tokio::test]
    async fn probe_parses_http_500_verbose_livez_failure_names() {
        // DOM-14: real kube-apiserver returns HTTP 500 plain-text for failing /livez?verbose.
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        server.set_health_failures(vec!["etcd".to_owned()], vec!["informer-sync".to_owned()]);
        let client = server.kube_client().unwrap();
        let health = ControlPlaneProber::new()
            .probe(&client, &server.url())
            .await
            .unwrap();
        assert!(!health.livez_ok);
        assert!(!health.readyz_ok);
        assert!(
            health.failing_checks.iter().any(|c| c == "livez:etcd"),
            "expected livez:etcd in {:?}",
            health.failing_checks
        );
        assert!(
            health
                .failing_checks
                .iter()
                .any(|c| c == "readyz:informer-sync"),
            "expected readyz:informer-sync in {:?}",
            health.failing_checks
        );
        server.shutdown();
    }

    #[test]
    fn parse_verbose_health_summary_and_component_version_skew() {
        let (passed, fails) =
            parse_verbose_health_summary("[+]ping ok\n[+]etcd ok\n[-]kms failed\n");
        assert_eq!(passed, 2);
        assert_eq!(fails, vec!["kms"]);

        let pod_a: Pod = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "coredns-1", "namespace": "kube-system", "labels": { "k8s-app": "coredns" } },
            "spec": { "containers": [{ "name": "coredns", "image": "coredns:v1.11.1" }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }],
                "containerStatuses": [{ "name": "coredns", "restartCount": 3, "ready": true }]
            }
        }))
        .unwrap();
        let pod_b: Pod = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "coredns-2", "namespace": "kube-system", "labels": { "k8s-app": "coredns" } },
            "spec": { "containers": [{ "name": "coredns", "image": "coredns:v1.11.3" }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }],
                "containerStatuses": [{ "name": "coredns", "restartCount": 1, "ready": true }]
            }
        }))
        .unwrap();
        let comp = evaluate_component_pods("coredns", &["coredns"], &[pod_a, pod_b]);
        let detail = comp.detail.as_deref().unwrap_or_default();
        assert!(detail.contains("2/2 pods ready"), "{detail}");
        assert!(detail.contains("4 restarts"), "{detail}");
        assert!(detail.contains("version skew:"), "{detail}");

        assert_eq!(
            extract_image_version_tag("localhost:5000/ns/coredns:v1.11.3"),
            "v1.11.3"
        );
        assert_eq!(
            extract_image_version_tag("localhost:5000/ns/coredns"),
            "coredns"
        );
        assert_eq!(
            extract_image_version_tag("registry:5000/coredns@sha256:abc123def"),
            "sha256:abc123def"
        );
        assert_eq!(
            extract_image_version_tag("registry:5000/coredns:v1.11.3@sha256:abc123def"),
            "v1.11.3"
        );
    }
}

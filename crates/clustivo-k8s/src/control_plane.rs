//! Control Plane Health Strip probe (`/version`, `/livez?verbose`, `/readyz?verbose`,
//! and `kube-system` component pods with honest `NotVisible` fallback on managed clusters).

use clustivo_types::{
    AppError, ControlPlaneComponent, ControlPlaneComponentStatus, ControlPlaneHealth,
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
        let (livez_ok, livez_fails) = probe_health_endpoint(client, "/livez?verbose").await;
        for f in livez_fails {
            failing_checks.push(format!("livez:{f}"));
        }

        let (readyz_ok, readyz_fails) = probe_health_endpoint(client, "/readyz?verbose").await;
        for f in readyz_fails {
            failing_checks.push(format!("readyz:{f}"));
        }

        let components = probe_system_components(client).await;

        Ok(ControlPlaneHealth {
            api_server_url: api_server_url.to_owned(),
            version,
            livez_ok,
            readyz_ok,
            failing_checks,
            components,
        })
    }
}

async fn probe_health_endpoint(client: &Client, path: &str) -> (bool, Vec<String>) {
    let Ok(req) = Request::builder().method("GET").uri(path).body(Vec::new()) else {
        return (false, vec![format!("invalid probe path `{path}`")]);
    };

    match client.request_text(req).await {
        Ok(body) => {
            let fails = parse_verbose_health_failures(&body);
            let ok = fails.is_empty()
                && (body.contains(" ok") || body.trim().eq_ignore_ascii_case("ok"));
            (ok, fails)
        }
        Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => {
            // Endpoint hidden by RBAC or older API server; do not report false-positive failures.
            (true, Vec::new())
        }
        Err(err) => (false, vec![err.to_string()]),
    }
}

/// Parses Kubernetes `/livez?verbose` or `/readyz?verbose` lines (`[+]check ok` / `[-]check failed`).
#[must_use]
pub fn parse_verbose_health_failures(body: &str) -> Vec<String> {
    let mut failures = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("[-]") {
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or("unknown")
                .to_owned();
            failures.push(name);
        }
    }
    failures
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

fn evaluate_component_pods(
    canonical_name: &str,
    patterns: &[&str],
    pods: &[Pod],
) -> ControlPlaneComponent {
    let matching: Vec<&Pod> = pods
        .iter()
        .filter(|pod| {
            let pod_name = pod
                .metadata
                .name
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let labels = pod.metadata.labels.as_ref();
            patterns.iter().any(|pat| {
                pod_name.contains(pat)
                    || labels.is_some_and(|l| {
                        l.get("component").is_some_and(|v| v == pat)
                            || l.get("k8s-app").is_some_and(|v| v == pat)
                            || l.get("app.kubernetes.io/name").is_some_and(|v| v == pat)
                    })
            })
        })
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

    let status = if ready_count == total {
        ControlPlaneComponentStatus::Healthy
    } else if ready_count > 0 {
        ControlPlaneComponentStatus::Degraded
    } else {
        ControlPlaneComponentStatus::Unhealthy
    };

    ControlPlaneComponent {
        name: canonical_name.to_owned(),
        status,
        detail: Some(format!("{ready_count}/{total} pods ready")),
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
}

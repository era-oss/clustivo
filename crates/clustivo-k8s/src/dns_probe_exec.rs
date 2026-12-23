//! Opt-in Active In-Cluster Ephemeral DNS & Connectivity Debug Pod Prober (`:dns-probe`).
//!
//! Strictly called ONLY after `SafetyGuard` authorization and explicit user confirmation
//! (`ActiveDnsProbeSpec.confirmed == true`). Spawns a short-lived unprivileged Pod with
//! `restartPolicy: Never` and `activeDeadlineSeconds`, collects its DNS/TCP probe output from
//! Pod logs, and **always tears down (deletes) the ephemeral Pod** before returning.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clustivo_types::{ActiveDnsProbeResult, ActiveDnsProbeSpec, AppError};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, DeleteParams, LogParams, PostParams};
use tokio_util::sync::CancellationToken;

use crate::error::map_kube_error;

/// Label identifying Clustivo ephemeral DNS probe pods for clean teardown.
pub const DNS_PROBE_POD_LABEL_KEY: &str = "clustivo.io/managed-by";
pub const DNS_PROBE_POD_LABEL_VALUE: &str = "dns-probe";

/// Default lightweight image used when the user leaves `debug_image` blank.
pub const DEFAULT_DNS_PROBE_IMAGE: &str = "busybox:1.36";

/// Validates a DNS probe target hostname / IP (rejects shell metacharacters, whitespace, options).
pub fn validate_dns_probe_host(host: &str) -> Result<String, AppError> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AppError::validation(
            "DNS probe target host must be 1..=253 characters",
        ));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') {
        return Err(AppError::validation(
            "DNS probe target host must not start with `-` or `.`",
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(AppError::validation(format!(
            "DNS probe target host `{trimmed}` contains disallowed characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates a container image reference for the ephemeral DNS probe Pod.
pub fn validate_dns_probe_image(image: &str) -> Result<String, AppError> {
    let trimmed = image.trim();
    let effective = if trimmed.is_empty() {
        DEFAULT_DNS_PROBE_IMAGE
    } else {
        trimmed
    };
    if effective.len() > 255 || effective.starts_with('-') {
        return Err(AppError::validation("invalid DNS probe debug image"));
    }
    if !effective
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'.' | b'-' | b'_' | b'@'))
    {
        return Err(AppError::validation(format!(
            "DNS probe debug image `{effective}` contains disallowed characters"
        )));
    }
    Ok(effective.to_owned())
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn build_ephemeral_probe_pod_name() -> String {
    let mut rnd = [0_u8; 4];
    drop(clustivo_platform::fill_os_random(&mut rnd));
    let suffix = u32::from_be_bytes(rnd);
    format!("clustivo-dns-probe-{suffix:08x}")
}

/// Builds the fixed, shell-injection-safe probe script receiving strictly validated `$1` (host)
/// and optional `$2` (port) as positional argv arguments.
fn build_probe_argv(host: &str, port: Option<u16>) -> Vec<String> {
    let script = r#"
HOST="$1"
PORT="$2"
T0=$(date +%s 2>/dev/null || echo 0)
OUT=$(nslookup "$HOST" 2>&1)
RC=$?
T1=$(date +%s 2>/dev/null || echo 0)
if [ "$RC" -eq 0 ]; then
  echo "DNS_STATUS=OK"
else
  echo "DNS_STATUS=FAIL"
fi
echo "DNS_MS=$(( (T1 - T0) * 1000 ))"
printf '%s\n' "$OUT"
if [ -n "$PORT" ]; then
  if nc -z -w 3 "$HOST" "$PORT" >/dev/null 2>&1; then
    echo "TCP_STATUS=OK"
  else
    echo "TCP_STATUS=FAIL"
  fi
fi
"#;
    let mut argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "--".to_owned(),
        host.to_owned(),
    ];
    if let Some(p) = port {
        argv.push(p.to_string());
    }
    argv
}

/// Spawns an ephemeral unprivileged DNS/TCP probe Pod, collects its logs, and **always deletes**
/// the Pod before returning.
pub async fn run_ephemeral_dns_probe(
    client: Client,
    spec: &ActiveDnsProbeSpec,
    cancel: CancellationToken,
) -> Result<(String, String, bool, Option<String>), AppError> {
    if !spec.confirmed {
        return Err(AppError::validation(
            "active in-cluster DNS probe requires explicit user confirmation",
        ));
    }
    let host = validate_dns_probe_host(&spec.target_host)?;
    let image = validate_dns_probe_image(&spec.debug_image)?;
    let namespace = if spec.namespace.trim().is_empty() {
        "default".to_owned()
    } else {
        spec.namespace.trim().to_owned()
    };
    let timeout_secs = spec.timeout_secs.clamp(3, 30);
    let pod_name = build_ephemeral_probe_pod_name();
    let argv = build_probe_argv(&host, spec.target_port);

    let pod_json = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "labels": {
                DNS_PROBE_POD_LABEL_KEY: DNS_PROBE_POD_LABEL_VALUE
            }
        },
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": timeout_secs.saturating_add(15),
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "probe",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": argv,
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "runAsNonRoot": true,
                    "runAsUser": 65534,
                    "capabilities": { "drop": ["ALL"] }
                },
                "resources": {
                    "requests": { "cpu": "10m", "memory": "16Mi" },
                    "limits": { "cpu": "100m", "memory": "64Mi" }
                }
            }]
        }
    });

    let pod: Pod = serde_json::from_value(pod_json)
        .map_err(|e| AppError::internal(format!("failed constructing DNS probe pod: {e}")))?;
    let pods: Api<Pod> = Api::namespaced(client, &namespace);

    pods.create(&PostParams::default(), &pod)
        .await
        .map_err(|e| {
            map_kube_error(
                &format!("create ephemeral DNS probe pod {namespace}/{pod_name}"),
                &e,
            )
        })?;

    // Wait for completion (Succeeded/Failed) with bounded timeout & cancellation support.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut probe_error: Option<String> = None;

    loop {
        if cancel.is_cancelled() {
            probe_error = Some("DNS probe cancelled".to_owned());
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            probe_error = Some(format!("DNS probe timed out after {timeout_secs}s"));
            break;
        }
        match pods.get(&pod_name).await {
            Ok(p) => {
                let phase = p
                    .status
                    .as_ref()
                    .and_then(|s| s.phase.as_deref())
                    .unwrap_or("Pending");
                if phase == "Succeeded" || phase == "Failed" {
                    break;
                }
            }
            Err(err) => {
                probe_error = Some(format!("failed polling probe pod: {err}"));
                break;
            }
        }
        tokio::select! {
            () = cancel.cancelled() => {
                probe_error = Some("DNS probe cancelled".to_owned());
                break;
            }
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }

    let raw_output = pods
        .logs(
            &pod_name,
            &LogParams {
                container: Some("probe".to_owned()),
                tail_lines: Some(100),
                ..LogParams::default()
            },
        )
        .await
        .unwrap_or_default();

    // ALWAYS tear down the ephemeral pod cleanly!
    let cleaned_up = pods
        .delete(&pod_name, &DeleteParams::background())
        .await
        .is_ok();

    Ok((pod_name, raw_output, cleaned_up, probe_error))
}

/// Helper to construct a failed [`ActiveDnsProbeResult`] cleanly.
#[must_use]
pub fn failed_active_probe_result(
    spec: &ActiveDnsProbeSpec,
    pod_name: String,
    cleaned_up: bool,
    err: String,
) -> ActiveDnsProbeResult {
    ActiveDnsProbeResult {
        target_host: spec.target_host.clone(),
        target_port: spec.target_port,
        namespace: spec.namespace.clone(),
        ephemeral_pod_name: pod_name,
        dns_resolved: false,
        resolved_ips: Vec::new(),
        dns_latency_ms: None,
        tcp_reachable: spec.target_port.map(|_| false),
        tcp_latency_ms: None,
        raw_output: String::new(),
        cleaned_up,
        executed_at_epoch_ms: current_epoch_ms(),
        error: Some(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dns_probe_host_and_rejects_shell_injection() {
        assert_eq!(
            validate_dns_probe_host("payments.default.svc.cluster.local").unwrap(),
            "payments.default.svc.cluster.local"
        );
        assert!(validate_dns_probe_host("foo; rm -rf /").is_err());
        assert!(validate_dns_probe_host("$(whoami)").is_err());
        assert!(validate_dns_probe_host("-flag").is_err());
        assert!(validate_dns_probe_host("").is_err());
    }

    #[test]
    fn validates_dns_probe_image() {
        assert_eq!(
            validate_dns_probe_image("").unwrap(),
            DEFAULT_DNS_PROBE_IMAGE
        );
        assert_eq!(
            validate_dns_probe_image("ghcr.io/corp/netshoot:v1.2").unwrap(),
            "ghcr.io/corp/netshoot:v1.2"
        );
        assert!(validate_dns_probe_image("busybox; evil").is_err());
    }
}

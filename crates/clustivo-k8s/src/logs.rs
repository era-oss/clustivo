//! Single-pod and multi-pod/container streaming log reader (`timestamps`, `previous`,
//! `tail_lines`, `since_seconds`, `follow`) producing [`LogChunk`] / [`LogLine`] batches.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use clustivo_types::{
    AppError, LogChunk, LogLine, LogSeverity, LogStreamSpec, LogTarget, ResourceKindRef,
};
use futures_util::AsyncBufReadExt;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, DynamicObject, ListParams, LogParams};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::discovery::DiscoveryCache;
use crate::error::map_kube_error;

/// Default maximum concurrent container log streams per Stern-style log tab.
pub const DEFAULT_MAX_LOG_STREAMS: usize = 20;

/// Resolved `(pod_name, container_name)` pair to stream logs from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLogTarget {
    pub pod_name: String,
    pub container_name: String,
}

/// Streams single- or multi-pod/container logs for `spec`, emitting [`LogChunk`] frames onto `tx`
/// until all streams finish or `cancel` is triggered.
pub async fn stream_logs(
    client: Client,
    discovery: &DiscoveryCache,
    spec: LogStreamSpec,
    tx: mpsc::Sender<LogChunk>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    let max_streams = if spec.max_concurrent_streams == 0 {
        DEFAULT_MAX_LOG_STREAMS
    } else {
        spec.max_concurrent_streams
    };

    let (targets, total_matching_pods, mut notices) =
        resolve_log_targets(&client, discovery, &spec, max_streams).await?;

    let active_pod_count = targets.len();
    if total_matching_pods > active_pod_count {
        notices.push(format!(
            "Streaming {active_pod_count} of {total_matching_pods} matching container streams (capped at {max_streams})"
        ));
    }
    if targets.is_empty() {
        notices.push(format!(
            "No matching pods found in namespace `{}`",
            spec.namespace
        ));
        drop(
            tx.send(LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count: 0,
                total_matching_pods,
                notices,
            })
            .await,
        );
        return Ok(());
    }

    if !notices.is_empty() {
        drop(
            tx.send(LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count,
                total_matching_pods,
                notices: std::mem::take(&mut notices),
            })
            .await,
        );
    }

    let seq_counter = Arc::new(AtomicU64::new(1));
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let client = client.clone();
        let spec_cloned = spec.clone();
        let tx_cloned = tx.clone();
        let cancel_cloned = cancel.child_token();
        let seq = Arc::clone(&seq_counter);

        handles.push(tokio::spawn(async move {
            stream_single_container(
                client,
                spec_cloned,
                target,
                active_pod_count,
                total_matching_pods,
                seq,
                tx_cloned,
                cancel_cloned,
            )
            .await;
        }));
    }

    for handle in handles {
        drop(handle.await);
    }
    Ok(())
}

/// Fetches a bounded non-streaming log snapshot for a single pod/container.
pub async fn fetch_pod_logs_once(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    container: Option<&str>,
    tail_lines: Option<i64>,
    previous: bool,
    timestamps: bool,
) -> Result<Vec<LogLine>, AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let lp = LogParams {
        container: container.map(str::to_owned),
        follow: false,
        previous,
        tail_lines,
        timestamps,
        ..LogParams::default()
    };
    let text = pods
        .logs(pod_name, &lp)
        .await
        .map_err(|err| map_kube_error(&format!("logs {namespace}/{pod_name}"), &err))?;

    let container_name = container.unwrap_or("default");
    let color_idx = deterministic_pod_color_index(pod_name);
    let lines = text
        .lines()
        .enumerate()
        .map(|(i, raw)| {
            parse_log_line(
                (i + 1) as u64,
                pod_name,
                container_name,
                color_idx,
                raw,
                timestamps,
            )
        })
        .collect();
    Ok(lines)
}

#[allow(clippy::too_many_arguments)]
async fn stream_single_container(
    client: Client,
    spec: LogStreamSpec,
    target: ResolvedLogTarget,
    active_pod_count: usize,
    total_matching_pods: usize,
    seq_counter: Arc<AtomicU64>,
    tx: mpsc::Sender<LogChunk>,
    cancel: CancellationToken,
) {
    let pods: Api<Pod> = Api::namespaced(client, &spec.namespace);
    let lp = LogParams {
        container: if target.container_name.is_empty() {
            None
        } else {
            Some(target.container_name.clone())
        },
        follow: spec.follow,
        previous: spec.previous,
        since_seconds: spec.since_seconds,
        tail_lines: spec.tail_lines,
        timestamps: spec.timestamps,
        ..LogParams::default()
    };

    let color_idx = deterministic_pod_color_index(&target.pod_name);
    let stream_res = pods.log_stream(&target.pod_name, &lp).await;
    let reader = match stream_res {
        Ok(r) => r,
        Err(err) => {
            let app_err = map_kube_error(
                &format!(
                    "log stream {}/{}:{}",
                    spec.namespace, target.pod_name, target.container_name
                ),
                &err,
            );
            drop(
                tx.send(LogChunk {
                    stream_id: spec.stream_id.clone(),
                    lines: Vec::new(),
                    active_pod_count,
                    total_matching_pods,
                    notices: vec![app_err.message],
                })
                .await,
            );
            return;
        }
    };

    let mut lines = reader.lines();
    let mut batch = Vec::with_capacity(64);
    let mut flush_interval = tokio::time::interval(std::time::Duration::from_millis(40));
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = flush_interval.tick() => {
                if !batch.is_empty() {
                    let drained = std::mem::take(&mut batch);
                    if tx.send(LogChunk {
                        stream_id: spec.stream_id.clone(),
                        lines: drained,
                        active_pod_count,
                        total_matching_pods,
                        notices: Vec::new(),
                    }).await.is_err() {
                        break;
                    }
                }
            }
            next = futures_util::StreamExt::next(&mut lines) => {
                match next {
                    Some(Ok(raw_line)) => {
                        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                        batch.push(parse_log_line(
                            seq,
                            &target.pod_name,
                            &target.container_name,
                            color_idx,
                            &raw_line,
                            spec.timestamps,
                        ));
                        if batch.len() >= 128 {
                            let drained = std::mem::take(&mut batch);
                            if tx.send(LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: drained,
                                active_pod_count,
                                total_matching_pods,
                                notices: Vec::new(),
                            }).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Err(io_err)) => {
                        let notice = format!(
                            "log stream interrupted for {}/{}: {io_err}",
                            target.pod_name, target.container_name
                        );
                        let drained = std::mem::take(&mut batch);
                        drop(
                            tx.send(LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: drained,
                                active_pod_count,
                                total_matching_pods,
                                notices: vec![notice],
                            })
                            .await,
                        );
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    if !batch.is_empty() {
        drop(
            tx.send(LogChunk {
                stream_id: spec.stream_id,
                lines: batch,
                active_pod_count,
                total_matching_pods,
                notices: Vec::new(),
            })
            .await,
        );
    }
}

async fn resolve_log_targets(
    client: &Client,
    discovery: &DiscoveryCache,
    spec: &LogStreamSpec,
    max_streams: usize,
) -> Result<(Vec<ResolvedLogTarget>, usize, Vec<String>), AppError> {
    let pods_api: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
    let notices = Vec::new();

    match &spec.target {
        LogTarget::Pod { name, container } => {
            if let Some(c) = container
                && !c.is_empty()
            {
                return Ok((
                    vec![ResolvedLogTarget {
                        pod_name: name.clone(),
                        container_name: c.clone(),
                    }],
                    1,
                    notices,
                ));
            }
            // Fetch the pod spec to fan out across all containers if none was specified.
            match pods_api.get(name).await {
                Ok(pod) => {
                    let containers = pod_container_names(&pod);
                    let targets: Vec<ResolvedLogTarget> = if containers.is_empty() {
                        vec![ResolvedLogTarget {
                            pod_name: name.clone(),
                            container_name: String::new(),
                        }]
                    } else {
                        containers
                            .into_iter()
                            .take(max_streams)
                            .map(|c| ResolvedLogTarget {
                                pod_name: name.clone(),
                                container_name: c,
                            })
                            .collect()
                    };
                    let total = targets.len();
                    Ok((targets, total, notices))
                }
                Err(_) => Ok((
                    vec![ResolvedLogTarget {
                        pod_name: name.clone(),
                        container_name: String::new(),
                    }],
                    1,
                    notices,
                )),
            }
        }
        LogTarget::LabelSelector(selector) => {
            let lp = ListParams::default().labels(selector);
            let list = pods_api
                .list(&lp)
                .await
                .map_err(|err| map_kube_error("list pods by label selector", &err))?;
            Ok(expand_pod_list_targets(list.items, max_streams, notices))
        }
        LogTarget::Workload { kind, name } => {
            let selector =
                resolve_workload_selector(client, discovery, &spec.namespace, kind, name).await?;
            let lp = ListParams::default().labels(&selector);
            let list = pods_api
                .list(&lp)
                .await
                .map_err(|err| map_kube_error(&format!("list pods for {kind}/{name}"), &err))?;
            Ok(expand_pod_list_targets(list.items, max_streams, notices))
        }
    }
}

async fn resolve_workload_selector(
    client: &Client,
    discovery: &DiscoveryCache,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<String, AppError> {
    let (group, version, plural) = match kind.to_ascii_lowercase().as_str() {
        "deployment" | "deployments" => ("apps", "v1", "deployments"),
        "statefulset" | "statefulsets" => ("apps", "v1", "statefulsets"),
        "daemonset" | "daemonsets" => ("apps", "v1", "daemonsets"),
        "replicaset" | "replicasets" => ("apps", "v1", "replicasets"),
        "job" | "jobs" => ("batch", "v1", "jobs"),
        "service" | "services" => ("", "v1", "services"),
        _ => ("apps", "v1", "deployments"),
    };
    let kind_ref = ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let (ar, _) = discovery.api_resource_for(&kind_ref);
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &ar);
    let obj = api
        .get(name)
        .await
        .map_err(|err| map_kube_error(&format!("get workload {namespace}/{kind}/{name}"), &err))?;

    let match_labels = obj
        .data
        .pointer("/spec/selector/matchLabels")
        .or_else(|| obj.data.pointer("/spec/selector"))
        .and_then(serde_json::Value::as_object);

    let Some(labels) = match_labels else {
        return Err(AppError::validation(format!(
            "workload {kind}/{name} has no selector.matchLabels"
        )));
    };
    let parts: Vec<String> = labels
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
        .collect();
    if parts.is_empty() {
        return Err(AppError::validation(format!(
            "workload {kind}/{name} selector produced no label predicates"
        )));
    }
    Ok(parts.join(","))
}

fn expand_pod_list_targets(
    pods: Vec<Pod>,
    max_streams: usize,
    notices: Vec<String>,
) -> (Vec<ResolvedLogTarget>, usize, Vec<String>) {
    let mut all = Vec::new();
    for pod in pods {
        let pod_name = pod.metadata.name.clone().unwrap_or_default();
        let containers = pod_container_names(&pod);
        if containers.is_empty() {
            all.push(ResolvedLogTarget {
                pod_name,
                container_name: String::new(),
            });
        } else {
            for c in containers {
                all.push(ResolvedLogTarget {
                    pod_name: pod_name.clone(),
                    container_name: c,
                });
            }
        }
    }
    let total = all.len();
    all.truncate(max_streams);
    (all, total, notices)
}

fn pod_container_names(pod: &Pod) -> Vec<String> {
    pod.spec
        .as_ref()
        .map(|spec| spec.containers.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default()
}

/// Parses a single raw log line (splitting optional leading Kubernetes RFC3339 timestamp,
/// inferring JSON structure and heuristic severity).
#[must_use]
pub fn parse_log_line(
    seq: u64,
    pod_name: &str,
    container_name: &str,
    pod_color_index: u8,
    raw: &str,
    expect_timestamp: bool,
) -> LogLine {
    let (timestamp_rfc3339, body) = if expect_timestamp {
        split_leading_timestamp(raw)
    } else {
        (None, raw)
    };

    let trimmed = body.trim();
    let is_json = trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok();
    let severity = infer_severity(trimmed, is_json);

    LogLine {
        seq,
        timestamp_rfc3339,
        pod_name: pod_name.to_owned(),
        container_name: container_name.to_owned(),
        pod_color_index,
        raw_text: raw.to_owned(),
        plain_text: body.to_owned(),
        severity,
        is_json,
        pod_terminated: false,
        spans: Vec::new(),
    }
}

fn split_leading_timestamp(line: &str) -> (Option<String>, &str) {
    if let Some((first, rest)) = line.split_once(' ')
        && first.len() >= 20
        && first.as_bytes()[4] == b'-'
        && first.as_bytes()[7] == b'-'
        && (first.as_bytes()[10] == b'T' || first.as_bytes()[10] == b't')
    {
        return (Some(first.to_owned()), rest);
    }
    (None, line)
}

fn infer_severity(body: &str, is_json: bool) -> LogSeverity {
    if is_json
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(lvl) = val
            .get("level")
            .or_else(|| val.get("severity"))
            .or_else(|| val.get("lvl"))
            .and_then(serde_json::Value::as_str)
    {
        return match lvl.to_ascii_lowercase().as_str() {
            "fatal" | "panic" | "dpanic" | "critical" => LogSeverity::Fatal,
            "error" | "err" => LogSeverity::Error,
            "warn" | "warning" => LogSeverity::Warn,
            "debug" | "dbg" => LogSeverity::Debug,
            "trace" => LogSeverity::Trace,
            _ => LogSeverity::Info,
        };
    }

    let upper = body.to_ascii_uppercase();
    if upper.contains("FATAL") || upper.contains("PANIC") {
        LogSeverity::Fatal
    } else if upper.contains("ERROR") || upper.contains("ERR]") || upper.contains("LEVEL=ERROR") {
        LogSeverity::Error
    } else if upper.contains("WARN") || upper.contains("LEVEL=WARN") {
        LogSeverity::Warn
    } else if upper.contains("DEBUG") || upper.contains("LEVEL=DEBUG") {
        LogSeverity::Debug
    } else if upper.contains("TRACE") {
        LogSeverity::Trace
    } else {
        LogSeverity::Info
    }
}

/// Deterministic 0..16 badge palette index derived from a pod's name.
#[must_use]
pub fn deterministic_pod_color_index(pod_name: &str) -> u8 {
    let mut h: u32 = 2_166_136_261;
    for b in pod_name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    (h % 16) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_timestamped_json_and_plain_log_lines() {
        let line = parse_log_line(
            1,
            "api-0",
            "app",
            deterministic_pod_color_index("api-0"),
            r#"2025-05-01T12:00:00.123456Z {"level":"error","msg":"db timeout"}"#,
            true,
        );
        assert_eq!(
            line.timestamp_rfc3339.as_deref(),
            Some("2025-05-01T12:00:00.123456Z")
        );
        assert!(line.is_json);
        assert_eq!(line.severity, LogSeverity::Error);
        assert!(line.plain_text.contains("db timeout"));

        let warn = parse_log_line(2, "api-0", "app", 0, "WARN cache miss on key=foo", false);
        assert!(!warn.is_json);
        assert_eq!(warn.severity, LogSeverity::Warn);
    }
}

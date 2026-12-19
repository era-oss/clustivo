//! Single-pod and multi-pod/container streaming log reader (`timestamps`, `previous`,
//! `tail_lines`, `since_seconds`, `follow`) producing [`LogChunk`] / [`LogLine`] batches.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use clustivo_types::{
    AppError, LogChunk, LogLine, LogSeverity, LogStreamSpec, LogTarget, ResourceKindRef,
};
use futures_util::{AsyncBufReadExt, StreamExt};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, DynamicObject, ListParams, LogParams, WatchEvent, WatchParams};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::discovery::DiscoveryCache;
use crate::error::{is_sign_in_error, map_kube_error};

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
///
/// When `spec.follow` is `true` and `spec.target` is a `Workload` or `LabelSelector`, this
/// automatically watches Pod additions/removals during rolling updates and dynamically attaches
/// newly spawned Pods while detaching terminated ones (respecting `max_concurrent_streams`).
pub async fn stream_logs(
    client: Client,
    discovery: &DiscoveryCache,
    spec: LogStreamSpec,
    tx: mpsc::Sender<LogChunk>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    if spec.follow
        && matches!(
            spec.target,
            LogTarget::Workload { .. } | LogTarget::LabelSelector(_)
        )
    {
        return stream_logs_watching_rollout(client, discovery, spec, tx, cancel).await;
    }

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
    let active_count = Arc::new(AtomicUsize::new(active_pod_count));
    let total_count = Arc::new(AtomicUsize::new(total_matching_pods));
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let client = client.clone();
        let spec_cloned = spec.clone();
        let tx_cloned = tx.clone();
        let cancel_cloned = cancel.child_token();
        let seq = Arc::clone(&seq_counter);
        let active_ref = Arc::clone(&active_count);
        let total_ref = Arc::clone(&total_count);

        handles.push(tokio::spawn(async move {
            stream_single_container(
                client,
                spec_cloned,
                target,
                active_ref,
                total_ref,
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

/// Live rollout-watching multi-pod log streamer: watches matching Pods in `spec.namespace`,
/// automatically attaching newly spawned Pods during rolling updates and detaching deleted or
/// terminated Pods while strictly honoring `spec.max_concurrent_streams` and `cancel`.
pub async fn stream_logs_watching_rollout(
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

    let selector = match &spec.target {
        LogTarget::LabelSelector(sel) => sel.clone(),
        LogTarget::Workload { kind, name } => {
            resolve_workload_selector(&client, discovery, &spec.namespace, kind, name).await?
        }
        LogTarget::Pod { name, .. } => {
            return Err(AppError::validation(format!(
                "rollout-watching log mode requires a Workload or LabelSelector target (got Pod/{name})"
            )));
        }
    };

    let pods_api: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
    let lp = ListParams::default().labels(&selector);
    let initial_list = pods_api
        .list(&lp)
        .await
        .map_err(|err| map_kube_error("list pods for rollout log watch", &err))?;
    let mut resource_version = initial_list
        .metadata
        .resource_version
        .unwrap_or_else(|| "0".to_owned());

    let seq_counter = Arc::new(AtomicU64::new(1));
    let active_count = Arc::new(AtomicUsize::new(0));
    let total_count = Arc::new(AtomicUsize::new(0));

    let mut matching_targets: BTreeSet<(String, String)> = BTreeSet::new();
    let mut active_streams: HashMap<
        (String, String),
        (CancellationToken, tokio::task::JoinHandle<()>),
    > = HashMap::new();

    for pod in initial_list.items {
        if is_pod_terminated(&pod) {
            continue;
        }
        for target in targets_for_pod(&pod) {
            matching_targets.insert((target.pod_name, target.container_name));
        }
    }

    let mut initial_notices = Vec::new();
    reconcile_rollout_streams(
        &client,
        &spec,
        max_streams,
        &matching_targets,
        &mut active_streams,
        &active_count,
        &total_count,
        &seq_counter,
        &tx,
        &cancel,
        &mut initial_notices,
    );

    if matching_targets.is_empty() {
        initial_notices.push(format!(
            "Waiting for pods matching `{selector}` in namespace `{}`",
            spec.namespace
        ));
    } else if matching_targets.len() > active_streams.len() {
        initial_notices.push(format!(
            "Streaming {} of {} matching container streams (capped at {max_streams})",
            active_streams.len(),
            matching_targets.len()
        ));
    }

    if !initial_notices.is_empty() {
        drop(
            tx.send(LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count: active_count.load(Ordering::Relaxed),
                total_matching_pods: total_count.load(Ordering::Relaxed),
                notices: initial_notices,
            })
            .await,
        );
    }

    let mut backoff_ms: u64 = 200;

    'watch_loop: loop {
        if cancel.is_cancelled() || tx.is_closed() {
            break;
        }

        let wp = WatchParams::default().labels(&selector);
        let watch_res = tokio::select! {
            () = cancel.cancelled() => break 'watch_loop,
            res = pods_api.watch(&wp, &resource_version) => res,
        };

        let mut stream = match watch_res {
            Ok(s) => {
                backoff_ms = 200;
                s.boxed()
            }
            Err(err) => {
                let app_err = map_kube_error("watch pods for rollout logs", &err);
                if is_sign_in_error(&app_err) {
                    drop(
                        tx.send(LogChunk {
                            stream_id: spec.stream_id.clone(),
                            lines: Vec::new(),
                            active_pod_count: active_count.load(Ordering::Relaxed),
                            total_matching_pods: total_count.load(Ordering::Relaxed),
                            notices: vec![app_err.message],
                        })
                        .await,
                    );
                    break 'watch_loop;
                }
                tokio::select! {
                    () = cancel.cancelled() => break 'watch_loop,
                    () = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(5_000);
                continue 'watch_loop;
            }
        };

        loop {
            let next_evt = tokio::select! {
                () = cancel.cancelled() => break 'watch_loop,
                evt = stream.next() => evt,
            };

            match next_evt {
                Some(Ok(WatchEvent::Added(pod) | WatchEvent::Modified(pod))) => {
                    if let Some(rv) = &pod.metadata.resource_version {
                        resource_version = rv.clone();
                    }
                    let pod_name = pod.metadata.name.clone().unwrap_or_default();
                    let mut notices = Vec::new();
                    if is_pod_terminated(&pod) {
                        let detached = detach_pod_streams(
                            &pod_name,
                            &mut matching_targets,
                            &mut active_streams,
                        );
                        if detached > 0 {
                            notices.push(format!("Detached terminated pod `{pod_name}`"));
                        }
                    } else {
                        for target in targets_for_pod(&pod) {
                            matching_targets.insert((target.pod_name, target.container_name));
                        }
                    }
                    reconcile_rollout_streams(
                        &client,
                        &spec,
                        max_streams,
                        &matching_targets,
                        &mut active_streams,
                        &active_count,
                        &total_count,
                        &seq_counter,
                        &tx,
                        &cancel,
                        &mut notices,
                    );
                    if !notices.is_empty()
                        && tx
                            .send(LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: Vec::new(),
                                active_pod_count: active_count.load(Ordering::Relaxed),
                                total_matching_pods: total_count.load(Ordering::Relaxed),
                                notices,
                            })
                            .await
                            .is_err()
                    {
                        break 'watch_loop;
                    }
                }
                Some(Ok(WatchEvent::Deleted(pod))) => {
                    if let Some(rv) = &pod.metadata.resource_version {
                        resource_version = rv.clone();
                    }
                    let pod_name = pod.metadata.name.clone().unwrap_or_default();
                    let mut notices = Vec::new();
                    let detached =
                        detach_pod_streams(&pod_name, &mut matching_targets, &mut active_streams);
                    if detached > 0 {
                        notices.push(format!("Pod `{pod_name}` deleted; detached log stream"));
                    }
                    reconcile_rollout_streams(
                        &client,
                        &spec,
                        max_streams,
                        &matching_targets,
                        &mut active_streams,
                        &active_count,
                        &total_count,
                        &seq_counter,
                        &tx,
                        &cancel,
                        &mut notices,
                    );
                    if !notices.is_empty()
                        && tx
                            .send(LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: Vec::new(),
                                active_pod_count: active_count.load(Ordering::Relaxed),
                                total_matching_pods: total_count.load(Ordering::Relaxed),
                                notices,
                            })
                            .await
                            .is_err()
                    {
                        break 'watch_loop;
                    }
                }
                Some(Ok(WatchEvent::Bookmark(bm))) => {
                    resource_version = bm.metadata.resource_version;
                }
                Some(Ok(WatchEvent::Error(status))) => {
                    if status.code == 401 {
                        break 'watch_loop;
                    }
                    if status.code == 410 {
                        // Relist to recover from expired resourceVersion.
                        if let Ok(relist) = pods_api.list(&lp).await {
                            resource_version = relist
                                .metadata
                                .resource_version
                                .unwrap_or_else(|| "0".to_owned());
                        }
                    }
                    break;
                }
                Some(Err(err)) => {
                    let app_err = map_kube_error("rollout pod watch stream", &err);
                    if is_sign_in_error(&app_err) {
                        break 'watch_loop;
                    }
                    break;
                }
                None => break,
            }
        }
    }

    // Cancel and join all active container streams cleanly.
    for (_, (child_cancel, handle)) in active_streams.drain() {
        child_cancel.cancel();
        drop(handle.await);
    }
    active_count.store(0, Ordering::Relaxed);
    Ok(())
}

fn is_pod_terminated(pod: &Pod) -> bool {
    if pod.metadata.deletion_timestamp.is_some() {
        return true;
    }
    matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    )
}

fn targets_for_pod(pod: &Pod) -> Vec<ResolvedLogTarget> {
    let pod_name = pod.metadata.name.clone().unwrap_or_default();
    if pod_name.is_empty() {
        return Vec::new();
    }
    let containers = pod_container_names(pod);
    if containers.is_empty() {
        vec![ResolvedLogTarget {
            pod_name,
            container_name: String::new(),
        }]
    } else {
        containers
            .into_iter()
            .map(|c| ResolvedLogTarget {
                pod_name: pod_name.clone(),
                container_name: c,
            })
            .collect()
    }
}

fn detach_pod_streams(
    pod_name: &str,
    matching_targets: &mut BTreeSet<(String, String)>,
    active_streams: &mut HashMap<
        (String, String),
        (CancellationToken, tokio::task::JoinHandle<()>),
    >,
) -> usize {
    matching_targets.retain(|(p, _)| p != pod_name);
    let keys: Vec<(String, String)> = active_streams
        .keys()
        .filter(|(p, _)| p == pod_name)
        .cloned()
        .collect();
    let count = keys.len();
    for key in keys {
        if let Some((child_cancel, handle)) = active_streams.remove(&key) {
            child_cancel.cancel();
            handle.abort();
        }
    }
    count
}

#[allow(clippy::too_many_arguments)]
fn reconcile_rollout_streams(
    client: &Client,
    spec: &LogStreamSpec,
    max_streams: usize,
    matching_targets: &BTreeSet<(String, String)>,
    active_streams: &mut HashMap<
        (String, String),
        (CancellationToken, tokio::task::JoinHandle<()>),
    >,
    active_count: &Arc<AtomicUsize>,
    total_count: &Arc<AtomicUsize>,
    seq_counter: &Arc<AtomicU64>,
    tx: &mpsc::Sender<LogChunk>,
    parent_cancel: &CancellationToken,
    notices: &mut Vec<String>,
) {
    total_count.store(matching_targets.len(), Ordering::Relaxed);

    for (pod_name, container_name) in matching_targets {
        if active_streams.len() >= max_streams {
            break;
        }
        let key = (pod_name.clone(), container_name.clone());
        if active_streams.contains_key(&key) {
            continue;
        }
        let child_cancel = parent_cancel.child_token();
        let target = ResolvedLogTarget {
            pod_name: pod_name.clone(),
            container_name: container_name.clone(),
        };
        let handle = tokio::spawn(stream_single_container(
            client.clone(),
            spec.clone(),
            target,
            Arc::clone(active_count),
            Arc::clone(total_count),
            Arc::clone(seq_counter),
            tx.clone(),
            child_cancel.clone(),
        ));
        active_streams.insert(key, (child_cancel, handle));
        if container_name.is_empty() {
            notices.push(format!("Attached pod `{pod_name}`"));
        } else {
            notices.push(format!("Attached pod `{pod_name}/{container_name}`"));
        }
    }

    active_count.store(active_streams.len(), Ordering::Relaxed);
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
    active_pod_count: Arc<AtomicUsize>,
    total_matching_pods: Arc<AtomicUsize>,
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
                    active_pod_count: active_pod_count.load(Ordering::Relaxed),
                    total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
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
                        active_pod_count: active_pod_count.load(Ordering::Relaxed),
                        total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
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
                                active_pod_count: active_pod_count.load(Ordering::Relaxed),
                                total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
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
                                active_pod_count: active_pod_count.load(Ordering::Relaxed),
                                total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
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
                active_pod_count: active_pod_count.load(Ordering::Relaxed),
                total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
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

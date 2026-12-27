//! Single-pod and multi-pod/container streaming log reader (`timestamps`, `previous`,
//! `tail_lines`, `since_seconds`, `follow`) producing [`LogChunk`] / [`LogLine`] batches.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use clustivo_types::{
    AppError, LogChunk, LogLine, LogSeverity, LogStreamSpec, LogTarget, ResourceKindRef,
};
use futures_util::{AsyncBufReadExt, FutureExt, StreamExt};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, DynamicObject, ListParams, LogParams, WatchEvent, WatchParams};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::discovery::DiscoveryCache;
use crate::error::{is_sign_in_error, map_kube_error};

/// Default maximum concurrent container log streams per Stern-style log tab.
pub const DEFAULT_MAX_LOG_STREAMS: usize = 20;

const STREAM_EXIT_GRACE_MS: u64 = 250;
const ROLLOUT_RECONCILE_TICK_SECS: u64 = 1;
const RAPID_EOF_THRESHOLD_SECS: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamExitReason {
    /// Stream reached clean EOF after opening HTTP 200 or was cancelled cleanly.
    Completed,
    /// Opening `/log` failed (e.g. HTTP 400 ContainerCreating) or stream broke with an error.
    Failed,
}

type ActiveStreamMap =
    HashMap<(String, String), (CancellationToken, tokio::task::JoinHandle<StreamExitReason>)>;

/// Ensures all spawned per-container log stream tasks are cancelled and aborted if the parent
/// rollout watcher future is dropped early.
struct ActiveStreamsGuard {
    streams: ActiveStreamMap,
}

impl ActiveStreamsGuard {
    fn new() -> Self {
        Self {
            streams: HashMap::new(),
        }
    }

    async fn shutdown_all(&mut self) {
        let mut handles = Vec::with_capacity(self.streams.len());
        for (_, (child_cancel, handle)) in self.streams.drain() {
            child_cancel.cancel();
            handles.push(handle);
        }
        let grace = tokio::time::timeout(
            std::time::Duration::from_millis(STREAM_EXIT_GRACE_MS),
            async {
                for handle in &mut handles {
                    drop(handle.await);
                }
            },
        )
        .await;
        if grace.is_err() {
            for handle in handles {
                handle.abort();
            }
        }
    }
}

impl Drop for ActiveStreamsGuard {
    fn drop(&mut self) {
        for (_, (child_cancel, handle)) in self.streams.drain() {
            child_cancel.cancel();
            handle.abort();
        }
    }
}

async fn send_chunk_cancellable(
    tx: &mpsc::Sender<LogChunk>,
    chunk: LogChunk,
    cancel: &CancellationToken,
) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = tx.send(chunk) => res.is_ok(),
    }
}

/// Resolved `(pod_name, container_name)` pair to stream logs from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLogTarget {
    pub pod_name: String,
    pub container_name: String,
}

/// Deduplicates `spec.namespace` followed by `spec.additional_namespaces`, trimming whitespace
/// and dropping empty entries while preserving first-seen order (`F-07.1`).
#[must_use]
pub fn deduplicated_log_namespaces(spec: &LogStreamSpec) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in std::iter::once(spec.namespace.as_str())
        .chain(spec.additional_namespaces.iter().map(String::as_str))
    {
        let ns = raw.trim();
        if !ns.is_empty() && seen.insert(ns.to_owned()) {
            out.push(ns.to_owned());
        }
    }
    if out.is_empty() && !spec.namespace.trim().is_empty() {
        out.push(spec.namespace.trim().to_owned());
    }
    out
}

/// Streams single- or multi-pod/container logs for `spec`, emitting [`LogChunk`] frames onto `tx`
/// until all streams finish or `cancel` is triggered.
///
/// When `spec.follow` is `true` and `spec.target` is a `Workload` or `LabelSelector`, this
/// automatically watches Pod additions/removals during rolling updates and dynamically attaches
/// newly spawned Pods while detaching terminated ones (respecting `max_concurrent_streams`).
///
/// Honors `spec.additional_namespaces` (deduplicated) while strictly enforcing the global
/// `max_concurrent_streams` cap (`F-07.1`).
pub async fn stream_logs(
    client: Client,
    discovery: &DiscoveryCache,
    spec: LogStreamSpec,
    tx: mpsc::Sender<LogChunk>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    let namespaces = deduplicated_log_namespaces(&spec);
    if namespaces.len() > 1 {
        let max_streams = if spec.max_concurrent_streams == 0 {
            DEFAULT_MAX_LOG_STREAMS
        } else {
            spec.max_concurrent_streams
        };
        let mut join_set = JoinSet::new();
        let ns_count = namespaces.len();
        let base_budget = max_streams / ns_count;
        let extra = max_streams % ns_count;
        for (idx, ns) in namespaces.into_iter().enumerate() {
            let budget = base_budget + usize::from(idx < extra);
            if budget == 0 {
                break;
            }
            let mut ns_spec = spec.clone();
            ns_spec.namespace = ns;
            ns_spec.additional_namespaces.clear();
            ns_spec.max_concurrent_streams = budget;
            let client_cloned = client.clone();
            let discovery_cloned = discovery.clone_snapshot();
            let tx_cloned = tx.clone();
            let cancel_cloned = cancel.child_token();
            join_set.spawn(async move {
                stream_logs_single_namespace(
                    client_cloned,
                    &discovery_cloned,
                    ns_spec,
                    tx_cloned,
                    cancel_cloned,
                )
                .await
            });
        }
        let mut first_err = None;
        while let Some(res) = join_set.join_next().await {
            if let Ok(Err(err)) = res
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        return match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        };
    }

    stream_logs_single_namespace(client, discovery, spec, tx, cancel).await
}

async fn stream_logs_single_namespace(
    client: Client,
    discovery: &DiscoveryCache,
    spec: LogStreamSpec,
    tx: mpsc::Sender<LogChunk>,
    cancel: CancellationToken,
) -> Result<(), AppError> {
    if spec.follow
        && spec.watch_rollout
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

    let resolved = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = resolve_log_targets(&client, discovery, &spec, max_streams) => res?,
    };
    let (targets, total_matching_pods, mut notices) = resolved;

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
        let _ = send_chunk_cancellable(
            &tx,
            LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count: 0,
                total_matching_pods,
                notices,
                terminated_pods: Vec::new(),
            },
            &cancel,
        )
        .await;
        return Ok(());
    }

    if !notices.is_empty()
        && !send_chunk_cancellable(
            &tx,
            LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count,
                total_matching_pods,
                notices: std::mem::take(&mut notices),
                terminated_pods: Vec::new(),
            },
            &cancel,
        )
        .await
    {
        return Ok(());
    }

    let seq_counter = Arc::new(AtomicU64::new(1));
    let active_count = Arc::new(AtomicUsize::new(active_pod_count));
    let total_count = Arc::new(AtomicUsize::new(total_matching_pods));
    let mut join_set = JoinSet::new();

    for target in targets {
        let client = client.clone();
        let spec_cloned = spec.clone();
        let tx_cloned = tx.clone();
        let cancel_cloned = cancel.child_token();
        let seq = Arc::clone(&seq_counter);
        let active_ref = Arc::clone(&active_count);
        let total_ref = Arc::clone(&total_count);

        join_set.spawn(async move {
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
            .await
        });
    }

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let grace = tokio::time::timeout(
                    std::time::Duration::from_millis(STREAM_EXIT_GRACE_MS),
                    async {
                        while join_set.join_next().await.is_some() {}
                    },
                )
                .await;
                if grace.is_err() {
                    join_set.abort_all();
                }
                break;
            }
            next = join_set.join_next() => {
                if next.is_none() {
                    break;
                }
            }
        }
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
        LogTarget::Workload { kind, name } => tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            res = resolve_workload_selector(&client, discovery, &spec.namespace, kind, name) => res?,
        },
        LogTarget::Pod { name, .. } => {
            return Err(AppError::validation(format!(
                "rollout-watching log mode requires a Workload or LabelSelector target (got Pod/{name})"
            )));
        }
    };

    let pods_api: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
    let lp = ListParams::default().labels(&selector);
    let initial_list = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = pods_api.list(&lp) => res.map_err(|err| map_kube_error("list pods for rollout log watch", &err))?,
    };
    let mut resource_version = initial_list
        .metadata
        .resource_version
        .unwrap_or_else(|| "0".to_owned());

    let seq_counter = Arc::new(AtomicU64::new(1));
    let active_count = Arc::new(AtomicUsize::new(0));
    let total_count = Arc::new(AtomicUsize::new(0));

    let mut matching_targets: BTreeSet<(String, String)> = BTreeSet::new();
    let mut completed_streams: BTreeSet<(String, String)> = BTreeSet::new();
    let mut retry_state: HashMap<(String, String), (tokio::time::Instant, u64)> = HashMap::new();
    let mut reset_retry_on_finish: BTreeSet<(String, String)> = BTreeSet::new();
    let mut announced_attached: BTreeSet<(String, String)> = BTreeSet::new();
    let mut last_pod_phase: HashMap<String, String> = HashMap::new();
    let mut streams_guard = ActiveStreamsGuard::new();

    for pod in initial_list.items {
        if is_pod_terminated(&pod) {
            continue;
        }
        if let (Some(name), Some(phase)) = (
            pod.metadata.name.as_deref(),
            pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        ) {
            last_pod_phase.insert(name.to_owned(), phase.to_owned());
        }
        for target in attachable_targets_for_pod(&pod, spec.include_init_containers) {
            matching_targets.insert((target.pod_name, target.container_name));
        }
    }

    let mut initial_notices = Vec::new();
    reconcile_rollout_streams(
        &client,
        &spec,
        max_streams,
        &matching_targets,
        &mut streams_guard.streams,
        &mut completed_streams,
        &mut retry_state,
        &mut reset_retry_on_finish,
        &mut announced_attached,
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
    } else if matching_targets.len() > streams_guard.streams.len() {
        initial_notices.push(format!(
            "Streaming {} of {} matching container streams (capped at {max_streams})",
            streams_guard.streams.len(),
            matching_targets.len()
        ));
    }

    if !initial_notices.is_empty()
        && !send_chunk_cancellable(
            &tx,
            LogChunk {
                stream_id: spec.stream_id.clone(),
                lines: Vec::new(),
                active_pod_count: active_count.load(Ordering::Relaxed),
                total_matching_pods: total_count.load(Ordering::Relaxed),
                notices: initial_notices,
                terminated_pods: Vec::new(),
            },
            &cancel,
        )
        .await
    {
        streams_guard.shutdown_all().await;
        active_count.store(0, Ordering::Relaxed);
        return Ok(());
    }

    let mut backoff_ms: u64 = 200;
    let mut reconcile_tick =
        tokio::time::interval(std::time::Duration::from_secs(ROLLOUT_RECONCILE_TICK_SECS));
    reconcile_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    'watch_loop: loop {
        if cancel.is_cancelled() || tx.is_closed() {
            break;
        }

        let wp = WatchParams::default().labels(&selector);
        let watch_res = tokio::select! {
            biased;
            () = cancel.cancelled() => break 'watch_loop,
            res = pods_api.watch(&wp, &resource_version) => res,
        };

        let mut stream = match watch_res {
            Ok(s) => s.boxed(),
            Err(err) => {
                let app_err = map_kube_error("watch pods for rollout logs", &err);
                if is_sign_in_error(&app_err) {
                    let _ = send_chunk_cancellable(
                        &tx,
                        LogChunk {
                            stream_id: spec.stream_id.clone(),
                            lines: Vec::new(),
                            active_pod_count: active_count.load(Ordering::Relaxed),
                            total_matching_pods: total_count.load(Ordering::Relaxed),
                            notices: vec![app_err.message],
                            terminated_pods: Vec::new(),
                        },
                        &cancel,
                    )
                    .await;
                    break 'watch_loop;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break 'watch_loop,
                    () = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
                continue 'watch_loop;
            }
        };

        let watch_opened_at = tokio::time::Instant::now();
        let mut need_backoff = false;

        loop {
            let next_evt = tokio::select! {
                biased;
                () = cancel.cancelled() => break 'watch_loop,
                _ = reconcile_tick.tick() => {
                    let mut notices = Vec::new();
                    reconcile_rollout_streams(
                        &client,
                        &spec,
                        max_streams,
                        &matching_targets,
                        &mut streams_guard.streams,
                        &mut completed_streams,
                        &mut retry_state,
                        &mut reset_retry_on_finish,
                        &mut announced_attached,
                        &active_count,
                        &total_count,
                        &seq_counter,
                        &tx,
                        &cancel,
                        &mut notices,
                    );
                    if !notices.is_empty()
                        && !send_chunk_cancellable(
                            &tx,
                            LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: Vec::new(),
                                active_pod_count: active_count.load(Ordering::Relaxed),
                                total_matching_pods: total_count.load(Ordering::Relaxed),
                                notices,
                                terminated_pods: Vec::new(),
                            },
                            &cancel,
                        )
                        .await
                    {
                        break 'watch_loop;
                    }
                    continue;
                }
                evt = stream.next() => evt,
            };

            match next_evt {
                Some(Ok(WatchEvent::Added(pod) | WatchEvent::Modified(pod))) => {
                    backoff_ms = 200;
                    if let Some(rv) = &pod.metadata.resource_version {
                        resource_version = rv.clone();
                    }
                    let pod_name = pod.metadata.name.clone().unwrap_or_default();
                    let mut notices = Vec::new();
                    let mut terminated_pods = Vec::new();
                    if is_pod_terminated(&pod) {
                        last_pod_phase.remove(&pod_name);
                        let detached = detach_pod_streams(
                            &pod_name,
                            &mut matching_targets,
                            &mut streams_guard.streams,
                            &mut completed_streams,
                        );
                        if detached > 0 {
                            notices.push(format!("Detached terminated pod `{pod_name}`"));
                            if !pod_name.is_empty() {
                                terminated_pods.push(pod_name.clone());
                            }
                        }
                    } else {
                        let new_phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
                        let became_running = new_phase == Some("Running")
                            && last_pod_phase.get(&pod_name).map(String::as_str) != Some("Running");
                        if let Some(phase) = new_phase {
                            last_pod_phase.insert(pod_name.clone(), phase.to_owned());
                        }
                        for target in attachable_targets_for_pod(&pod, spec.include_init_containers)
                        {
                            let key = (target.pod_name, target.container_name);
                            if became_running {
                                retry_state.remove(&key);
                                if streams_guard.streams.contains_key(&key) {
                                    reset_retry_on_finish.insert(key.clone());
                                }
                            }
                            matching_targets.insert(key);
                        }
                    }
                    reconcile_rollout_streams(
                        &client,
                        &spec,
                        max_streams,
                        &matching_targets,
                        &mut streams_guard.streams,
                        &mut completed_streams,
                        &mut retry_state,
                        &mut reset_retry_on_finish,
                        &mut announced_attached,
                        &active_count,
                        &total_count,
                        &seq_counter,
                        &tx,
                        &cancel,
                        &mut notices,
                    );
                    if (!notices.is_empty() || !terminated_pods.is_empty())
                        && !send_chunk_cancellable(
                            &tx,
                            LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: Vec::new(),
                                active_pod_count: active_count.load(Ordering::Relaxed),
                                total_matching_pods: total_count.load(Ordering::Relaxed),
                                notices,
                                terminated_pods,
                            },
                            &cancel,
                        )
                        .await
                    {
                        break 'watch_loop;
                    }
                }
                Some(Ok(WatchEvent::Deleted(pod))) => {
                    backoff_ms = 200;
                    if let Some(rv) = &pod.metadata.resource_version {
                        resource_version = rv.clone();
                    }
                    let pod_name = pod.metadata.name.clone().unwrap_or_default();
                    last_pod_phase.remove(&pod_name);
                    let mut notices = Vec::new();
                    let mut terminated_pods = Vec::new();
                    let detached = detach_pod_streams(
                        &pod_name,
                        &mut matching_targets,
                        &mut streams_guard.streams,
                        &mut completed_streams,
                    );
                    if detached > 0 {
                        notices.push(format!("Pod `{pod_name}` deleted; detached log stream"));
                        if !pod_name.is_empty() {
                            terminated_pods.push(pod_name.clone());
                        }
                    }
                    reconcile_rollout_streams(
                        &client,
                        &spec,
                        max_streams,
                        &matching_targets,
                        &mut streams_guard.streams,
                        &mut completed_streams,
                        &mut retry_state,
                        &mut reset_retry_on_finish,
                        &mut announced_attached,
                        &active_count,
                        &total_count,
                        &seq_counter,
                        &tx,
                        &cancel,
                        &mut notices,
                    );
                    if (!notices.is_empty() || !terminated_pods.is_empty())
                        && !send_chunk_cancellable(
                            &tx,
                            LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: Vec::new(),
                                active_pod_count: active_count.load(Ordering::Relaxed),
                                total_matching_pods: total_count.load(Ordering::Relaxed),
                                notices,
                                terminated_pods,
                            },
                            &cancel,
                        )
                        .await
                    {
                        break 'watch_loop;
                    }
                }
                Some(Ok(WatchEvent::Bookmark(bm))) => {
                    backoff_ms = 200;
                    resource_version = bm.metadata.resource_version;
                }
                Some(Ok(WatchEvent::Error(status))) => {
                    if status.code == 401 {
                        break 'watch_loop;
                    }
                    if status.code == 410 {
                        // Relist to recover from expired resourceVersion and reconcile added/deleted pods.
                        let relist_res = tokio::select! {
                            biased;
                            () = cancel.cancelled() => break 'watch_loop,
                            res = pods_api.list(&lp) => res,
                        };
                        if let Ok(relist) = relist_res {
                            resource_version = relist
                                .metadata
                                .resource_version
                                .unwrap_or_else(|| "0".to_owned());
                            let mut new_targets: BTreeSet<(String, String)> = BTreeSet::new();
                            for pod in relist.items {
                                if is_pod_terminated(&pod) {
                                    continue;
                                }
                                for target in
                                    attachable_targets_for_pod(&pod, spec.include_init_containers)
                                {
                                    new_targets.insert((target.pod_name, target.container_name));
                                }
                            }
                            let mut notices = Vec::new();
                            let stale_active: Vec<(String, String)> = streams_guard
                                .streams
                                .keys()
                                .filter(|k| !new_targets.contains(*k))
                                .cloned()
                                .collect();
                            let mut detached_pods: BTreeSet<String> = BTreeSet::new();
                            for key in stale_active {
                                if let Some((child_cancel, handle)) =
                                    streams_guard.streams.remove(&key)
                                {
                                    child_cancel.cancel();
                                    handle.abort();
                                    detached_pods.insert(key.0);
                                }
                            }
                            let stale_completed: Vec<(String, String)> = completed_streams
                                .iter()
                                .filter(|k| !new_targets.contains(*k))
                                .cloned()
                                .collect();
                            for key in stale_completed {
                                completed_streams.remove(&key);
                                detached_pods.insert(key.0);
                            }
                            let terminated_pods: Vec<String> = detached_pods
                                .iter()
                                .filter(|p| !p.is_empty())
                                .cloned()
                                .collect();
                            for pod_name in detached_pods {
                                notices
                                    .push(format!("Pod `{pod_name}` deleted; detached log stream"));
                            }
                            matching_targets = new_targets;
                            last_pod_phase
                                .retain(|name, _| matching_targets.iter().any(|(p, _)| p == name));
                            retry_state.retain(|k, _| matching_targets.contains(k));
                            reset_retry_on_finish.retain(|k| matching_targets.contains(k));
                            announced_attached.retain(|k| matching_targets.contains(k));
                            reconcile_rollout_streams(
                                &client,
                                &spec,
                                max_streams,
                                &matching_targets,
                                &mut streams_guard.streams,
                                &mut completed_streams,
                                &mut retry_state,
                                &mut reset_retry_on_finish,
                                &mut announced_attached,
                                &active_count,
                                &total_count,
                                &seq_counter,
                                &tx,
                                &cancel,
                                &mut notices,
                            );
                            if (!notices.is_empty() || !terminated_pods.is_empty())
                                && !send_chunk_cancellable(
                                    &tx,
                                    LogChunk {
                                        stream_id: spec.stream_id.clone(),
                                        lines: Vec::new(),
                                        active_pod_count: active_count.load(Ordering::Relaxed),
                                        total_matching_pods: total_count.load(Ordering::Relaxed),
                                        notices,
                                        terminated_pods,
                                    },
                                    &cancel,
                                )
                                .await
                            {
                                break 'watch_loop;
                            }
                        }
                    }
                    need_backoff = true;
                    break;
                }
                Some(Err(err)) => {
                    let app_err = map_kube_error("rollout pod watch stream", &err);
                    if is_sign_in_error(&app_err) {
                        break 'watch_loop;
                    }
                    need_backoff = true;
                    break;
                }
                None => {
                    if watch_opened_at.elapsed()
                        < std::time::Duration::from_secs(RAPID_EOF_THRESHOLD_SECS)
                    {
                        need_backoff = true;
                    }
                    break;
                }
            }
        }

        if need_backoff {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break 'watch_loop,
                () = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
        }
    }

    streams_guard.shutdown_all().await;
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

fn is_container_waiting_to_start(pod: &Pod, container_name: &str) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    let cs = status
        .container_statuses
        .as_ref()
        .and_then(|list| list.iter().find(|cs| cs.name == container_name))
        .or_else(|| {
            status
                .init_container_statuses
                .as_ref()
                .and_then(|list| list.iter().find(|cs| cs.name == container_name))
        });
    let Some(cs) = cs else {
        return false;
    };
    let Some(state) = cs.state.as_ref() else {
        return false;
    };
    if state.running.is_some() || state.terminated.is_some() {
        return false;
    }
    state.waiting.as_ref().is_some_and(|w| {
        matches!(
            w.reason.as_deref(),
            None | Some("ContainerCreating" | "PodInitializing")
        )
    })
}

fn attachable_targets_for_pod(pod: &Pod, include_init_containers: bool) -> Vec<ResolvedLogTarget> {
    targets_for_pod(pod, include_init_containers)
        .into_iter()
        .filter(|target| !is_container_waiting_to_start(pod, &target.container_name))
        .collect()
}

fn targets_for_pod(pod: &Pod, include_init_containers: bool) -> Vec<ResolvedLogTarget> {
    let pod_name = pod.metadata.name.clone().unwrap_or_default();
    if pod_name.is_empty() {
        return Vec::new();
    }
    let containers = pod_container_names(pod, include_init_containers);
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
    active_streams: &mut ActiveStreamMap,
    completed_streams: &mut BTreeSet<(String, String)>,
) -> usize {
    matching_targets.retain(|(p, _)| p != pod_name);
    let keys: Vec<(String, String)> = active_streams
        .keys()
        .filter(|(p, _)| p == pod_name)
        .cloned()
        .collect();
    let mut count = keys.len();
    for key in keys {
        if let Some((child_cancel, handle)) = active_streams.remove(&key) {
            child_cancel.cancel();
            handle.abort();
        }
    }
    let before_completed = completed_streams.len();
    completed_streams.retain(|(p, _)| p != pod_name);
    count = count.saturating_add(before_completed.saturating_sub(completed_streams.len()));
    count
}

fn prune_finished_streams(
    active_streams: &mut ActiveStreamMap,
    completed_streams: &mut BTreeSet<(String, String)>,
    retry_state: &mut HashMap<(String, String), (tokio::time::Instant, u64)>,
    reset_retry_on_finish: &mut BTreeSet<(String, String)>,
) {
    const INITIAL_RETRY_BACKOFF_SECS: u64 = 2;
    const MAX_RETRY_BACKOFF_SECS: u64 = 30;

    let finished_keys: Vec<(String, String)> = active_streams
        .iter()
        .filter(|(_, (_, handle))| handle.is_finished())
        .map(|(k, _)| k.clone())
        .collect();
    let now = tokio::time::Instant::now();
    for key in finished_keys {
        if let Some((child_cancel, handle)) = active_streams.remove(&key) {
            child_cancel.cancel();
            if matches!(handle.now_or_never(), Some(Ok(StreamExitReason::Completed))) {
                retry_state.remove(&key);
                reset_retry_on_finish.remove(&key);
                completed_streams.insert(key);
            } else if reset_retry_on_finish.remove(&key) {
                retry_state.remove(&key);
            } else {
                let next_backoff = retry_state
                    .get(&key)
                    .map_or(INITIAL_RETRY_BACKOFF_SECS, |(_, b)| {
                        b.saturating_mul(2).min(MAX_RETRY_BACKOFF_SECS)
                    });
                retry_state.insert(
                    key,
                    (
                        now + std::time::Duration::from_secs(next_backoff),
                        next_backoff,
                    ),
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_rollout_streams(
    client: &Client,
    spec: &LogStreamSpec,
    max_streams: usize,
    matching_targets: &BTreeSet<(String, String)>,
    active_streams: &mut ActiveStreamMap,
    completed_streams: &mut BTreeSet<(String, String)>,
    retry_state: &mut HashMap<(String, String), (tokio::time::Instant, u64)>,
    reset_retry_on_finish: &mut BTreeSet<(String, String)>,
    announced_attached: &mut BTreeSet<(String, String)>,
    active_count: &Arc<AtomicUsize>,
    total_count: &Arc<AtomicUsize>,
    seq_counter: &Arc<AtomicU64>,
    tx: &mpsc::Sender<LogChunk>,
    parent_cancel: &CancellationToken,
    notices: &mut Vec<String>,
) {
    prune_finished_streams(
        active_streams,
        completed_streams,
        retry_state,
        reset_retry_on_finish,
    );
    retry_state.retain(|k, _| matching_targets.contains(k));
    reset_retry_on_finish.retain(|k| matching_targets.contains(k));
    announced_attached.retain(|k| matching_targets.contains(k));
    total_count.store(matching_targets.len(), Ordering::Relaxed);
    let now = tokio::time::Instant::now();

    for (pod_name, container_name) in matching_targets {
        if active_streams.len() >= max_streams {
            break;
        }
        let key = (pod_name.clone(), container_name.clone());
        if active_streams.contains_key(&key) || completed_streams.contains(&key) {
            continue;
        }
        if let Some((next_retry_at, _)) = retry_state.get(&key)
            && now < *next_retry_at
        {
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
        active_streams.insert(key.clone(), (child_cancel, handle));
        if announced_attached.insert(key) {
            if container_name.is_empty() {
                notices.push(format!("Attached pod `{pod_name}`"));
            } else {
                notices.push(format!("Attached pod `{pod_name}/{container_name}`"));
            }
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
    fetch_pod_logs_once_with_limit(
        client, namespace, pod_name, container, tail_lines, previous, timestamps, None,
    )
    .await
}

/// Fetches a bounded non-streaming log snapshot with an optional server-side `limitBytes` cap.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_pod_logs_once_with_limit(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    container: Option<&str>,
    tail_lines: Option<i64>,
    previous: bool,
    timestamps: bool,
    limit_bytes: Option<i64>,
) -> Result<Vec<LogLine>, AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let lp = LogParams {
        container: container.map(str::to_owned),
        follow: false,
        previous,
        tail_lines,
        timestamps,
        limit_bytes: limit_bytes.filter(|&b| b > 0),
        ..LogParams::default()
    };
    let text = pods
        .logs(pod_name, &lp)
        .await
        .map_err(|err| map_kube_error(&format!("logs {namespace}/{pod_name}"), &err))?;

    let container_name = container.unwrap_or("default");
    let color_idx = deterministic_pod_color_index(pod_name, container_name);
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
) -> StreamExitReason {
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

    let color_idx = deterministic_pod_color_index(&target.pod_name, &target.container_name);
    let stream_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return StreamExitReason::Completed,
        res = pods.log_stream(&target.pod_name, &lp) => res,
    };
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
            let _ = send_chunk_cancellable(
                &tx,
                LogChunk {
                    stream_id: spec.stream_id.clone(),
                    lines: Vec::new(),
                    active_pod_count: active_pod_count.load(Ordering::Relaxed),
                    total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
                    notices: vec![app_err.message],
                    terminated_pods: Vec::new(),
                },
                &cancel,
            )
            .await;
            return StreamExitReason::Failed;
        }
    };

    let mut lines = reader.lines();
    let mut batch = Vec::with_capacity(64);
    let mut flush_interval = tokio::time::interval(std::time::Duration::from_millis(40));
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut exit_reason = StreamExitReason::Completed;

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = flush_interval.tick() => {
                if !batch.is_empty() {
                    let drained = std::mem::take(&mut batch);
                    if !send_chunk_cancellable(
                        &tx,
                        LogChunk {
                            stream_id: spec.stream_id.clone(),
                            lines: drained,
                            active_pod_count: active_pod_count.load(Ordering::Relaxed),
                            total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
                            notices: Vec::new(),
                            terminated_pods: Vec::new(),
                        },
                        &cancel,
                    )
                    .await
                    {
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
                            if !send_chunk_cancellable(
                                &tx,
                                LogChunk {
                                    stream_id: spec.stream_id.clone(),
                                    lines: drained,
                                    active_pod_count: active_pod_count.load(Ordering::Relaxed),
                                    total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
                                    notices: Vec::new(),
                                    terminated_pods: Vec::new(),
                                },
                                &cancel,
                            )
                            .await
                            {
                                break;
                            }
                        }
                    }
                    Some(Err(io_err)) => {
                        exit_reason = StreamExitReason::Failed;
                        let notice = format!(
                            "log stream interrupted for {}/{}: {io_err}",
                            target.pod_name, target.container_name
                        );
                        let drained = std::mem::take(&mut batch);
                        let _ = send_chunk_cancellable(
                            &tx,
                            LogChunk {
                                stream_id: spec.stream_id.clone(),
                                lines: drained,
                                active_pod_count: active_pod_count.load(Ordering::Relaxed),
                                total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
                                notices: vec![notice],
                                terminated_pods: Vec::new(),
                            },
                            &cancel,
                        )
                        .await;
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    if !batch.is_empty() && !cancel.is_cancelled() {
        let _ = send_chunk_cancellable(
            &tx,
            LogChunk {
                stream_id: spec.stream_id,
                lines: batch,
                active_pod_count: active_pod_count.load(Ordering::Relaxed),
                total_matching_pods: total_matching_pods.load(Ordering::Relaxed),
                notices: Vec::new(),
                terminated_pods: Vec::new(),
            },
            &cancel,
        )
        .await;
    }
    exit_reason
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
                    let containers = pod_container_names(&pod, spec.include_init_containers);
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
            Ok(expand_pod_list_targets(
                list.items,
                max_streams,
                notices,
                spec.include_init_containers,
            ))
        }
        LogTarget::Workload { kind, name } => {
            let selector =
                resolve_workload_selector(client, discovery, &spec.namespace, kind, name).await?;
            let lp = ListParams::default().labels(&selector);
            let list = pods_api
                .list(&lp)
                .await
                .map_err(|err| map_kube_error(&format!("list pods for {kind}/{name}"), &err))?;
            Ok(expand_pod_list_targets(
                list.items,
                max_streams,
                notices,
                spec.include_init_containers,
            ))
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
    let kind_lower = kind.to_ascii_lowercase();
    let (group, version, plural, canonical_kind) = match kind_lower.as_str() {
        "deployment" | "deployments" => ("apps", "v1", "deployments", "Deployment"),
        "statefulset" | "statefulsets" => ("apps", "v1", "statefulsets", "StatefulSet"),
        "daemonset" | "daemonsets" => ("apps", "v1", "daemonsets", "DaemonSet"),
        "replicaset" | "replicasets" => ("apps", "v1", "replicasets", "ReplicaSet"),
        "job" | "jobs" => ("batch", "v1", "jobs", "Job"),
        "cronjob" | "cronjobs" => ("batch", "v1", "cronjobs", "CronJob"),
        "service" | "services" => ("", "v1", "services", "Service"),
        _ => ("apps", "v1", "deployments", kind),
    };
    let kind_ref = ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: canonical_kind.to_owned(),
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

    if matches!(kind_lower.as_str(), "cronjob" | "cronjobs") {
        if let Some(labels) = obj
            .data
            .pointer("/spec/jobTemplate/spec/template/metadata/labels")
            .and_then(serde_json::Value::as_object)
        {
            let mut parts: Vec<String> = labels
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
                .collect();
            parts.sort();
            if !parts.is_empty() {
                return Ok(parts.join(","));
            }
        }
        return resolve_cronjob_owned_jobs_selector(
            client,
            discovery,
            namespace,
            name,
            obj.metadata.uid.as_deref(),
        )
        .await;
    }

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
    let mut parts: Vec<String> = labels
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
        .collect();
    parts.sort();
    if parts.is_empty() {
        return Err(AppError::validation(format!(
            "workload {kind}/{name} selector produced no label predicates"
        )));
    }
    Ok(parts.join(","))
}

async fn resolve_cronjob_owned_jobs_selector(
    client: &Client,
    discovery: &DiscoveryCache,
    namespace: &str,
    cronjob_name: &str,
    cronjob_uid: Option<&str>,
) -> Result<String, AppError> {
    let jobs_kind = ResourceKindRef {
        group: "batch".to_owned(),
        version: "v1".to_owned(),
        kind: "Job".to_owned(),
        plural: "jobs".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let (ar, _) = discovery.api_resource_for(&jobs_kind);
    let jobs_api: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &ar);
    let list = jobs_api.list(&ListParams::default()).await.map_err(|err| {
        map_kube_error(
            &format!("list jobs owned by CronJob {namespace}/{cronjob_name}"),
            &err,
        )
    })?;

    let mut owned: Vec<DynamicObject> = list
        .items
        .into_iter()
        .filter(|job| {
            job.metadata.owner_references.as_ref().is_some_and(|refs| {
                refs.iter().any(|r| {
                    r.kind == "CronJob"
                        && match cronjob_uid.filter(|u| !u.is_empty()) {
                            Some(uid) => r.uid == uid,
                            None => r.name == cronjob_name,
                        }
                })
            })
        })
        .collect();

    if owned.is_empty() {
        return Err(AppError::validation(format!(
            "CronJob {cronjob_name} has no jobTemplate pod labels or owned Jobs"
        )));
    }

    // Sort newest-first so we prioritize the most recent runs.
    owned.sort_by(|a, b| {
        let ts_a = a.metadata.creation_timestamp.as_ref().map(|t| t.0);
        let ts_b = b.metadata.creation_timestamp.as_ref().map(|t| t.0);
        ts_b.cmp(&ts_a)
            .then_with(|| b.metadata.name.cmp(&a.metadata.name))
    });

    if owned.len() == 1
        && let Some(labels) = owned[0]
            .data
            .pointer("/spec/selector/matchLabels")
            .and_then(serde_json::Value::as_object)
    {
        let mut parts: Vec<String> = labels
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| format!("{k}={s}")))
            .collect();
        parts.sort();
        if !parts.is_empty() {
            return Ok(parts.join(","));
        }
    }

    let job_names: Vec<String> = owned
        .into_iter()
        .filter_map(|job| job.metadata.name)
        .filter(|n| !n.is_empty())
        .take(16)
        .collect();
    if job_names.is_empty() {
        return Err(AppError::validation(format!(
            "CronJob {cronjob_name} owned Jobs have no metadata.name"
        )));
    }
    if job_names.len() == 1 {
        Ok(format!("job-name={}", job_names[0]))
    } else {
        Ok(format!("job-name in ({})", job_names.join(",")))
    }
}

fn expand_pod_list_targets(
    pods: Vec<Pod>,
    max_streams: usize,
    notices: Vec<String>,
    include_init_containers: bool,
) -> (Vec<ResolvedLogTarget>, usize, Vec<String>) {
    let mut all = Vec::new();
    for pod in pods {
        let pod_name = pod.metadata.name.clone().unwrap_or_default();
        let containers = pod_container_names(&pod, include_init_containers);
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

fn pod_container_names(pod: &Pod, include_init_containers: bool) -> Vec<String> {
    let Some(spec) = pod.spec.as_ref() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    if include_init_containers && let Some(inits) = spec.init_containers.as_ref() {
        for init in inits {
            if !names.iter().any(|existing| existing == &init.name) {
                names.push(init.name.clone());
            }
        }
    }
    for c in &spec.containers {
        if !names.iter().any(|existing| existing == &c.name) {
            names.push(c.name.clone());
        }
    }
    names
}

/// Strips ANSI CSI (`\x1b[...<final>`), OSC (`\x1b]...(\x07|\x1b\\)`), and 2-byte ESC sequences
/// from a log line body (`F-07.2`).
#[must_use]
pub fn strip_ansi_escapes(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == 0x1b {
            if i + 1 >= len {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI sequence: ESC [ <params 0x30..=0x3F>* <intermediates 0x20..=0x2F>* <final 0x40..=0x7E>
                    i += 2;
                    while i < len {
                        let b = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&b) {
                            break;
                        }
                    }
                }
                b']' => {
                    // OSC sequence: terminated by BEL (0x07) or ST (ESC \)
                    i += 2;
                    while i < len {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < len && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                next => {
                    // 2-byte ESC sequence only when the following byte is ASCII; if a multi-byte
                    // UTF-8 lead byte follows ESC, advance by 1 so `i` stays on a valid UTF-8
                    // char boundary (`DR-05`).
                    if next.is_ascii() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
        } else {
            let start = i;
            i += 1;
            while i < len && bytes[i] != 0x1b {
                i += 1;
            }
            out.push_str(&input[start..i]);
        }
    }
    out
}

/// Structured correlation/latency fields extracted during the single JSON log parse pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructuredLogFields {
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub req_id: Option<String>,
    pub duration_ms: Option<String>,
}

fn extract_json_field_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_owned());
            }
            if val.is_number() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn extract_structured_fields(parsed_json: Option<&serde_json::Value>) -> StructuredLogFields {
    let Some(obj) = parsed_json.and_then(serde_json::Value::as_object) else {
        return StructuredLogFields::default();
    };
    StructuredLogFields {
        trace_id: extract_json_field_str(
            obj,
            &[
                "trace_id",
                "traceId",
                "traceID",
                "trace.id",
                "logging.googleapis.com/trace",
            ],
        ),
        span_id: extract_json_field_str(obj, &["span_id", "spanId", "spanID", "span.id"]),
        req_id: extract_json_field_str(
            obj,
            &[
                "req_id",
                "request_id",
                "requestId",
                "reqId",
                "x_request_id",
                "correlation_id",
            ],
        ),
        duration_ms: extract_json_field_str(
            obj,
            &[
                "duration_ms",
                "durationMs",
                "latency_ms",
                "elapsed_ms",
                "duration",
            ],
        ),
    }
}

/// Parses a single raw log line (splitting optional leading Kubernetes RFC3339 timestamp,
/// stripping ANSI escapes for `plain_text`, and inferring JSON structure and heuristic severity).
#[must_use]
pub fn parse_log_line(
    seq: u64,
    pod_name: &str,
    container_name: &str,
    pod_color_index: u8,
    raw: &str,
    expect_timestamp: bool,
) -> LogLine {
    parse_log_line_with_fields(
        seq,
        pod_name,
        container_name,
        pod_color_index,
        raw,
        expect_timestamp,
    )
    .0
}

/// Parses a single raw log line and returns any structured correlation/latency fields extracted
/// from the same single JSON parse pass.
#[must_use]
pub fn parse_log_line_with_fields(
    seq: u64,
    pod_name: &str,
    container_name: &str,
    pod_color_index: u8,
    raw: &str,
    expect_timestamp: bool,
) -> (LogLine, StructuredLogFields) {
    let (timestamp_rfc3339, body) = if expect_timestamp {
        split_leading_timestamp(raw)
    } else {
        (None, raw)
    };

    let plain_text = if body.contains('\x1b') {
        strip_ansi_escapes(body)
    } else {
        body.to_owned()
    };
    let raw_text = if body == plain_text {
        None
    } else {
        Some(body.into())
    };
    let trimmed = plain_text.trim();
    let parsed_json: Option<serde_json::Value> =
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            serde_json::from_str::<serde_json::Value>(trimmed).ok()
        } else {
            None
        };
    let is_json = parsed_json.is_some();
    let severity = infer_severity(trimmed, parsed_json.as_ref());
    let fields = extract_structured_fields(parsed_json.as_ref());
    let (trace_id, span_id, json_level) = if is_json {
        clustivo_types::extract_json_log_fields(&plain_text)
    } else {
        (None, None, None)
    };

    (
        LogLine {
            seq,
            timestamp_rfc3339,
            pod_name: Arc::<str>::from(pod_name),
            container_name: Arc::<str>::from(container_name),
            pod_color_index,
            raw_text,
            plain_text,
            severity,
            is_json,
            pod_terminated: false,
            spans: Vec::new(),
            trace_id,
            span_id,
            json_level,
        },
        fields,
    )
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

fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn infer_severity(body: &str, parsed_json: Option<&serde_json::Value>) -> LogSeverity {
    if let Some(val) = parsed_json
        && let Some(lvl) = val
            .get("level")
            .or_else(|| val.get("severity"))
            .or_else(|| val.get("lvl"))
            .and_then(serde_json::Value::as_str)
    {
        if lvl.eq_ignore_ascii_case("fatal")
            || lvl.eq_ignore_ascii_case("panic")
            || lvl.eq_ignore_ascii_case("dpanic")
            || lvl.eq_ignore_ascii_case("critical")
        {
            return LogSeverity::Fatal;
        }
        if lvl.eq_ignore_ascii_case("error") || lvl.eq_ignore_ascii_case("err") {
            return LogSeverity::Error;
        }
        if lvl.eq_ignore_ascii_case("warn") || lvl.eq_ignore_ascii_case("warning") {
            return LogSeverity::Warn;
        }
        if lvl.eq_ignore_ascii_case("debug") || lvl.eq_ignore_ascii_case("dbg") {
            return LogSeverity::Debug;
        }
        if lvl.eq_ignore_ascii_case("trace") {
            return LogSeverity::Trace;
        }
        return LogSeverity::Info;
    }

    let bytes = body.as_bytes();
    if contains_ascii_icase(bytes, b"fatal") || contains_ascii_icase(bytes, b"panic") {
        LogSeverity::Fatal
    } else if contains_ascii_icase(bytes, b"error")
        || contains_ascii_icase(bytes, b"err]")
        || contains_ascii_icase(bytes, b"level=error")
    {
        LogSeverity::Error
    } else if contains_ascii_icase(bytes, b"warn") || contains_ascii_icase(bytes, b"level=warn") {
        LogSeverity::Warn
    } else if contains_ascii_icase(bytes, b"debug") || contains_ascii_icase(bytes, b"level=debug") {
        LogSeverity::Debug
    } else if contains_ascii_icase(bytes, b"trace") {
        LogSeverity::Trace
    } else {
        LogSeverity::Info
    }
}

/// Deterministic 0..16 badge palette index derived from `(pod_name, container_name)`.
#[must_use]
pub fn deterministic_pod_color_index(pod_name: &str, container_name: &str) -> u8 {
    let mut h: u32 = 2_166_136_261;
    for b in pod_name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    h ^= 0x00u32;
    h = h.wrapping_mul(16_777_619);
    for b in container_name.bytes() {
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
            deterministic_pod_color_index("api-0", "app"),
            "2025-05-01T12:00:00.123456Z \x1b[31m{\"level\":\"error\",\"msg\":\"db timeout\"}\x1b[0m",
            true,
        );
        assert_eq!(
            line.timestamp_rfc3339.as_deref(),
            Some("2025-05-01T12:00:00.123456Z")
        );
        assert!(line.is_json);
        assert_eq!(line.severity, LogSeverity::Error);
        assert_eq!(line.plain_text, r#"{"level":"error","msg":"db timeout"}"#);
        // `BUG-P2-01`: `raw_text` must contain only the timestamp-stripped body (retaining ANSI
        // escapes) so downstream ANSI re-parsing never re-injects timestamps into `plain_text`.
        assert_eq!(
            line.raw_or_plain(),
            "\x1b[31m{\"level\":\"error\",\"msg\":\"db timeout\"}\x1b[0m"
        );
        assert!(!line.raw_or_plain().contains("2025-05-01T12:00:00.123456Z"));

        let warn = parse_log_line(2, "api-0", "app", 0, "WARN cache miss on key=foo", false);
        assert!(!warn.is_json);
        assert_eq!(warn.severity, LogSeverity::Warn);
        assert!(warn.raw_text.is_none());
        assert_eq!(warn.raw_or_plain(), "WARN cache miss on key=foo");
    }

    #[tokio::test]
    async fn resolve_workload_selector_supports_cronjob_template_labels_and_owned_jobs_fallback() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let discovery = DiscoveryCache::new();
        discovery.refresh(&client).await.unwrap();

        // Case 1: CronJob with spec.jobTemplate.spec.template.metadata.labels.
        server.upsert_object(
            "/apis/batch/v1/cronjobs",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {
                    "name": "nightly-report",
                    "namespace": "default",
                    "uid": "uid-cj-labeled"
                },
                "spec": {
                    "schedule": "0 3 * * *",
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "metadata": {
                                    "labels": {
                                        "app": "nightly-report",
                                        "tier": "batch"
                                    }
                                },
                                "spec": {
                                    "containers": [{ "name": "worker", "image": "busybox" }]
                                }
                            }
                        }
                    }
                }
            }),
        );

        let sel =
            resolve_workload_selector(&client, &discovery, "default", "CronJob", "nightly-report")
                .await
                .unwrap();
        assert_eq!(sel, "app=nightly-report,tier=batch");

        // Case 2: CronJob without template labels falls back to Jobs owned by the CronJob.
        server.upsert_object(
            "/apis/batch/v1/cronjobs",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {
                    "name": "unlabeled-cleanup",
                    "namespace": "default",
                    "uid": "uid-cj-unlabeled"
                },
                "spec": {
                    "schedule": "*/5 * * * *",
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [{ "name": "cleanup", "image": "busybox" }]
                                }
                            }
                        }
                    }
                }
            }),
        );
        server.upsert_object(
            "/apis/batch/v1/jobs",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": "unlabeled-cleanup-28501",
                    "namespace": "default",
                    "creationTimestamp": "2026-04-10T01:00:00Z",
                    "ownerReferences": [{
                        "apiVersion": "batch/v1",
                        "kind": "CronJob",
                        "name": "unlabeled-cleanup",
                        "uid": "uid-cj-unlabeled"
                    }]
                },
                "spec": {
                    "selector": { "matchLabels": { "job-name": "unlabeled-cleanup-28501" } }
                }
            }),
        );
        server.upsert_object(
            "/apis/batch/v1/jobs",
            serde_json::json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": "unlabeled-cleanup-28502",
                    "namespace": "default",
                    "creationTimestamp": "2026-04-10T02:00:00Z",
                    "ownerReferences": [{
                        "apiVersion": "batch/v1",
                        "kind": "CronJob",
                        "name": "unlabeled-cleanup",
                        "uid": "uid-cj-unlabeled"
                    }]
                },
                "spec": {
                    "selector": { "matchLabels": { "job-name": "unlabeled-cleanup-28502" } }
                }
            }),
        );

        let fallback_sel = resolve_workload_selector(
            &client,
            &discovery,
            "default",
            "cronjobs",
            "unlabeled-cleanup",
        )
        .await
        .unwrap();
        assert_eq!(
            fallback_sel,
            "job-name in (unlabeled-cleanup-28502,unlabeled-cleanup-28501)"
        );

        server.shutdown();
    }

    #[test]
    fn strip_ansi_escapes_handles_multibyte_utf8_after_esc_without_panic() {
        // DR-05: ESC followed by 2-byte, 3-byte, and 4-byte UTF-8 characters must never land
        // mid-codepoint and panic on slice indexing.
        assert_eq!(strip_ansi_escapes("\x1bé"), "é");
        assert_eq!(strip_ansi_escapes("hello \x1bé world"), "hello é world");
        assert_eq!(
            strip_ansi_escapes("\x1b🚀日本語\x1b[31mred\x1b[0m\x1b§end"),
            "🚀日本語red§end"
        );
        // Trailing bare ESC and valid 2-byte ASCII ESC sequences still strip cleanly.
        assert_eq!(strip_ansi_escapes("prefix\x1b"), "prefix");
        assert_eq!(strip_ansi_escapes("\x1bMline"), "line");

        let parsed = parse_log_line(3, "api-0", "app", 0, "before \x1bé after", false);
        assert_eq!(parsed.plain_text, "before é after");
    }

    #[test]
    fn deduplicates_primary_and_additional_namespaces() {
        use clustivo_types::{ClusterId, LogStreamId};
        let mut spec = LogStreamSpec {
            stream_id: LogStreamId::new("test-multi-ns"),
            cluster_id: ClusterId::from("local"),
            namespace: "prod".to_owned(),
            target: LogTarget::LabelSelector("app=api".to_owned()),
            follow: false,
            previous: false,
            timestamps: false,
            tail_lines: None,
            since_seconds: None,
            max_concurrent_streams: 10,
            include_init_containers: false,
            watch_rollout: false,
            additional_namespaces: vec![
                "staging".to_owned(),
                "prod".to_owned(),
                " ".to_owned(),
                "staging".to_owned(),
                "dev".to_owned(),
            ],
            additional_cluster_ids: Vec::new(),
        };
        assert_eq!(
            deduplicated_log_namespaces(&spec),
            vec!["prod", "staging", "dev"]
        );
        spec.additional_namespaces.clear();
        assert_eq!(deduplicated_log_namespaces(&spec), vec!["prod"]);
    }

    #[test]
    fn parse_log_line_with_fields_extracts_trace_span_req_and_duration_in_one_pass() {
        let raw = r#"2026-12-25T10:00:00Z {"level":"error","msg":"boom","trace_id":"t-123","spanId":"s-456","request_id":"r-789","duration_ms":42.5}"#;
        let (line, fields) = parse_log_line_with_fields(1, "api-0", "api", 2, raw, true);
        assert!(line.is_json);
        assert_eq!(line.severity, LogSeverity::Error);
        assert_eq!(fields.trace_id.as_deref(), Some("t-123"));
        assert_eq!(fields.span_id.as_deref(), Some("s-456"));
        assert_eq!(fields.req_id.as_deref(), Some("r-789"));
        assert_eq!(fields.duration_ms.as_deref(), Some("42.5"));

        let (plain_line, plain_fields) =
            parse_log_line_with_fields(2, "api-0", "api", 2, "plain text log", false);
        assert!(!plain_line.is_json);
        assert_eq!(plain_fields, StructuredLogFields::default());
    }
}

//! Pod `exec` / `attach` WebSocket stream wrapper (bidirectional stdin/stdout/stderr +
//! terminal resize channel) and ephemeral/node debug pod helpers.

use std::time::Duration;

use clustivo_types::{AppError, ErrorKind, TerminalSize};
use futures_util::SinkExt;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{
    Api, AttachParams, AttachedProcess, DeleteParams, Patch, PatchParams, PostParams,
    TerminalSize as KubeTerminalSize,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, SimplexStream, WriteHalf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::map_kube_error;

/// Label applied to all Clustivo-spawned ephemeral node debug pods so they are easily identified
/// and cleaned up on session close.
pub const DEBUG_POD_MANAGED_LABEL_KEY: &str = "app.kubernetes.io/managed-by";
pub const DEBUG_POD_MANAGED_LABEL_VALUE: &str = "clustivo";

/// Active bidirectional Pod `exec` or `attach` WebSocket session backed by [`AttachedProcess`].
///
/// Dropping a [`PodExecSession`] without calling [`Self::join`] or [`Self::into_io_parts`]
/// automatically aborts the underlying WebSocket pump and TTY resize forwarding task.
pub struct PodExecSession {
    attached: Option<AttachedProcess>,
    resize_tx: Option<mpsc::Sender<TerminalSize>>,
    resize_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for PodExecSession {
    fn drop(&mut self) {
        if let Some(attached) = self.attached.take() {
            attached.abort();
        }
        if let Some(task) = self.resize_task.take() {
            task.abort();
        }
    }
}

impl std::fmt::Debug for PodExecSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PodExecSession")
            .field("active", &self.attached.is_some())
            .field("has_resize", &self.resize_tx.is_some())
            .finish()
    }
}

impl PodExecSession {
    fn from_attached(mut attached: AttachedProcess) -> Self {
        let (resize_tx, resize_task) = if let Some(mut kube_tx) = attached.terminal_size() {
            let (tx, mut rx) = mpsc::channel::<TerminalSize>(16);
            let task = tokio::spawn(async move {
                while let Some(size) = rx.recv().await {
                    let kube_size = KubeTerminalSize {
                        width: size.cols,
                        height: size.rows,
                    };
                    if kube_tx.send(kube_size).await.is_err() {
                        break;
                    }
                }
            });
            (Some(tx), Some(task))
        } else {
            (None, None)
        };

        Self {
            attached: Some(attached),
            resize_tx,
            resize_task,
        }
    }

    /// Takes the async `stdin` writer for sending bytes into the remote container.
    pub fn take_stdin(&mut self) -> Option<WriteHalf<SimplexStream>> {
        self.attached.as_mut().and_then(AttachedProcess::stdin)
    }

    /// Takes the async `stdout` reader for streaming container stdout bytes.
    pub fn take_stdout(&mut self) -> Option<ReadHalf<SimplexStream>> {
        self.attached.as_mut().and_then(AttachedProcess::stdout)
    }

    /// Takes the async `stderr` reader (available when `tty = false`).
    pub fn take_stderr(&mut self) -> Option<ReadHalf<SimplexStream>> {
        self.attached.as_mut().and_then(AttachedProcess::stderr)
    }

    /// Returns a cloneable Tokio [`mpsc::Sender<TerminalSize>`] for forwarding TTY resize events.
    #[must_use]
    pub fn resize_sender(&self) -> Option<mpsc::Sender<TerminalSize>> {
        self.resize_tx.clone()
    }

    /// Convenience helper sending a single TTY resize event over the WebSocket resize channel.
    pub async fn resize(&self, size: TerminalSize) -> Result<(), AppError> {
        let Some(tx) = &self.resize_tx else {
            return Err(AppError::validation(
                "terminal resize is only available for TTY exec/attach sessions",
            ));
        };
        tx.send(size)
            .await
            .map_err(|_| AppError::internal("terminal resize channel closed"))
    }

    /// Aborts the underlying WebSocket pump immediately.
    pub fn abort(&self) {
        if let Some(attached) = &self.attached {
            attached.abort();
        }
        if let Some(task) = &self.resize_task {
            task.abort();
        }
    }

    /// Waits cleanly for the remote process to terminate and returns its status message (if any).
    pub async fn join(mut self) -> Result<Option<String>, AppError> {
        let Some(mut attached) = self.attached.take() else {
            return Ok(None);
        };
        let status_fut = attached.take_status();
        drop(self.resize_tx.take());
        if let Some(task) = self.resize_task.take() {
            task.abort();
        }
        attached
            .join()
            .await
            .map_err(|err| AppError::internal(format!("remote exec session error: {err}")))?;
        let status_msg = match status_fut {
            Some(fut) => fut.await.map(|s| {
                s.message
                    .or(s.status)
                    .unwrap_or_else(|| "Success".to_owned())
            }),
            None => None,
        };
        Ok(status_msg)
    }

    /// Splits into concrete `AsyncWrite` stdin, `AsyncRead` stdout, optional `AsyncRead` stderr,
    /// optional resize sender, and an RAII [`PodExecCleanupGuard`] so Layer 2 (`clustivo-core`)
    /// can bridge into `clustivo-terminal` without leaking the WebSocket pump or resize task.
    pub fn into_io_parts(mut self) -> PodExecIoParts {
        let mut attached = self.attached.take();
        let stdin = attached
            .as_mut()
            .and_then(AttachedProcess::stdin)
            .map(|w| Box::new(w) as Box<dyn AsyncWrite + Unpin + Send>);
        let stdout = attached
            .as_mut()
            .and_then(AttachedProcess::stdout)
            .map(|r| Box::new(r) as Box<dyn AsyncRead + Unpin + Send>);
        let stderr = attached
            .as_mut()
            .and_then(AttachedProcess::stderr)
            .map(|r| Box::new(r) as Box<dyn AsyncRead + Unpin + Send>);
        let resize = self.resize_tx.take();
        let resize_task = self.resize_task.take();
        PodExecIoParts {
            stdin,
            stdout,
            stderr,
            resize,
            cleanup: PodExecCleanupGuard {
                attached,
                resize_task,
            },
        }
    }
}

/// RAII cleanup guard returned inside [`PodExecIoParts`]. Dropping this guard aborts both the
/// underlying Kubernetes [`AttachedProcess`] WebSocket pump and the TTY resize forwarder task.
pub struct PodExecCleanupGuard {
    attached: Option<AttachedProcess>,
    resize_task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for PodExecCleanupGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PodExecCleanupGuard")
            .field("active", &self.attached.is_some())
            .field("has_resize_task", &self.resize_task.is_some())
            .finish()
    }
}

impl PodExecCleanupGuard {
    /// Explicitly aborts the underlying WebSocket pump and resize forwarding task.
    pub fn abort(&mut self) {
        if let Some(attached) = self.attached.take() {
            attached.abort();
        }
        if let Some(task) = self.resize_task.take() {
            task.abort();
        }
    }

    /// Returns `true` if either the attached process handle or resize task has not been aborted yet.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.attached.is_some() || self.resize_task.is_some()
    }
}

impl Drop for PodExecCleanupGuard {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Concrete IO halves split out of a [`PodExecSession`] for bridging into `clustivo-terminal`.
pub struct PodExecIoParts {
    pub stdin: Option<Box<dyn AsyncWrite + Unpin + Send>>,
    pub stdout: Option<Box<dyn AsyncRead + Unpin + Send>>,
    pub stderr: Option<Box<dyn AsyncRead + Unpin + Send>>,
    pub resize: Option<mpsc::Sender<TerminalSize>>,
    pub cleanup: PodExecCleanupGuard,
}

/// Parameters for opening an interactive or non-interactive Pod `exec` session.
#[derive(Clone, Debug)]
pub struct PodExecOptions {
    pub namespace: String,
    pub pod: String,
    pub container: Option<String>,
    pub command: Vec<String>,
    pub tty: bool,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
}

impl PodExecOptions {
    #[must_use]
    pub fn interactive_shell(
        namespace: impl Into<String>,
        pod: impl Into<String>,
        container: Option<String>,
        command: Vec<String>,
    ) -> Self {
        let cmd = if command.is_empty() {
            vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "command -v bash >/dev/null 2>&1 && exec bash || (command -v ash >/dev/null 2>&1 && exec ash) || exec sh".to_owned(),
            ]
        } else {
            command
        };
        Self {
            namespace: namespace.into(),
            pod: pod.into(),
            container,
            command: cmd,
            tty: true,
            stdin: true,
            stdout: true,
            // Kubernetes forbids stderr=true when tty=true.
            stderr: false,
        }
    }
}

/// Enriches exec/attach errors with actionable guidance:
/// - `container not found`: best-effort single `GET` listing available containers (or deleted pod).
/// - distroless / missing shell (`executable file not found`, `OCI runtime exec failed`):
///   suggests launching an ephemeral debug container.
async fn enrich_container_not_found_error(
    pods: &Api<Pod>,
    namespace: &str,
    pod_name: &str,
    mut err: AppError,
) -> AppError {
    let lower_msg = err.message.to_ascii_lowercase();
    let lower_detail = err
        .detail
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if (lower_msg.contains("executable file not found")
        || lower_detail.contains("executable file not found")
        || lower_msg.contains("oci runtime exec failed")
        || lower_detail.contains("oci runtime exec failed"))
        && !lower_detail.contains("ephemeral debug container")
    {
        let hint = format!(
            "The container image may be distroless or missing a shell. Try an ephemeral debug container: kubectl debug -it {pod_name} -n {namespace} --image=busybox"
        );
        let detail = match err.detail.take() {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}\n{hint}"),
            _ => hint,
        };
        return err.with_detail(detail);
    }
    if err.kind != ErrorKind::NotFound || !crate::error::is_container_not_found_message(&lower_msg)
    {
        return err;
    }
    let hint = match pods.get(pod_name).await {
        Ok(pod) => {
            let phase = pod
                .status
                .as_ref()
                .and_then(|s| s.phase.as_deref())
                .unwrap_or("");
            let mut names = Vec::new();
            if let Some(spec) = pod.spec {
                names.extend(spec.containers.into_iter().map(|c| c.name));
                if let Some(inits) = spec.init_containers {
                    names.extend(inits.into_iter().map(|c| c.name));
                }
                if let Some(ephem) = spec.ephemeral_containers {
                    names.extend(ephem.into_iter().map(|c| c.name));
                }
            }
            let status_note = pod
                .status
                .as_ref()
                .and_then(|st| st.container_statuses.as_ref())
                .and_then(|cs| {
                    cs.iter().find_map(|c| {
                        let cname_lower = c.name.to_ascii_lowercase();
                        let c_quoted = format!("\"{cname_lower}\"");
                        let c_unquoted = format!("container {cname_lower}");
                        let matched_unquoted =
                            lower_msg.match_indices(&c_unquoted).any(|(idx, _)| {
                                let after = lower_msg.as_bytes().get(idx + c_unquoted.len());
                                matches!(
                                    after,
                                    None | Some(b' ' | b':' | b',' | b')' | b']' | b'\'' | b'"')
                                )
                            });
                        if !lower_msg.contains(&c_quoted) && !matched_unquoted {
                            return None;
                        }
                        let state = c.state.as_ref()?;
                        if let Some(term) = &state.terminated {
                            let reason = term.reason.as_deref().unwrap_or("Terminated");
                            return Some(format!(
                                "Container `{}` is no longer running ({reason}, exit code {}).",
                                c.name, term.exit_code
                            ));
                        }
                        if let Some(wait) = &state.waiting {
                            let reason = wait.reason.as_deref().unwrap_or("Waiting");
                            return Some(format!(
                                "Container `{}` is not running yet ({reason}).",
                                c.name
                            ));
                        }
                        None
                    })
                })
                .or_else(|| {
                    matches!(phase, "Succeeded" | "Failed" | "Pending").then(|| {
                        format!("Pod {namespace}/{pod_name} is in phase `{phase}` (exec requires a running container).")
                    })
                });
            match (status_note, names.is_empty()) {
                (Some(note), false) => Some(format!(
                    "{note}\nAvailable containers: {}",
                    names.join(", ")
                )),
                (Some(note), true) => Some(note),
                (None, false) => Some(format!("Available containers: {}", names.join(", "))),
                (None, true) => None,
            }
        }
        Err(kube::Error::Api(status)) if status.code == 404 => Some(format!(
            "Pod {namespace}/{pod_name} no longer exists (it may have been restarted or evicted)."
        )),
        Err(_) => None,
    };
    if let Some(hint) = hint {
        let detail = match err.detail.take() {
            Some(existing) if !existing.trim().is_empty() => format!("{existing}\n{hint}"),
            _ => hint,
        };
        err = err.with_detail(detail);
    }
    err
}

/// Opens a Kubernetes WebSocket `exec` session against a container inside a Pod.
pub async fn exec_pod(
    client: &Client,
    options: &PodExecOptions,
) -> Result<PodExecSession, AppError> {
    if options.command.is_empty() {
        return Err(AppError::validation(
            "exec command must contain at least one argument",
        ));
    }
    let pods: Api<Pod> = Api::namespaced(client.clone(), &options.namespace);
    let ap = AttachParams {
        container: options.container.clone().filter(|c| !c.is_empty()),
        stdin: options.stdin,
        stdout: options.stdout,
        stderr: if options.tty { false } else { options.stderr },
        tty: options.tty,
        ..AttachParams::default()
    };

    let attached = match pods.exec(&options.pod, options.command.clone(), &ap).await {
        Ok(a) => a,
        Err(err) => {
            let mapped =
                map_kube_error(&format!("exec {}/{}", options.namespace, options.pod), &err);
            return Err(enrich_container_not_found_error(
                &pods,
                &options.namespace,
                &options.pod,
                mapped,
            )
            .await);
        }
    };
    Ok(PodExecSession::from_attached(attached))
}

/// Attaches to an already-running container inside a Pod via WebSocket `/attach`.
pub async fn attach_pod(
    client: &Client,
    namespace: &str,
    pod: &str,
    container: Option<&str>,
    tty: bool,
) -> Result<PodExecSession, AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let ap = AttachParams {
        container: container.filter(|c| !c.is_empty()).map(str::to_owned),
        stdin: true,
        stdout: true,
        stderr: !tty,
        tty,
        ..AttachParams::default()
    };
    let attached = match pods.attach(pod, &ap).await {
        Ok(a) => a,
        Err(err) => {
            let mapped = map_kube_error(&format!("attach {namespace}/{pod}"), &err);
            return Err(enrich_container_not_found_error(&pods, namespace, pod, mapped).await);
        }
    };
    Ok(PodExecSession::from_attached(attached))
}

/// Specification for creating a Clustivo privileged Node Debug Pod (`hostPID`, `hostNetwork`,
/// host root filesystem mounted at `/host`).
#[derive(Clone, Debug)]
pub struct NodeDebugPodSpec {
    pub namespace: String,
    pub node_name: String,
    pub pod_name: String,
    pub image: String,
}

impl NodeDebugPodSpec {
    #[must_use]
    pub fn for_node(node_name: impl Into<String>, image: impl Into<String>) -> Self {
        Self::for_node_in_namespace(node_name, image, None)
    }

    /// Creates a [`NodeDebugPodSpec`] with an optional namespace override (defaults to `"kube-system"`).
    #[must_use]
    pub fn for_node_in_namespace(
        node_name: impl Into<String>,
        image: impl Into<String>,
        namespace: Option<String>,
    ) -> Self {
        let node = node_name.into();
        let slug: String = node
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .take(32)
            .collect();
        let suffix = crate::codec::now_epoch_ms().unsigned_abs() % 100_000;
        let ns = namespace
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "kube-system".to_owned());
        Self {
            namespace: ns,
            node_name: node,
            pod_name: format!("clustivo-node-debug-{slug}-{suffix}"),
            image: image.into(),
        }
    }

    /// Overrides the target namespace for this node debug pod when non-empty.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        let ns = namespace.into();
        let trimmed = ns.trim();
        if !trimmed.is_empty() {
            self.namespace = trimmed.to_owned();
        }
        self
    }

    /// Builds the Kubernetes `Pod` JSON manifest for this node debug pod.
    #[must_use]
    pub fn to_pod_json(&self) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": self.pod_name,
                "namespace": self.namespace,
                "labels": {
                    DEBUG_POD_MANAGED_LABEL_KEY: DEBUG_POD_MANAGED_LABEL_VALUE,
                    "clustivo.io/debug-node": self.node_name,
                }
            },
            "spec": {
                "nodeName": self.node_name,
                "hostPID": true,
                "hostNetwork": true,
                "hostIPC": true,
                "restartPolicy": "Never",
                "tolerations": [{ "operator": "Exists" }],
                "containers": [{
                    "name": "debugger",
                    "image": self.image,
                    "command": ["sh", "-c", "sleep 3600"],
                    "stdin": true,
                    "tty": true,
                    "securityContext": { "privileged": true },
                    "volumeMounts": [{
                        "name": "host-root",
                        "mountPath": "/host"
                    }]
                }],
                "volumes": [{
                    "name": "host-root",
                    "hostPath": { "path": "/" }
                }]
            }
        })
    }
}

/// Creates an ephemeral Node Debug Pod on `spec.node_name` and returns its `(namespace, pod_name)`.
pub async fn create_node_debug_pod(
    client: &Client,
    spec: &NodeDebugPodSpec,
) -> Result<(String, String), AppError> {
    let pod: Pod = serde_json::from_value(spec.to_pod_json())?;
    let pods: Api<Pod> = Api::namespaced(client.clone(), &spec.namespace);
    let created = pods
        .create(&PostParams::default(), &pod)
        .await
        .map_err(|err| {
            map_kube_error(
                &format!("create node debug pod for node/{}", spec.node_name),
                &err,
            )
        })?;
    let name = created
        .metadata
        .name
        .unwrap_or_else(|| spec.pod_name.clone());
    Ok((spec.namespace.clone(), name))
}

/// Container waiting reasons that represent immediate startup failures for a newly spawned Pod.
const POD_FAIL_FAST_WAITING_REASONS: &[&str] = &[
    "ImagePullBackOff",
    "ErrImagePull",
    "InvalidImageName",
    "CrashLoopBackOff",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

fn detect_pod_fail_fast_reason(pod: &Pod) -> Option<String> {
    let status = pod.status.as_ref()?;
    if let Some(phase) = status.phase.as_deref()
        && matches!(phase, "Failed" | "Succeeded")
    {
        let reason = status.reason.as_deref().unwrap_or(phase);
        let msg = status.message.as_deref().unwrap_or_default();
        return Some(if msg.is_empty() {
            format!("pod entered terminal phase `{phase}` ({reason})")
        } else {
            format!("pod entered terminal phase `{phase}` ({reason}): {msg}")
        });
    }

    let check_statuses = |list: Option<&Vec<k8s_openapi::api::core::v1::ContainerStatus>>| {
        let list = list?;
        for cs in list {
            if let Some(waiting) = cs.state.as_ref().and_then(|s| s.waiting.as_ref())
                && let Some(reason) = waiting.reason.as_deref()
                && POD_FAIL_FAST_WAITING_REASONS.contains(&reason)
            {
                let detail = waiting.message.as_deref().unwrap_or_default();
                return Some(if detail.is_empty() {
                    format!("container `{}` failed to start: {reason}", cs.name)
                } else {
                    format!(
                        "container `{}` failed to start ({reason}): {detail}",
                        cs.name
                    )
                });
            }
        }
        None
    };

    check_statuses(status.init_container_statuses.as_ref())
        .or_else(|| check_statuses(status.container_statuses.as_ref()))
}

/// Waits with bounded polling and cooperative cancellation until `namespace/pod_name` reaches
/// `status.phase == "Running"` (`F-08.4`).
///
/// Fails fast on `ImagePullBackOff`, `ErrImagePull`, `CrashLoopBackOff`, or terminal pod phases
/// (`Failed`/`Succeeded`), and respects `cancel` and `timeout`.
pub async fn wait_for_pod_running(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    cancel: CancellationToken,
    timeout: Duration,
) -> Result<(), AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let deadline = tokio::time::Instant::now() + timeout;
    let poll_interval = Duration::from_millis(200);

    loop {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }

        let pod_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(AppError::cancelled()),
            res = pods.get(pod_name) => res,
        };

        match pod_res {
            Ok(pod) => {
                if let Some(failure) = detect_pod_fail_fast_reason(&pod) {
                    return Err(AppError::new(
                        ErrorKind::Internal,
                        format!("pod `{namespace}/{pod_name}` failed to become Running: {failure}"),
                    ));
                }
                let phase = pod
                    .status
                    .as_ref()
                    .and_then(|s| s.phase.as_deref())
                    .unwrap_or("Pending");
                if phase == "Running" {
                    return Ok(());
                }
            }
            Err(kube::Error::Api(status)) if status.code == 404 => {
                // Pod may still be propagating right after create; continue until timeout.
            }
            Err(err) => {
                return Err(map_kube_error(
                    &format!("wait for pod {namespace}/{pod_name} running"),
                    &err,
                ));
            }
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(AppError::new(
                ErrorKind::Network,
                format!(
                    "timed out after {}s waiting for pod `{namespace}/{pod_name}` to reach Running phase",
                    timeout.as_secs()
                ),
            ));
        }

        let sleep_dur = poll_interval.min(deadline.saturating_duration_since(now));
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(AppError::cancelled()),
            () = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

/// Deletes a previously created Node Debug Pod cleanly on tab/session close.
pub async fn delete_node_debug_pod(
    client: &Client,
    namespace: &str,
    pod_name: &str,
) -> Result<(), AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    match pods
        .delete(pod_name, &DeleteParams::foreground().grace_period(0))
        .await
    {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
        Err(err) => Err(map_kube_error(
            &format!("delete node debug pod {namespace}/{pod_name}"),
            &err,
        )),
    }
}

/// Attaches an ephemeral debug container (`kubectl debug`) to a running Pod via the
/// `ephemeralcontainers` subresource (ideal for distroless containers).
pub async fn attach_ephemeral_container(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    debug_container_name: &str,
    image: &str,
    target_container: Option<&str>,
    command: &[String],
) -> Result<String, AppError> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let cmd_vec: Vec<String> = if command.is_empty() {
        vec!["sh".to_owned()]
    } else {
        command.to_vec()
    };
    let mut container_obj = serde_json::json!({
        "name": debug_container_name,
        "image": image,
        "command": cmd_vec,
        "stdin": true,
        "tty": true
    });
    if let Some(target) = target_container
        && !target.is_empty()
        && let Some(map) = container_obj.as_object_mut()
    {
        map.insert(
            "targetContainerName".to_owned(),
            serde_json::Value::String(target.to_owned()),
        );
    }

    let patch = serde_json::json!({
        "spec": {
            "ephemeralContainers": [container_obj]
        }
    });
    pods.patch_ephemeral_containers(pod_name, &PatchParams::default(), &Patch::Strategic(&patch))
        .await
        .map_err(|err| {
            map_kube_error(
                &format!("attach ephemeral container to {namespace}/{pod_name}"),
                &err,
            )
        })?;
    Ok(debug_container_name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_debug_pod_manifest_sets_host_mounts_and_managed_label() {
        let spec = NodeDebugPodSpec::for_node("worker-node-1", "busybox:1.36");
        let json = spec.to_pod_json();
        assert_eq!(json["spec"]["nodeName"], "worker-node-1");
        assert_eq!(json["spec"]["hostPID"], true);
        assert_eq!(json["spec"]["hostNetwork"], true);
        assert_eq!(
            json["metadata"]["labels"][DEBUG_POD_MANAGED_LABEL_KEY],
            DEBUG_POD_MANAGED_LABEL_VALUE
        );
    }

    #[tokio::test]
    async fn enrich_container_not_found_error_lists_available_containers_and_handles_deleted_pod() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                drop(stream.read(&mut buf).await);
                let req = String::from_utf8_lossy(&buf);
                let (status, body) = if req.contains("/pods/alive-pod") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"alive-pod","namespace":"dev"},"spec":{"containers":[{"name":"worker","image":"app:1"}],"initContainers":[{"name":"init-cfg","image":"busybox"}]}}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#,
                    )
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
                drop(stream.flush().await);
            }
        });

        let client =
            Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap())).unwrap();
        let pods: Api<Pod> = Api::namespaced(client, "dev");

        let base = AppError::new(
            ErrorKind::NotFound,
            r#"exec dev/alive-pod: container not found ("wrong") (500)"#,
        )
        .with_detail(r#"container not found ("wrong")"#);
        let enriched = enrich_container_not_found_error(&pods, "dev", "alive-pod", base).await;
        assert_eq!(enriched.kind, ErrorKind::NotFound);
        let detail = enriched.detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("Available containers: worker, init-cfg"),
            "expected available containers hint, got: {detail}"
        );

        let gone = AppError::new(
            ErrorKind::NotFound,
            r#"exec dev/gone-pod: container not found ("worker") (500)"#,
        );
        let enriched_gone = enrich_container_not_found_error(&pods, "dev", "gone-pod", gone).await;
        assert!(
            enriched_gone
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("no longer exists")),
            "expected deleted-pod hint, got: {:?}",
            enriched_gone.detail
        );

        let invalid = AppError::new(
            ErrorKind::NotFound,
            "exec dev/alive-pod: container bogus is not valid for pod alive-pod (400)",
        );
        let enriched_invalid =
            enrich_container_not_found_error(&pods, "dev", "alive-pod", invalid).await;
        assert!(
            enriched_invalid
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("Available containers:")),
            "expected available containers hint for 'is not valid for pod', got: {:?}",
            enriched_invalid.detail
        );

        let distroless = AppError::new(
            ErrorKind::Internal,
            "exec dev/alive-pod: OCI runtime exec failed: executable file not found in $PATH",
        );
        let enriched_distroless =
            enrich_container_not_found_error(&pods, "dev", "alive-pod", distroless).await;
        assert!(
            enriched_distroless.detail.as_deref().is_some_and(|d| d
                .contains("ephemeral debug container")
                && d.contains("kubectl debug")),
            "expected distroless debug hint, got: {:?}",
            enriched_distroless.detail
        );
        srv.abort();
    }
}

//! Live Upgrades, P1, and Local Kubeconfig Security handlers (`UPG-1`, `UPG-3`, `P1-3`, `SEC-KC`)
//! for [`RealCoreBackend`].
//!
//! - `UPG-1`: Helm live drift detection (`CheckHelmLiveDrift`) with bounded concurrent live
//!   object fetches, Secret key-only diffing, and defense-in-depth `SafetyGuard::redact_text_secrets`
//!   over rendered/live YAML and summaries.
//! - `UPG-3`: AI Read-Only loopback proxy audit snapshot (`GetAiRoProxyAudit`).
//! - `P1-3`: Loopback HTTP/TLS diagnostic bench (`RunHttpDiagnosticBench`), restricting methods to
//!   `GET`/`HEAD`/`OPTIONS` whenever the target port-forward's cluster is effectively Read-Only
//!   (including forced Read-Only RBAC impersonation).
//! - `SEC-KC`: Read-only local kubeconfig permission inspection (`CheckKubeconfigPermissions`),
//!   never modifying or `chmod`-ing files.

use std::path::PathBuf;
use std::sync::Arc;

use clustivo_helm::{compute_helm_live_drift, extract_helm_manifest_objects};
use clustivo_k8s::run_http_diagnostic_bench;
use clustivo_platform::{
    discover_kubeconfig_permission_paths, inspect_kubeconfig_permissions, resolve_os_home_dir,
};
use clustivo_types::{
    AppError, ClusterId, CoreCommand, CoreEvent, ErrorKind, HttpBenchmarkSpec, ObjectKey,
    ResourceCategory, ResourceKindRef, ResourceUid,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::real::RealCoreBackend;
use crate::real_helpers::{current_epoch_ms, load_helm_releases_for_cluster};
use crate::safety::SafetyGuard;

const MAX_HELM_LIVE_DRIFT_FETCHES: usize = 128;
const HELM_LIVE_DRIFT_CONCURRENCY: usize = 8;

impl RealCoreBackend {
    /// Dispatches Wave 3 P1 / Upgrade / `SEC-KC` `CoreCommand` variants.
    #[inline(never)]
    pub(crate) fn execute_p1_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            CoreCommand::CheckHelmLiveDrift {
                cluster_id,
                namespace,
                release_name,
                revision,
            } => Box::pin(async move {
                self.handle_check_helm_live_drift(
                    cluster_id,
                    namespace,
                    release_name,
                    revision,
                    &events,
                    &cancel,
                )
                .await
            }),
            CoreCommand::GetAiRoProxyAudit => {
                Box::pin(async move { self.handle_get_ai_ro_proxy_audit(&events).await })
            }
            CoreCommand::RunHttpDiagnosticBench(spec) => Box::pin(async move {
                self.handle_run_http_diagnostic_bench(spec, cancel, &events)
                    .await
            }),
            CoreCommand::CheckKubeconfigPermissions => {
                Box::pin(async move { self.handle_check_kubeconfig_permissions(&events).await })
            }
            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_p1_command",
                ))
            }),
        }
    }

    async fn handle_check_helm_live_drift(
        &self,
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        revision: u32,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let releases =
            load_helm_releases_for_cluster(&self.pool, &cluster_id, Some(&namespace)).await?;
        let release = releases
            .get(&(namespace.clone(), release_name.clone(), revision))
            .cloned()
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "Helm release `{release_name}` revision {revision} not found in namespace `{namespace}`"
                ))
            })?;

        let session = self.pool.session(&cluster_id)?;
        let discovered = session.discovery.list_kinds();
        let extracted = extract_helm_manifest_objects(&release.manifest_yaml, Some(&namespace));

        let mut fetch_warnings = Vec::new();
        if extracted.objects.len() > MAX_HELM_LIVE_DRIFT_FETCHES {
            fetch_warnings.push(format!(
                "Live drift fetch capped at {MAX_HELM_LIVE_DRIFT_FETCHES} of {} manifest objects.",
                extracted.objects.len()
            ));
        }

        let semaphore = Arc::new(Semaphore::new(HELM_LIVE_DRIFT_CONCURRENCY));
        let mut join_set = JoinSet::new();

        for obj in extracted
            .objects
            .into_iter()
            .take(MAX_HELM_LIVE_DRIFT_FETCHES)
        {
            if cancel.is_cancelled() {
                break;
            }
            let kind_ref = resolve_manifest_kind_ref(
                &discovered,
                &obj.api_version,
                &obj.kind,
                obj.namespace.is_some(),
            );
            let target_ns = if kind_ref.namespaced {
                obj.namespace.clone().or_else(|| Some(namespace.clone()))
            } else {
                None
            };
            let key = ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: kind_ref,
                namespace: target_ns,
                name: obj.name.clone(),
                uid: ResourceUid::new(""),
            };
            let pool = Arc::clone(&self.pool);
            let sem = Arc::clone(&semaphore);
            let task_cancel = cancel.clone();
            let obj_kind = obj.kind;
            let obj_name = obj.name;

            join_set.spawn(async move {
                let permit = tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => return None,
                    res = sem.acquire_owned() => res.ok()?,
                };
                if task_cancel.is_cancelled() {
                    drop(permit);
                    return None;
                }
                let result = pool.fetch_resource_yaml(&key, true).await;
                drop(permit);
                match result {
                    Ok((_, json)) => Some(Ok(json)),
                    Err(err) if err.kind == ErrorKind::NotFound => None,
                    Err(err) => Some(Err(format!(
                        "Failed fetching live {obj_kind} `{obj_name}`: {}",
                        err.message
                    ))),
                }
            });
        }

        let mut live_objects = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Some(Ok(json))) => live_objects.push(json),
                Ok(Some(Err(warning))) => fetch_warnings.push(warning),
                Ok(None) => {}
                Err(err) => {
                    fetch_warnings.push(format!("Live drift fetch task failed: {err}"));
                }
            }
        }

        if cancel.is_cancelled() {
            return Err(AppError::new(
                ErrorKind::Cancelled,
                "Helm live drift check cancelled",
            ));
        }

        let now_ms = current_epoch_ms();
        let mut report = tokio::task::spawn_blocking(move || {
            compute_helm_live_drift(&release, &live_objects, now_ms)
        })
        .await
        .map_err(|e| AppError::internal(format!("Helm live drift task failed: {e}")))?;

        report.warnings.extend(fetch_warnings);

        // Defense-in-depth: run an extra secret-redaction pass over rendered/live YAML,
        // summaries, and warnings (in addition to `Secret` key-only masking in `clustivo-helm`).
        for entry in &mut report.entries {
            entry.local_yaml = SafetyGuard::redact_text_secrets(&entry.local_yaml);
            if let Some(ref mut live_yaml) = entry.live_yaml {
                *live_yaml = SafetyGuard::redact_text_secrets(live_yaml);
            }
            entry.summary = SafetyGuard::redact_text_secrets(&entry.summary);
        }
        for warning in &mut report.warnings {
            *warning = SafetyGuard::redact_text_secrets(warning);
        }

        drop(
            events
                .send(CoreEvent::HelmLiveDriftReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn handle_get_ai_ro_proxy_audit(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let summary = self.ro_proxy_audit_sink().snapshot();
        drop(events.send(CoreEvent::AiRoProxyAuditUpdated(summary)).await);
        Ok(())
    }

    async fn handle_run_http_diagnostic_bench(
        &self,
        spec: HttpBenchmarkSpec,
        cancel: CancellationToken,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let pf = self
            .active_port_forwards()
            .into_iter()
            .find(|entry| entry.spec.id == spec.port_forward_id)
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "active port-forward `{}` not found",
                    spec.port_forward_id.0
                ))
            })?;

        let cfg = self.config();
        let effective_ro = self.is_effective_read_only_now(&pf.spec.cluster_id, &cfg);
        if effective_ro && !is_safe_read_only_http_method(&spec.method) {
            return Err(AppError::read_only_blocked(format!(
                "HTTP method `{}` is blocked while cluster `{}` is effectively Read-Only; use GET, HEAD, or OPTIONS",
                spec.method.trim(),
                pf.spec.cluster_id.0
            )));
        }

        let local_host = if pf.spec.local_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            pf.spec.local_host.as_str()
        };

        let result =
            run_http_diagnostic_bench(local_host, pf.bound_local_port, &spec, cancel).await?;
        drop(
            events
                .send(CoreEvent::HttpDiagnosticBenchCompleted(Box::new(result)))
                .await,
        );
        Ok(())
    }

    /// Inspects local kubeconfig file permissions (read-only; never modifies files) and emits
    /// [`CoreEvent::KubeconfigPermissionsChecked`].
    pub(crate) async fn handle_check_kubeconfig_permissions(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let extra_paths: Vec<PathBuf> = cfg.kubeconfig_paths.iter().map(PathBuf::from).collect();
        let findings = tokio::task::spawn_blocking(move || {
            let kubeconfig_env = std::env::var("KUBECONFIG").ok();
            let home_dir = resolve_os_home_dir();
            let paths = discover_kubeconfig_permission_paths(
                kubeconfig_env.as_deref(),
                home_dir.as_deref(),
                &extra_paths,
            );
            inspect_kubeconfig_permissions(&paths)
        })
        .await
        .map_err(|e| AppError::internal(format!("kubeconfig permission check failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::KubeconfigPermissionsChecked(findings))
                .await,
        );
        Ok(())
    }
}

/// Returns `true` when `method` is a safe read-only HTTP method allowed under effective RO mode.
fn is_safe_read_only_http_method(method: &str) -> bool {
    let trimmed = method.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("GET")
        || trimmed.eq_ignore_ascii_case("HEAD")
        || trimmed.eq_ignore_ascii_case("OPTIONS")
}

fn resolve_manifest_kind_ref(
    discovered: &[ResourceKindRef],
    api_version: &str,
    kind: &str,
    has_namespace: bool,
) -> ResourceKindRef {
    let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
    if let Some(exact) = discovered
        .iter()
        .find(|k| k.group == group && k.version == version && k.kind.eq_ignore_ascii_case(kind))
    {
        return exact.clone();
    }
    if let Some(same_group) = discovered
        .iter()
        .find(|k| k.group == group && k.kind.eq_ignore_ascii_case(kind))
    {
        let mut fallback = same_group.clone();
        fallback.version = version.to_owned();
        return fallback;
    }
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: guess_plural(kind),
        namespaced: has_namespace,
        short_names: Vec::new(),
        category: ResourceCategory::Custom,
    }
}

fn guess_plural(kind: &str) -> String {
    let lower = kind.to_ascii_lowercase();
    if lower.ends_with('s')
        || lower.ends_with('x')
        || lower.ends_with('z')
        || lower.ends_with("ch")
        || lower.ends_with("sh")
    {
        format!("{lower}es")
    } else if lower.ends_with('y')
        && lower.len() > 1
        && !matches!(
            lower.as_bytes()[lower.len() - 2],
            b'a' | b'e' | b'i' | b'o' | b'u'
        )
    {
        format!("{}ies", &lower[..lower.len() - 1])
    } else {
        format!("{lower}s")
    }
}

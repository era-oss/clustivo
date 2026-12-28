//! v0.2.0 expansion command handlers (`F-21.1`–`F-21.8`, `F-22.1`–`F-22.4`) for
//! [`RealCoreBackend`].

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use clustivo_analysis::{
    LocalPricingConfig, analyze_ai_workloads, analyze_stranded_capacity, analyze_vcluster_lineage,
    build_image_inventory, evaluate_compliance_scorecard, generate_autofix_patch,
    slice_manifests_to_paths,
};
use clustivo_k8s::codec::{base64_encode, json_to_yaml, parse_yaml_documents};
use clustivo_k8s::mutations::download_container_tar_archive_multi;
use clustivo_k8s::{
    create_velero_backup, fetch_ai_workload_resources, load_docker_registry_auth_readonly,
    parse_image_ref, parse_oci_tags_json, patch_flagger_canary, pick_latest_semver_tag,
    tail_container_file_lines, upload_container_file,
};
use clustivo_platform::{
    ViewsFile, is_within_quiet_hours, load_custom_themes, load_views_or_default,
    save_custom_theme_atomic, save_views_atomic, send_desktop_notification,
    write_export_file_atomic, write_sliced_gitops_directory,
};
use clustivo_types::{
    AppConfig, AppError, ClusterId, ComplianceFramework, ContainerTailChunk, CoreCommand,
    CoreEvent, CustomGvkViewConfig, CustomThemeSpec, HealthLevel, LogChunk, LogStreamSpec,
    ObjectKey, ProgressiveDeliveryAction, ResourceKindRef, ResourceRecord, ResourceUid,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::http_local::http_request;
use crate::real::RealCoreBackend;
use crate::real_helpers::{current_epoch_ms, load_helm_releases_for_cluster};
use crate::safety::SafetyGuard;

const MAX_OCI_REPOS_PER_CHECK: usize = 12;
const OCI_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TAIL_LINES: usize = 200;

/// Returns `true` when `host` is safe for outbound HTTPS OCI registry requests (rejects
/// empty hosts, loopback, RFC1918 private ranges, link-local / cloud metadata IPs, and
/// `localhost`).
pub(crate) fn is_safe_public_oci_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Strip optional `[ipv6]:port` bracket wrapper or `host:port` suffix safely.
    let candidate = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, _)) => addr,
            None => return false,
        }
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    let lower = candidate.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
    {
        return false;
    }
    if let Ok(ip) = candidate.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return is_public_ipv4(mapped);
                }
                !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast())
                    && (v6.segments()[0] & 0xfe00) != 0xfc00
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        };
    }
    // Reject unparsed IPv6-like strings (containing `:`) rather than treating them as hostnames.
    !candidate.contains(':')
}

fn is_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    !(v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast())
}

/// Returns current UTC hour (`0..=23`) for quiet-hours evaluation (`F-22.4`).
#[allow(dead_code)]
pub(crate) fn current_utc_hour() -> u8 {
    let secs = (current_epoch_ms() / 1_000).max(0) as u64;
    ((secs / 3_600) % 24) as u8
}

/// Emits a best-effort native OS desktop notification when explicitly enabled in `cfg` and not
/// within configured quiet hours (`F-22.4`).
#[allow(dead_code)]
pub(crate) fn maybe_send_desktop_notification(cfg: &AppConfig, title: &str, body: &str) {
    if !cfg.desktop_notifications.enabled {
        return;
    }
    if is_within_quiet_hours(
        current_utc_hour(),
        cfg.desktop_notifications.quiet_hours_start_utc,
        cfg.desktop_notifications.quiet_hours_end_utc,
    ) {
        return;
    }
    let title = title.to_owned();
    let body = body.to_owned();
    tokio::task::spawn_blocking(move || {
        drop(send_desktop_notification(&title, &body));
    });
}

/// Parses live Kubernetes YAML returned for a thin-projected resource into a structured JSON
/// object suitable for `generate_autofix_patch`, falling back to `_rawYaml` only when parsing fails.
#[must_use]
pub fn autofix_raw_json_from_yaml(target: &ObjectKey, yaml: &str) -> Value {
    if let Ok(mut docs) = parse_yaml_documents(yaml)
        && let Some(mut first) = docs.drain(..).next()
        && let Some(map) = first.as_object_mut()
    {
        map.entry("apiVersion".to_owned())
            .or_insert_with(|| Value::String(target.kind.api_version()));
        map.entry("kind".to_owned())
            .or_insert_with(|| Value::String(target.kind.kind.clone()));
        let meta = map
            .entry("metadata".to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(meta_map) = meta.as_object_mut() {
            meta_map
                .entry("name".to_owned())
                .or_insert_with(|| Value::String(target.name.clone()));
            if let Some(ns) = &target.namespace {
                meta_map
                    .entry("namespace".to_owned())
                    .or_insert_with(|| Value::String(ns.clone()));
            }
        }
        return first;
    }

    serde_json::json!({
        "apiVersion": target.kind.api_version(),
        "kind": target.kind.kind,
        "metadata": {
            "name": target.name,
            "namespace": target.namespace,
        },
        "_rawYaml": yaml,
    })
}

fn push_raw_json_into_snapshot(
    snap: &mut clustivo_types::ClusterSnapshot,
    cluster_id: &ClusterId,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    items: Vec<Value>,
) {
    if items.is_empty() {
        return;
    }
    let kind_ref = ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced: true,
        category: clustivo_types::ResourceCategory::Custom,
        short_names: Vec::new(),
    };
    let canon = kind_ref.canonical_key();
    let bucket = snap.kind_records_mut(canon);
    let existing_uids: BTreeSet<String> = bucket.iter().map(|r| r.key.uid.0.clone()).collect();
    for val in items {
        let meta = val.get("metadata");
        let name = meta
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if name.is_empty() {
            continue;
        }
        let namespace = meta
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let uid = meta
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{kind}:{}:{name}", namespace.as_deref().unwrap_or("")));
        if existing_uids.contains(&uid) {
            continue;
        }
        bucket.push(ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: kind_ref.clone(),
                namespace,
                name,
                uid: ResourceUid::new(uid),
            },
            status_phase: String::new(),
            health: HealthLevel::Unknown,
            summary_json: Some(std::sync::Arc::new(val)),
            ..ResourceRecord::default()
        });
    }
}

impl RealCoreBackend {
    /// Dispatches all v0.2.0 `CoreCommand` variants (`F-21.1`–`F-21.8`, `F-22.1`–`F-22.4`).
    #[inline(never)]
    pub(crate) fn execute_v020_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            CoreCommand::BuildImageInventory {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_build_image_inventory(cluster_id, namespace, false, &events)
                    .await
            }),
            CoreCommand::CheckOutdatedImagesAndCharts {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_build_image_inventory(cluster_id, namespace, true, &events)
                    .await
            }),
            CoreCommand::RunComplianceScorecard {
                cluster_id,
                framework,
                namespace,
            } => Box::pin(async move {
                self.handle_run_compliance_scorecard(cluster_id, framework, namespace, &events)
                    .await
            }),
            CoreCommand::AnalyzeStrandedCapacity {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_analyze_stranded_capacity(cluster_id, namespace, &events)
                    .await
            }),
            cmd_ref @ CoreCommand::VeleroTriggerBackup { .. } => Box::pin(async move {
                if let CoreCommand::VeleroTriggerBackup {
                    ref cluster_id,
                    ref namespace,
                    ref backup_name,
                    ref included_namespaces,
                } = cmd_ref
                {
                    self.handle_velero_trigger_backup(
                        &cmd_ref,
                        cluster_id,
                        namespace,
                        backup_name,
                        included_namespaces,
                        &events,
                    )
                    .await
                } else {
                    Ok(())
                }
            }),
            cmd_ref @ CoreCommand::FlaggerCanaryAction { .. } => Box::pin(async move {
                if let CoreCommand::FlaggerCanaryAction {
                    ref key, action, ..
                } = cmd_ref
                {
                    self.handle_flagger_canary_action(&cmd_ref, key, action, &events)
                        .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::LoadCustomViews => {
                Box::pin(async move { self.handle_load_custom_views(&events).await })
            }
            CoreCommand::SaveCustomViews { views } => {
                Box::pin(async move { self.handle_save_custom_views(views, &events).await })
            }
            CoreCommand::TailContainerFile {
                key,
                container,
                path,
            } => Box::pin(async move {
                self.handle_tail_container_file(key, container, path, &events, cancel)
                    .await
            }),
            CoreCommand::DownloadContainerTarArchive {
                key,
                container,
                paths,
                output_path,
            } => Box::pin(async move {
                self.handle_download_container_tar_archive(
                    key,
                    container,
                    paths,
                    output_path,
                    &events,
                )
                .await
            }),
            cmd_ref @ CoreCommand::UploadContainerFile { .. } => Box::pin(async move {
                if let CoreCommand::UploadContainerFile {
                    ref key,
                    ref container,
                    ref remote_path,
                    ref content_base64,
                } = cmd_ref
                {
                    self.handle_upload_container_file(
                        &cmd_ref,
                        key,
                        container,
                        remote_path,
                        content_base64,
                        &events,
                    )
                    .await
                } else {
                    Ok(())
                }
            }),
            CoreCommand::ExportSlicedGitOpsDirectory {
                cluster_id,
                namespace,
                output_dir,
            } => Box::pin(async move {
                self.handle_export_sliced_gitops_directory(
                    cluster_id, namespace, output_dir, &events,
                )
                .await
            }),
            CoreCommand::ListCustomThemes => {
                Box::pin(async move { self.handle_list_custom_themes(&events).await })
            }
            CoreCommand::SaveCustomTheme(theme) => {
                Box::pin(async move { self.handle_save_custom_theme(*theme, &events).await })
            }
            CoreCommand::InspectAiWorkloads {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_ai_workloads(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::GenerateAutoFixPatch { target, rule_id } => Box::pin(async move {
                self.handle_generate_autofix_patch(target, rule_id, &events)
                    .await
            }),
            CoreCommand::InspectVClusterLineage { host_cluster_id } => Box::pin(async move {
                self.handle_inspect_vcluster_lineage(host_cluster_id, &events)
                    .await
            }),
            CoreCommand::TestDesktopNotification { title, body } => Box::pin(async move {
                self.handle_test_desktop_notification(title, body, &events)
                    .await
            }),
            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_v020_command",
                ))
            }),
        }
    }

    async fn handle_build_image_inventory(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        check_online: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if check_online {
            SafetyGuard::check_network_egress("Online OCI image freshness check", &self.config())?;
        }
        let snapshot = self.snapshot_or_empty(&cluster_id);
        let helm_map = load_helm_releases_for_cluster(&self.pool, &cluster_id, None)
            .await
            .unwrap_or_default();
        let helm_releases: Vec<clustivo_types::HelmReleaseSummary> = {
            let mut latest: std::collections::BTreeMap<
                (String, String),
                clustivo_types::HelmReleaseSummary,
            > = std::collections::BTreeMap::new();
            for ((ns, name, _rev), detail) in helm_map {
                let entry = latest
                    .entry((ns, name))
                    .or_insert_with(|| detail.summary.clone());
                if detail.summary.revision >= entry.revision {
                    *entry = detail.summary;
                }
            }
            latest.into_values().collect()
        };
        let mut report = build_image_inventory(&snapshot, &helm_releases, namespace.as_deref());
        report.cluster_id = cluster_id;

        if check_online {
            report.online_check_performed = true;
            let mut checked_repos = 0usize;
            for row in &mut report.images {
                if checked_repos >= MAX_OCI_REPOS_PER_CHECK {
                    report.notices.push(format!(
                        "Online registry check capped at {MAX_OCI_REPOS_PER_CHECK} images."
                    ));
                    break;
                }
                let parsed = parse_image_ref(&row.image_raw);
                if parsed.registry.is_empty() || parsed.repository.is_empty() {
                    continue;
                }
                let Some(current_tag) = parsed.tag.as_deref() else {
                    continue;
                };
                if !is_safe_public_oci_host(&parsed.registry) {
                    report.notices.push(format!(
                        "Skipped non-public registry host `{}` for `{}`.",
                        parsed.registry, row.image_raw
                    ));
                    continue;
                }
                checked_repos += 1;
                let url = format!(
                    "https://{}/v2/{}/tags/list?n=100",
                    parsed.registry, parsed.repository
                );
                let mut auth_header: Option<String> = None;
                if let Some(auth) = load_docker_registry_auth_readonly(&parsed.registry) {
                    if let Some(token) = auth.identity_token.filter(|t| !t.trim().is_empty()) {
                        auth_header = Some(format!("Bearer {token}"));
                    } else if !auth.username.is_empty() || !auth.password.is_empty() {
                        let creds = format!("{}:{}", auth.username, auth.password);
                        auth_header = Some(format!("Basic {}", base64_encode(creds.as_bytes())));
                    }
                }
                let headers_owned: Vec<(&str, &str)> = match auth_header.as_deref() {
                    Some(v) => vec![("Authorization", v)],
                    None => Vec::new(),
                };
                match http_request("GET", &url, &headers_owned, None, OCI_CHECK_TIMEOUT).await {
                    Ok(resp) if (200..300).contains(&resp.status_code) => {
                        let tags = parse_oci_tags_json(&resp.body);
                        if let Some(latest) = pick_latest_semver_tag(current_tag, &tags) {
                            row.latest_tag = Some(latest);
                            row.freshness_status = Some("outdated".to_owned());
                            report.outdated_count += 1;
                        } else {
                            row.freshness_status = Some("up-to-date".to_owned());
                        }
                    }
                    Ok(resp) => {
                        row.freshness_status = Some("error".to_owned());
                        report.notices.push(format!(
                            "Registry check for `{}` returned HTTP {}.",
                            row.image_raw, resp.status_code
                        ));
                    }
                    Err(err) => {
                        row.freshness_status = Some("error".to_owned());
                        report.notices.push(format!(
                            "Registry check unavailable for `{}`: {}.",
                            row.image_raw, err.message
                        ));
                    }
                }
            }
        }

        drop(
            events
                .send(CoreEvent::ImageInventoryReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn handle_run_compliance_scorecard(
        &self,
        cluster_id: ClusterId,
        framework: ComplianceFramework,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snapshot = self.snapshot_or_empty(&cluster_id);
        let mut scorecard =
            evaluate_compliance_scorecard(&snapshot, framework, namespace.as_deref());
        scorecard.cluster_id = cluster_id;
        drop(
            events
                .send(CoreEvent::ComplianceScorecardReady(scorecard))
                .await,
        );
        Ok(())
    }

    async fn handle_analyze_stranded_capacity(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snapshot = self.snapshot_or_empty(&cluster_id);
        let mut report = analyze_stranded_capacity(&snapshot, namespace.as_deref());
        report.cluster_id = cluster_id;
        drop(events.send(CoreEvent::StrandedCapacityReady(report)).await);
        Ok(())
    }

    async fn handle_velero_trigger_backup(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        namespace: &str,
        backup_name: &str,
        included_namespaces: &[String],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let session = self.pool.session(cluster_id)?;
        let client = session.effective_client();
        create_velero_backup(&client, namespace, backup_name, included_namespaces, None).await?;
        let summary = format!("Triggered Velero backup {namespace}/{backup_name}");
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "velero_trigger_backup".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_flagger_canary_action(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: ProgressiveDeliveryAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let session = self.pool.session(&key.cluster_id)?;
        let client = session.effective_client();
        patch_flagger_canary(&client, key, action).await?;
        let summary = format!("Flagger canary {:?} on {}", action, key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flagger_canary_action".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_load_custom_views(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let file = tokio::task::spawn_blocking(move || load_views_or_default(&paths))
            .await
            .map_err(|e| AppError::internal(format!("load_custom_views task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::CustomViewsLoaded { views: file.views })
                .await,
        );
        Ok(())
    }

    async fn handle_save_custom_views(
        &self,
        views: Vec<CustomGvkViewConfig>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let views_clone = views.clone();
        tokio::task::spawn_blocking(move || {
            save_views_atomic(&paths, &ViewsFile { views: views_clone })
        })
        .await
        .map_err(|e| AppError::internal(format!("save_custom_views task failed: {e}")))??;
        drop(events.send(CoreEvent::CustomViewsLoaded { views }).await);
        Ok(())
    }

    async fn handle_tail_container_file(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let cmd = CoreCommand::TailContainerFile {
            key: key.clone(),
            container: container.clone(),
            path: path.clone(),
        };
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            &cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(&cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let summary = format!("Started tail on {}:{path}", key.display_qualified());
        drop(self.audit_mutation_async(&cmd, &summary).await);
        let session = self.pool.session(&key.cluster_id)?;
        let (chunk_tx, mut chunk_rx) = mpsc::channel::<ContainerTailChunk>(32);
        let events_fwd = events.clone();
        let cancel_fwd = cancel.clone();
        let mut fwd = tokio::spawn(async move {
            while let Some(chunk) = tokio::select! {
                biased;
                () = cancel_fwd.cancelled() => None,
                item = chunk_rx.recv() => item,
            } {
                if events_fwd
                    .send(CoreEvent::ContainerTailChunkReceived(Box::new(chunk)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let client = session.effective_client();
        let res = tail_container_file_lines(
            &client,
            &key,
            &container,
            &path,
            DEFAULT_TAIL_LINES,
            chunk_tx,
            cancel,
        )
        .await;
        if tokio::time::timeout(Duration::from_secs(2), &mut fwd)
            .await
            .is_err()
        {
            fwd.abort();
        }
        res
    }

    async fn handle_download_container_tar_archive(
        &self,
        key: ObjectKey,
        container: String,
        paths: Vec<String>,
        output_path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cmd = CoreCommand::DownloadContainerTarArchive {
            key: key.clone(),
            container: container.clone(),
            paths: paths.clone(),
            output_path: output_path.clone(),
        };
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            &cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(&cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let valid_paths: Vec<String> = paths
            .into_iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect();
        if valid_paths.is_empty() {
            return Err(AppError::validation(
                "download_container_tar_archive requires at least one path",
            ));
        }
        let out_path = PathBuf::from(output_path.trim());
        if out_path.as_os_str().is_empty() {
            return Err(AppError::validation("output_path must not be empty"));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&out_path)
            && meta.file_type().is_symlink()
        {
            return Err(AppError::validation(format!(
                "refusing to overwrite symlink `{}`",
                out_path.display()
            )));
        }
        let session = self.pool.session(&key.cluster_id)?;
        let client = session.effective_client();
        let bytes =
            download_container_tar_archive_multi(&client, &key, &container, &valid_paths).await?;
        let bytes_written = bytes.len() as u64;
        let out_clone = out_path.clone();
        tokio::task::spawn_blocking(move || write_export_file_atomic(&out_clone, &bytes))
            .await
            .map_err(|e| AppError::internal(format!("tar export write task failed: {e}")))??;
        let summary = format!(
            "Downloaded tar archive ({bytes_written} bytes, {} path(s)) from {} to {output_path}",
            valid_paths.len(),
            key.display_qualified()
        );
        drop(self.audit_mutation_async(&cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::ContainerTarExported {
                    key: Box::new(key),
                    output_path,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_upload_container_file(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        container: &str,
        remote_path: &str,
        content_base64: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let session = self.pool.session(&key.cluster_id)?;
        let client = session.effective_client();
        let bytes =
            upload_container_file(&client, key, container, remote_path, content_base64).await?;
        let summary = format!(
            "Uploaded {bytes} bytes to {}:{remote_path}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "upload_container_file".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_export_sliced_gitops_directory(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        output_dir: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let mut combined = String::new();
        for records in snap.resources_by_kind.values() {
            for rec in records.iter() {
                if let Some(ns_filter) = namespace.as_deref()
                    && rec.key.namespace.as_deref() != Some(ns_filter)
                {
                    continue;
                }
                if let Some(json_val) = &rec.summary_json {
                    let mut obj = (**json_val).clone();
                    if let Some(map) = obj.as_object_mut() {
                        map.entry("apiVersion".to_owned())
                            .or_insert_with(|| Value::String(rec.key.kind.api_version()));
                        map.entry("kind".to_owned())
                            .or_insert_with(|| Value::String(rec.key.kind.kind.clone()));
                        let meta = map
                            .entry("metadata".to_owned())
                            .or_insert_with(|| Value::Object(serde_json::Map::new()));
                        if let Some(meta_map) = meta.as_object_mut() {
                            meta_map
                                .entry("name".to_owned())
                                .or_insert_with(|| Value::String(rec.key.name.clone()));
                            if let Some(ns) = &rec.key.namespace {
                                meta_map
                                    .entry("namespace".to_owned())
                                    .or_insert_with(|| Value::String(ns.clone()));
                            }
                        }
                    }
                    if rec.key.kind.kind.eq_ignore_ascii_case("Secret")
                        || rec.key.kind.group.contains("external-secrets.io")
                    {
                        obj = SafetyGuard::redact_json_secrets(&obj);
                    }
                    if let Ok(yaml) = json_to_yaml(&obj)
                        && !yaml.trim().is_empty()
                    {
                        combined.push_str("---\n");
                        combined.push_str(&yaml);
                        if !combined.ends_with('\n') {
                            combined.push('\n');
                        }
                    }
                }
            }
        }
        let files = slice_manifests_to_paths(&combined).map_err(AppError::validation)?;
        let out_path = PathBuf::from(output_dir.trim());
        let result = tokio::task::spawn_blocking(move || {
            write_sliced_gitops_directory(&out_path, &files, true)
        })
        .await
        .map_err(|e| AppError::internal(format!("slice export task failed: {e}")))??;
        drop(events.send(CoreEvent::SlicedGitOpsExported(result)).await);
        Ok(())
    }

    async fn handle_list_custom_themes(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let themes = tokio::task::spawn_blocking(move || load_custom_themes(&paths))
            .await
            .map_err(|e| AppError::internal(format!("list_custom_themes task failed: {e}")))??;
        drop(events.send(CoreEvent::CustomThemesLoaded { themes }).await);
        Ok(())
    }

    async fn handle_save_custom_theme(
        &self,
        theme: CustomThemeSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let themes = tokio::task::spawn_blocking(move || {
            save_custom_theme_atomic(&paths, &theme)?;
            load_custom_themes(&paths)
        })
        .await
        .map_err(|e| AppError::internal(format!("save_custom_theme task failed: {e}")))??;
        drop(events.send(CoreEvent::CustomThemesLoaded { themes }).await);
        Ok(())
    }

    async fn handle_inspect_ai_workloads(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snapshot = self.snapshot_or_empty(&cluster_id);
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(raw) =
                fetch_ai_workload_resources(&session.effective_client(), namespace.as_deref()).await
        {
            push_raw_json_into_snapshot(
                &mut snapshot,
                &cluster_id,
                "inference.networking.x-k8s.io",
                "v1alpha2",
                "InferencePool",
                "inferencepools",
                raw.inference_pools,
            );
            push_raw_json_into_snapshot(
                &mut snapshot,
                &cluster_id,
                "leaderworkerset.x-k8s.io",
                "v1",
                "LeaderWorkerSet",
                "leaderworkersets",
                raw.leader_worker_sets,
            );
            push_raw_json_into_snapshot(
                &mut snapshot,
                &cluster_id,
                "ray.io",
                "v1",
                "RayCluster",
                "rayclusters",
                raw.ray_clusters,
            );
            push_raw_json_into_snapshot(
                &mut snapshot,
                &cluster_id,
                "ray.io",
                "v1",
                "RayService",
                "rayservices",
                raw.ray_services,
            );
        }
        let mut report = analyze_ai_workloads(
            &snapshot,
            &LocalPricingConfig::default(),
            namespace.as_deref(),
        );
        report.cluster_id = cluster_id;
        drop(events.send(CoreEvent::AiWorkloadsReportReady(report)).await);
        Ok(())
    }

    async fn handle_generate_autofix_patch(
        &self,
        target: ObjectKey,
        rule_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&target.cluster_id);
        let rec = snap
            .resources_by_kind
            .values()
            .flat_map(|recs| recs.iter())
            .find(|r| {
                r.key.name == target.name
                    && r.key.namespace == target.namespace
                    && r.key.kind.kind == target.kind.kind
            })
            .cloned()
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "resource `{}` not found in snapshot",
                    target.display_qualified()
                ))
            })?;

        let mut raw_json = rec.summary_json.as_deref().cloned().unwrap_or(Value::Null);
        if raw_json.is_null()
            && let Ok(session) = self.pool.session(&target.cluster_id)
            && let Ok((yaml, live_val)) = clustivo_k8s::fetch_resource_yaml(
                &session.effective_client(),
                &session.discovery,
                &target,
                false,
            )
            .await
        {
            raw_json = if live_val.is_object() {
                live_val
            } else {
                autofix_raw_json_from_yaml(&target, &yaml)
            };
        }
        if target.kind.kind.eq_ignore_ascii_case("Secret")
            || target.kind.group.contains("external-secrets.io")
        {
            raw_json = SafetyGuard::redact_json_secrets(&raw_json);
            if let Some(yaml_str) = raw_json.get("_rawYaml").and_then(Value::as_str) {
                let scrubbed = SafetyGuard::redact_text_secrets(yaml_str);
                if let Some(map) = raw_json.as_object_mut() {
                    map.insert("_rawYaml".to_owned(), Value::String(scrubbed));
                }
            }
        }
        let proposal = generate_autofix_patch(&rec, &raw_json, &rule_id).ok_or_else(|| {
            AppError::validation(format!(
                "no safe auto-fix patch available for rule `{rule_id}` on `{}`",
                target.display_qualified()
            ))
        })?;
        drop(
            events
                .send(CoreEvent::AutoFixPatchReady(Box::new(proposal)))
                .await,
        );
        Ok(())
    }

    async fn handle_inspect_vcluster_lineage(
        &self,
        host_cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let host_snap = self.snapshot_or_empty(&host_cluster_id);
        let catalog = self.cached_catalog_entries();
        let report = analyze_vcluster_lineage(&host_cluster_id, &host_snap, &catalog);
        drop(events.send(CoreEvent::VClusterLineageReady(report)).await);
        Ok(())
    }

    async fn handle_test_desktop_notification(
        &self,
        title: String,
        body: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let delivered =
            tokio::task::spawn_blocking(move || send_desktop_notification(&title, &body))
                .await
                .map_err(|e| AppError::internal(format!("notification task failed: {e}")))??;
        if delivered {
            drop(
                events
                    .send(CoreEvent::MutationCompleted {
                        action: "test_desktop_notification".to_owned(),
                        summary: "Desktop notification sent".to_owned(),
                    })
                    .await,
            );
        } else {
            drop(
                events
                    .send(CoreEvent::WarningToast(
                        "No supported OS desktop notification utility is available on this host."
                            .to_owned(),
                    ))
                    .await,
            );
        }
        Ok(())
    }

    /// Fans out bounded concurrent log streams across `spec.additional_cluster_ids` (`F-07.1`).
    pub(crate) async fn stream_additional_cluster_logs(
        &self,
        spec: &LogStreamSpec,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: CancellationToken,
    ) {
        if spec.additional_cluster_ids.is_empty() {
            return;
        }
        let max_extra = spec.max_concurrent_streams.max(1);
        let mut seen = BTreeSet::new();
        seen.insert(spec.cluster_id.clone());
        let mut join_set = tokio::task::JoinSet::new();
        for extra_cid in &spec.additional_cluster_ids {
            if !seen.insert(extra_cid.clone()) {
                continue;
            }
            if join_set.len() >= max_extra {
                break;
            }
            let Ok(_session) = self.pool.session(extra_cid) else {
                continue;
            };
            let mut extra_spec = spec.clone();
            extra_spec.cluster_id = extra_cid.clone();
            extra_spec.additional_cluster_ids.clear();
            let pool = std::sync::Arc::clone(&self.pool);
            let tx = log_tx.clone();
            let tok = cancel.child_token();
            join_set.spawn(async move {
                drop(pool.stream_logs(extra_spec, tx, tok).await);
            });
        }
        while join_set.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use clustivo_analysis::generate_autofix_patch;
    use clustivo_types::{
        ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    };

    use super::autofix_raw_json_from_yaml;

    #[test]
    fn autofix_raw_json_from_yaml_parses_valid_yaml_and_falls_back_on_invalid() {
        let key = ObjectKey {
            cluster_id: ClusterId::from("dev-kind"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                category: ResourceCategory::Workloads,
                short_names: vec!["deploy".to_owned()],
            },
            namespace: Some("default".to_owned()),
            name: "web".to_owned(),
            uid: ResourceUid::new("uid-web"),
        };
        let yaml = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  replicas: 1
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25
"#;
        let parsed = autofix_raw_json_from_yaml(&key, yaml);
        assert!(parsed.get("_rawYaml").is_none());
        assert_eq!(parsed["spec"]["replicas"], 1);
        let rec = ResourceRecord {
            key: key.clone(),
            summary_json: None,
            ..ResourceRecord::default()
        };
        assert!(generate_autofix_patch(&rec, &parsed, "run-as-non-root").is_some());

        let fallback = autofix_raw_json_from_yaml(&key, "spec: [unclosed");
        assert_eq!(fallback["_rawYaml"], "spec: [unclosed");
        assert!(generate_autofix_patch(&rec, &fallback, "run-as-non-root").is_none());
    }
}

//! Round 1 extended deterministic command handlers for [`MockCoreBackend`].
//!
//! Composes real Layer 1 analysis/Helm/policy/preset/MCP/AI engines over the seeded
//! deterministic [`MockWorld`] so every single one of the 111 [`CoreCommand`] variants
//! works end-to-end offline for headless GUI tests, layout audits, and preview mode.

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_analysis::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, analyze_cloud_iam, analyze_webhook_objects,
    assess_drain_pdb_risks, build_change_timeline, build_node_topology,
    compute_rightsizing_recommendations, default_pod_security_policy_pack,
    detect_local_dev_clusters, detect_operators, diff_cluster_snapshots, evaluate_policy_pack,
    export_sarif_2_1_0_string, inspect_tls_certs, list_yaml_templates, run_jsonpath_query,
    scan_upgrade_readiness, sweep_all_resources,
};
use clustivo_helm::{
    LocalDriftOptions, build_gitops_fleet_matrix, diff_local_directory_against_cluster,
};
use clustivo_types::{
    AiActionProposal, AiAgentInfo, AiEvent, AiProviderKind, AiSessionId, AppError, AppProject,
    AuditHistoryItem, CloudProviderKind, ClusterId, ClusterSnapshot, ConfigSnapshotMeta,
    ContainerFileContent, ContainerFileEntry, CoreCommand, CoreEvent, DiscoveredCloudCluster,
    DrainOptions, DrainReport, EphemeralContainerSpec, ExternalPrometheusConfig, HealthLevel,
    HelmChartReadme, HelmChartSearchHit, HelmInstallSpec, HelmReleaseDetail, HelmReleaseSummary,
    HelmRepoEntry, HelmStorageDriver, HelmTemplateDryRunResult, HelmUpgradeSpec,
    HttpBenchmarkResult, HttpBenchmarkSpec, KeymapBinding, KubeletNodeStats, KubeletVolumeStat,
    LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind, NodeTaintLabelPatch, ObjectKey,
    OpenApiFieldDoc, OpenApiSchemaDoc, PluginExecutionResult, PortForwardSpec, PromQlQueryResult,
    PromQlQuerySpec, PrometheusAlert, PrometheusAlertState, ResourceCategory, ResourceKindRef,
    ResourceRecord, ResourceUid, SecretPatchEntry, SecurityReportKind, SecurityReportSummary,
    SecuritySeverity, SshConfigHost, SshConfigHostSource, SweepAllFilter, TrafficEdgeMetric,
    TrafficOverlaySource, VulnerabilityItem, WasmExtensionSummary,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::PendingAiProposal;
use crate::mcp::StaticMcpDataSource;
use crate::mock::MockCoreBackend;
use crate::mock_seed::{MockClusterState, b64_decode, b64_encode};
use crate::opencost::estimate_local_allocations;
use crate::plugins::load_plugins;
use crate::presets::{export_workspace_preset, import_workspace_preset};
use crate::real_helpers::{
    collect_gitops_apps_from_snapshot, convert_node_topology, extract_all_snapshot_manifests,
    normalize_keymap_bindings, redact_snapshot_for_storage, secret_entries_to_updates_and_removals,
};
use crate::safety::{MutationAction, REDACTED_MARKER, SafetyGuard};
use crate::wasm_abi::{CLUSTIVO_WASM_ABI_VERSION, discover_wasm_extension_summaries};

impl MockCoreBackend {
    pub(crate) fn mock_cluster_snapshot(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<ClusterSnapshot, AppError> {
        let cfg = self.config();
        let world = self
            .world
            .read()
            .map_err(|_| AppError::internal("mock world lock poisoned"))?;
        let cluster = world
            .clusters
            .get(cluster_id)
            .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
        let mut snap = cluster_state_to_snapshot(cluster, world.now_epoch_ms);
        snap.read_only = SafetyGuard::is_effective_read_only(cluster_id, &cfg);
        Ok(snap)
    }

    pub(crate) fn mock_all_snapshots(&self) -> BTreeMap<ClusterId, ClusterSnapshot> {
        let cfg = self.config();
        let Ok(world) = self.world.read() else {
            return BTreeMap::new();
        };
        world
            .clusters
            .iter()
            .map(|(cid, c)| {
                let mut snap = cluster_state_to_snapshot(c, world.now_epoch_ms);
                snap.read_only = SafetyGuard::is_effective_read_only(cid, &cfg);
                (cid.clone(), snap)
            })
            .collect()
    }

    pub(crate) fn mock_now_ms(&self) -> i64 {
        self.world
            .read()
            .map(|w| w.now_epoch_ms)
            .unwrap_or(1_766_100_000_000)
    }

    pub(crate) async fn mock_sweep_all_resources(
        &self,
        filter: SweepAllFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.mock_all_snapshots();
        let target_snaps: Vec<&ClusterSnapshot> = if filter.cluster_ids.is_empty() {
            snaps.values().collect()
        } else {
            filter
                .cluster_ids
                .iter()
                .filter_map(|cid| snaps.get(cid))
                .collect()
        };
        let result = sweep_all_resources(&target_snaps, &filter, self.mock_now_ms(), 50_000);
        drop(events.send(CoreEvent::SweepAllResourcesReady(result)).await);
        Ok(())
    }

    pub(crate) async fn mock_run_jsonpath_query(
        &self,
        cluster_id: ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        expression: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let rows: Vec<&ResourceRecord> = snap
            .resources_by_kind
            .get(&kind.canonical_key())
            .map(|list| {
                list.iter()
                    .filter(|r| match &namespace {
                        Some(ns) => r.key.namespace.as_deref() == Some(ns.as_str()),
                        None => true,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let result = run_jsonpath_query(&rows, &expression)
            .map_err(|err| AppError::validation(format!("invalid JSONPath: {err}")))?;
        drop(events.send(CoreEvent::JsonPathQueryReady(result)).await);
        Ok(())
    }

    pub(crate) async fn mock_simple_workload_mutation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: &str,
        summary: String,
        annotation_kv: (&str, String),
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let updated = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.next_resource_version += 1;
            let rv = world.next_resource_version.to_string();
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .entry(key.kind.canonical_key())
                .or_default();
            if let Some(rec) = list.iter_mut().find(|r| {
                r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
            }) {
                rec.resource_version = rv;
                rec.annotations
                    .insert(annotation_kv.0.to_owned(), annotation_kv.1);
                Some(rec.clone())
            } else {
                None
            }
        };
        self.audit(cmd, &summary);
        if let Some(rec) = updated {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: key.cluster_id.clone(),
                        kind: key.kind.clone(),
                        is_reset: false,
                        upserts: vec![rec],
                        deletes: Vec::new(),
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: action.to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_evict_pod(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let removed_uid = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .entry(key.kind.canonical_key())
                .or_default();
            list.iter()
                .position(|r| {
                    r.key.uid == key.uid
                        || (r.key.name == key.name && r.key.namespace == key.namespace)
                })
                .map(|pos| list.remove(pos).key.uid)
        };
        let summary = format!("Evicted Pod {}", key.display_qualified());
        self.audit(cmd, &summary);
        if let Some(uid) = removed_uid {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: key.cluster_id.clone(),
                        kind: key.kind.clone(),
                        is_reset: false,
                        upserts: Vec::new(),
                        deletes: vec![uid],
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "evict_pod".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_patch_secret_data(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        entries: &[SecretPatchEntry],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (updates, remove_keys) = secret_entries_to_updates_and_removals(entries)?;
        let decoded_keys = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let uid = cluster
                .resources
                .get(&key.kind.canonical_key())
                .and_then(|list| {
                    list.iter().find(|r| {
                        r.key.uid == key.uid
                            || (r.key.name == key.name && r.key.namespace == key.namespace)
                    })
                })
                .map(|r| r.key.uid.clone())
                .unwrap_or_else(|| key.uid.clone());
            let map = cluster.secret_raw_data.entry(uid).or_default();
            for rk in &remove_keys {
                map.remove(rk);
            }
            for (k, v) in &updates {
                map.insert(k.clone(), b64_encode(v.as_bytes()));
            }
            let mut decoded = BTreeMap::new();
            for (k, v) in map.iter() {
                let text = b64_decode(v)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .unwrap_or_else(|| v.clone());
                decoded.insert(k.clone(), text);
            }
            decoded
        };
        let summary = format!(
            "Patched Secret {} ({} updated, {} removed)",
            key.display_qualified(),
            updates.len(),
            remove_keys.len()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::SecretRevealed {
                    key: key.clone(),
                    decoded_keys,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "secret_edit".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_cordon_node(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        cordon: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let updated = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get_mut(cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let node_key = ResourceKindRef::node().canonical_key();
            let list = cluster.resources.entry(node_key).or_default();
            if let Some(rec) = list.iter_mut().find(|r| r.key.name == node_name) {
                rec.status_phase = if cordon {
                    "Ready,SchedulingDisabled".to_owned()
                } else {
                    "Ready".to_owned()
                };
                if let Some(spec) = rec
                    .summary_json
                    .as_mut()
                    .and_then(|j| j.get_mut("spec"))
                    .and_then(Value::as_object_mut)
                {
                    spec.insert("unschedulable".to_owned(), Value::Bool(cordon));
                }
                Some(rec.clone())
            } else {
                None
            }
        };
        let summary = if cordon {
            format!("Cordoned Node `{node_name}`")
        } else {
            format!("Uncordoned Node `{node_name}`")
        };
        self.audit(cmd, &summary);
        if let Some(rec) = updated {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: cluster_id.clone(),
                        kind: ResourceKindRef::node(),
                        is_reset: false,
                        upserts: vec![rec],
                        deletes: Vec::new(),
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: if cordon {
                        "cordon_node"
                    } else {
                        "uncordon_node"
                    }
                    .to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_drain_node(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        options: &DrainOptions,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(cluster_id)?;
        let risks = assess_drain_pdb_risks(&snap, node_name);
        let pods_on_node: Vec<String> = snap
            .resources_by_kind
            .get(&ResourceKindRef::pod().canonical_key())
            .map(|pods| {
                pods.iter()
                    .filter(|p| {
                        p.summary_json
                            .as_ref()
                            .and_then(|j| j.pointer("/spec/nodeName"))
                            .and_then(Value::as_str)
                            == Some(node_name)
                    })
                    .map(|p| p.key.display_qualified())
                    .collect()
            })
            .unwrap_or_default();

        let report = if options.dry_run {
            DrainReport {
                node_name: node_name.to_owned(),
                cordoned: false,
                evicted_pods: Vec::new(),
                skipped_pods: Vec::new(),
                pdb_blocked_pods: risks
                    .iter()
                    .filter(|r| r.pdb_name.is_some())
                    .map(|r| format!("{}/{}", r.namespace, r.pod_name))
                    .collect(),
                risks,
                dry_run: true,
            }
        } else {
            let summary = format!(
                "Drained Node `{node_name}` (evicted={})",
                pods_on_node.len()
            );
            self.audit(cmd, &summary);
            drop(
                events
                    .send(CoreEvent::MutationCompleted {
                        action: "drain_node".to_owned(),
                        summary,
                    })
                    .await,
            );
            DrainReport {
                node_name: node_name.to_owned(),
                cordoned: options.cordon_first,
                evicted_pods: pods_on_node,
                skipped_pods: Vec::new(),
                pdb_blocked_pods: Vec::new(),
                risks,
                dry_run: false,
            }
        };
        drop(events.send(CoreEvent::DrainCompleted(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_patch_node_taints_labels(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        patch: &NodeTaintLabelPatch,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            if let Some(cluster) = world.clusters.get_mut(cluster_id)
                && let Some(nodes) = cluster
                    .resources
                    .get_mut(&ResourceKindRef::node().canonical_key())
                && let Some(node) = nodes.iter_mut().find(|n| n.key.name == node_name)
            {
                for (k, v) in &patch.add_labels {
                    node.labels.insert(k.clone(), v.clone());
                }
                for k in &patch.remove_labels {
                    node.labels.remove(k);
                }
            }
        }
        let summary = format!("Patched Node `{node_name}` labels/taints");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "patch_node_taints_labels".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_attach_ephemeral_container(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        spec: &EphemeralContainerSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let summary = format!(
            "Attached ephemeral debug container `{}` ({}) to {}",
            spec.name,
            spec.image,
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "attach_ephemeral_container".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_container_files(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let clean_path = if path.trim().is_empty() {
            "/app".to_owned()
        } else {
            path
        };
        let entries = vec![
            ContainerFileEntry {
                name: "config.yaml".to_owned(),
                path: format!("{}/config.yaml", clean_path.trim_end_matches('/')),
                is_dir: false,
                size_bytes: 512,
                mode: "-rw-r--r--".to_owned(),
                modified_hint: Some("2026-12-19 10:00".to_owned()),
            },
            ContainerFileEntry {
                name: "logs".to_owned(),
                path: format!("{}/logs", clean_path.trim_end_matches('/')),
                is_dir: true,
                size_bytes: 4096,
                mode: "drwxr-xr-x".to_owned(),
                modified_hint: Some("2026-12-19 10:00".to_owned()),
            },
        ];
        drop(
            events
                .send(CoreEvent::ContainerFilesListed {
                    key,
                    container,
                    path: clean_path,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_read_container_file(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        max_bytes: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let sample = format!("# Mock container file: {path}\nlog_level: info\nport: 8080\n");
        let limit = max_bytes.max(1).min(sample.len());
        let slice = &sample.as_bytes()[..limit];
        let content = ContainerFileContent {
            path,
            bytes_base64: b64_encode(slice),
            utf8_preview: Some(String::from_utf8_lossy(slice).into_owned()),
            truncated: limit < sample.len(),
            total_bytes: sample.len() as u64,
        };
        drop(
            events
                .send(CoreEvent::ContainerFileLoaded {
                    key,
                    container,
                    content,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_port_forward_preset(
        &self,
        spec: PortForwardSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.store().save_port_forward(&spec)?;
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn mock_load_saved_port_forwards(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn mock_run_http_benchmark(
        &self,
        spec: HttpBenchmarkSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let total = spec.total_requests.clamp(1, 5_000);
        let mut status_counts = BTreeMap::new();
        status_counts.insert(200_u16, total);
        let res = HttpBenchmarkResult {
            port_forward_id: spec.port_forward_id.clone(),
            url: format!("http://127.0.0.1:18080{}", spec.path),
            total_requests: total,
            succeeded: total,
            failed: 0,
            duration_ms: 120,
            requests_per_sec: f64::from(total) / 0.12,
            p50_ms: 4.2,
            p95_ms: 9.8,
            p99_ms: 14.5,
            status_counts,
            histogram_buckets: vec![
                ("0-5ms".to_owned(), total / 2),
                ("5-15ms".to_owned(), total - total / 2),
            ],
        };
        drop(events.send(CoreEvent::HttpBenchmarkCompleted(res)).await);
        Ok(())
    }

    pub(crate) async fn mock_build_change_timeline(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        since_epoch_ms: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let live = build_change_timeline(&snap, namespace.as_deref(), 60_000);
        if !live.is_empty() {
            drop(self.store().upsert_timeline_events(&live));
        }
        let persisted = self
            .store()
            .list_timeline_events(&cluster_id, namespace.as_deref(), since_epoch_ms, 500)
            .unwrap_or_default();
        let entries = if persisted.is_empty() {
            live
        } else {
            persisted
        };
        drop(
            events
                .send(CoreEvent::TimelineReady {
                    cluster_id,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_build_node_topology(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let topo = convert_node_topology(build_node_topology(&snap));
        drop(events.send(CoreEvent::NodeTopologyReady(topo)).await);
        Ok(())
    }

    pub(crate) async fn mock_load_audit_history(
        &self,
        cluster_id: Option<ClusterId>,
        limit: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let rows = self
            .store()
            .list_audit_entries(cluster_id.as_ref(), limit.clamp(1, 1000))?;
        let entries: Vec<AuditHistoryItem> = rows
            .into_iter()
            .map(|r| AuditHistoryItem {
                id: r.id,
                cluster_id: r.cluster_id,
                action: r.action,
                object_ref: r.object_ref,
                diff_summary: r.diff_summary,
                created_at_epoch_ms: r.created_at_epoch_ms,
            })
            .collect();
        drop(events.send(CoreEvent::AuditHistoryReady { entries }).await);
        Ok(())
    }

    pub(crate) async fn mock_save_config_snapshot(
        &self,
        cluster_id: ClusterId,
        label: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = redact_snapshot_for_storage(&self.mock_cluster_snapshot(&cluster_id)?);
        let resource_count: usize = snap.resources_by_kind.values().map(Vec::len).sum();
        let seq = self.next_snapshot_seq();
        let now_ms = self.mock_now_ms() + i64::try_from(seq).unwrap_or(0);
        let meta = ConfigSnapshotMeta {
            id: format!("mock-snap-{}-{seq}", cluster_id.0),
            cluster_id,
            label: if label.trim().is_empty() {
                format!("snapshot-{seq}")
            } else {
                label
            },
            resource_count,
            created_at_epoch_ms: now_ms,
        };
        let payload = serde_json::to_string(&snap)?;
        self.store().save_config_snapshot(&meta, &payload)?;
        drop(events.send(CoreEvent::ConfigSnapshotSaved(meta)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_config_snapshots(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snapshots = self.store().list_config_snapshots(&cluster_id, 100)?;
        drop(
            events
                .send(CoreEvent::ConfigSnapshotsListed {
                    cluster_id,
                    snapshots,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_diff_config_snapshots(
        &self,
        left_id: String,
        right_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (left_meta, left_raw) = self
            .store()
            .get_config_snapshot(&left_id)?
            .ok_or_else(|| AppError::not_found(format!("config snapshot `{left_id}` not found")))?;
        let (right_meta, right_raw) =
            self.store()
                .get_config_snapshot(&right_id)?
                .ok_or_else(|| {
                    AppError::not_found(format!("config snapshot `{right_id}` not found"))
                })?;
        let left_snap: ClusterSnapshot = serde_json::from_str(&left_raw)?;
        let right_snap: ClusterSnapshot = serde_json::from_str(&right_raw)?;
        let diff = diff_cluster_snapshots(left_meta, &left_snap, right_meta, &right_snap);
        drop(events.send(CoreEvent::ConfigSnapshotDiffReady(diff)).await);
        Ok(())
    }

    pub(crate) async fn mock_save_app_project(
        &self,
        mut project: AppProject,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = self.mock_now_ms();
        if project.created_at_epoch_ms == 0 {
            project.created_at_epoch_ms = now_ms;
        }
        project.updated_at_epoch_ms = now_ms;
        self.store().upsert_app_project(&project)?;
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_app_projects(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn mock_delete_app_project(
        &self,
        project_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.store().delete_app_project(&project_id)?;
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    // --- Helm CLI & GitOps ---

    pub(crate) async fn mock_helm_list_repos(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let repos = self.mock_helm_repos_snapshot();
        drop(events.send(CoreEvent::HelmReposListed(repos)).await);
        Ok(())
    }

    pub(crate) async fn mock_helm_add_repo(
        &self,
        name: String,
        url: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.add_mock_helm_repo(HelmRepoEntry {
            name: name.clone(),
            is_oci: url.starts_with("oci://"),
            url: url.clone(),
        });
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_add_repo".to_owned(),
                    summary: format!("Added mock Helm repo `{name}` ({url})"),
                })
                .await,
        );
        self.mock_helm_list_repos(events).await
    }

    pub(crate) async fn mock_helm_search_charts(
        &self,
        query: String,
        repo: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let q = query.to_ascii_lowercase();
        let mut hits = vec![
            HelmChartSearchHit {
                repo_name: "bitnami".to_owned(),
                chart_name: "nginx".to_owned(),
                chart_version: "18.2.0".to_owned(),
                app_version: "1.27.3".to_owned(),
                description: "NGINX Open Source web server".to_owned(),
            },
            HelmChartSearchHit {
                repo_name: "bitnami".to_owned(),
                chart_name: "postgresql".to_owned(),
                chart_version: "16.4.0".to_owned(),
                app_version: "17.2.0".to_owned(),
                description: "PostgreSQL relational database".to_owned(),
            },
            HelmChartSearchHit {
                repo_name: "prometheus-community".to_owned(),
                chart_name: "kube-prometheus-stack".to_owned(),
                chart_version: "66.2.1".to_owned(),
                app_version: "v0.78.2".to_owned(),
                description: "Prometheus Operator & Grafana observability stack".to_owned(),
            },
        ];
        if let Some(ref r) = repo
            && !r.trim().is_empty()
        {
            hits.retain(|h| h.repo_name.eq_ignore_ascii_case(r.trim()));
        }
        if !q.is_empty() {
            hits.retain(|h| {
                h.chart_name.to_ascii_lowercase().contains(&q)
                    || h.description.to_ascii_lowercase().contains(&q)
            });
        }
        drop(
            events
                .send(CoreEvent::HelmChartsSearched { query, hits })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_fetch_chart_readme(
        &self,
        chart_ref: String,
        version: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let readme = HelmChartReadme {
            chart_ref: chart_ref.clone(),
            version,
            readme_markdown: format!("# {chart_ref}\n\nDeterministic mock chart README.\n"),
            default_values_yaml: "replicaCount: 2\nimage:\n  tag: latest\n".to_owned(),
            values_schema_json: Some(json!({
                "type": "object",
                "properties": {
                    "replicaCount": { "type": "integer", "minimum": 0, "default": 2 }
                }
            })),
        };
        drop(events.send(CoreEvent::HelmChartReadmeLoaded(readme)).await);
        Ok(())
    }

    pub(crate) async fn mock_helm_install(
        &self,
        cmd: &CoreCommand,
        spec: &HelmInstallSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if spec.dry_run {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&spec.values_yaml),
                        warnings: vec!["Mock helm install dry-run succeeded".to_owned()],
                        error: None,
                    })
                    .await,
            );
            return Ok(());
        }
        let now_ms = self.mock_now_ms();
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&spec.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
            })?;
            let detail = HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: spec.cluster_id.clone(),
                    namespace: spec.namespace.clone(),
                    name: spec.release_name.clone(),
                    revision: 1,
                    status: "deployed".to_owned(),
                    chart_name: spec.chart_ref.clone(),
                    chart_version: spec.version.clone().unwrap_or_else(|| "1.0.0".to_owned()),
                    app_version: "1.0.0".to_owned(),
                    updated_epoch_ms: now_ms,
                    storage_driver: HelmStorageDriver::Secret,
                },
                description: "Install complete (mock)".to_owned(),
                notes: format!("Release `{}` installed.", spec.release_name),
                first_deployed: "2026-12-19T00:00:00Z".to_owned(),
                last_deployed: "2026-12-19T00:00:00Z".to_owned(),
                user_values_yaml: spec.values_yaml.clone(),
                default_values_yaml: "replicaCount: 1\n".to_owned(),
                computed_values_yaml: spec.values_yaml.clone(),
                manifest_yaml: format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n  namespace: {}\n",
                    spec.release_name, spec.namespace
                ),
                hooks: Vec::new(),
                available_revisions: vec![1],
            };
            cluster.helm_revisions.insert(
                (spec.namespace.clone(), spec.release_name.clone(), 1),
                detail,
            );
        }
        let summary = format!(
            "Installed Helm release `{}/{}` from `{}`",
            spec.namespace, spec.release_name, spec.chart_ref
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_install".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_upgrade(
        &self,
        cmd: &CoreCommand,
        spec: &HelmUpgradeSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if spec.dry_run {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&spec.values_yaml),
                        warnings: vec!["Mock helm upgrade dry-run succeeded".to_owned()],
                        error: None,
                    })
                    .await,
            );
            return Ok(());
        }
        let now_ms = self.mock_now_ms();
        let next_rev = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&spec.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
            })?;
            let max_rev = cluster
                .helm_revisions
                .keys()
                .filter(|(ns, n, _)| ns == &spec.namespace && n == &spec.release_name)
                .map(|(_, _, r)| *r)
                .max()
                .unwrap_or(0);
            let next_rev = max_rev + 1;
            let detail = HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: spec.cluster_id.clone(),
                    namespace: spec.namespace.clone(),
                    name: spec.release_name.clone(),
                    revision: next_rev,
                    status: "deployed".to_owned(),
                    chart_name: spec.chart_ref.clone(),
                    chart_version: spec.version.clone().unwrap_or_else(|| "1.1.0".to_owned()),
                    app_version: "1.1.0".to_owned(),
                    updated_epoch_ms: now_ms,
                    storage_driver: HelmStorageDriver::Secret,
                },
                description: format!("Upgraded to rev {next_rev} (mock)"),
                notes: "Upgrade complete".to_owned(),
                first_deployed: "2026-12-19T00:00:00Z".to_owned(),
                last_deployed: "2026-12-19T01:00:00Z".to_owned(),
                user_values_yaml: spec.values_yaml.clone(),
                default_values_yaml: "replicaCount: 1\n".to_owned(),
                computed_values_yaml: spec.values_yaml.clone(),
                manifest_yaml: format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n",
                    spec.release_name
                ),
                hooks: Vec::new(),
                available_revisions: (1..=next_rev).collect(),
            };
            cluster.helm_revisions.insert(
                (spec.namespace.clone(), spec.release_name.clone(), next_rev),
                detail,
            );
            next_rev
        };
        let summary = format!(
            "Upgraded Helm release `{}/{}` to rev {next_rev}",
            spec.namespace, spec.release_name
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_upgrade".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_rollback(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        revision: u32,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let summary = format!(
            "Rolled back Helm release `{namespace}/{release_name}` in `{cluster_id}` to rev {revision}"
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_rollback".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_uninstall(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            if let Some(cluster) = world.clusters.get_mut(cluster_id) {
                cluster
                    .helm_revisions
                    .retain(|(ns, n, _), _| !(ns == namespace && n == release_name));
            }
        }
        let summary = format!("Uninstalled Helm release `{namespace}/{release_name}`");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_uninstall".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_template_dry_run(
        &self,
        release_name: String,
        namespace: String,
        chart_ref: String,
        values_yaml: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw_rendered_yaml = format!(
            "---\n# Source: {chart_ref}/templates/deployment.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {release_name}\n  namespace: {namespace}\nspec:\n  replicas: 2\n# values:\n# {}\n",
            values_yaml.replace('\n', "\n# ")
        );
        let rendered_yaml = SafetyGuard::redact_yaml_secrets(&raw_rendered_yaml);
        drop(
            events
                .send(CoreEvent::HelmTemplateDryRunReady(
                    HelmTemplateDryRunResult {
                        release_name,
                        rendered_yaml,
                        warnings: Vec::new(),
                    },
                ))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_gitops_action(
        &self,
        cmd: &CoreCommand,
        _key: &ObjectKey,
        action: &str,
        summary: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: action.to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_build_gitops_fleet_matrix(
        &self,
        cluster_ids: Vec<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.mock_all_snapshots();
        let mut apps = Vec::new();
        for (cid, snap) in &snaps {
            if !cluster_ids.is_empty() && !cluster_ids.contains(cid) {
                continue;
            }
            apps.extend(collect_gitops_apps_from_snapshot(snap));
        }
        let matrix = build_gitops_fleet_matrix(&apps);
        drop(events.send(CoreEvent::GitOpsFleetMatrixReady(matrix)).await);
        Ok(())
    }

    // --- Observability, Upgrade, Security, Policy, OpenAPI, Templates & FinOps ---

    pub(crate) async fn mock_run_promql_query(
        &self,
        spec: PromQlQuerySpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let series = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world
                .clusters
                .get(&spec.cluster_id)
                .map(|c| c.metrics.clone())
                .ok_or_else(|| {
                    AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
                })?
        };
        let empty_samples = series.iter().all(|s| s.points.is_empty());
        drop(
            events
                .send(CoreEvent::PromQlQueryReady(PromQlQueryResult {
                    cluster_id: spec.cluster_id,
                    query: spec.query,
                    series,
                    empty_samples,
                    warning: None,
                    executed_at_epoch_ms: self.mock_now_ms(),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_prometheus_alerts(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut labels = BTreeMap::new();
        labels.insert("severity".to_owned(), "warning".to_owned());
        labels.insert("namespace".to_owned(), "payments".to_owned());
        let alerts = vec![PrometheusAlert {
            name: "KubePodCrashLooping".to_owned(),
            severity: "warning".to_owned(),
            state: PrometheusAlertState::Firing,
            namespace: Some("payments".to_owned()),
            pod: Some("stripe-webhook-7f9b8c-x91q".to_owned()),
            summary: "Pod is crash looping (6 restarts in 15m)".to_owned(),
            active_at: Some("2026-12-19T18:00:00Z".to_owned()),
            labels,
        }];
        drop(
            events
                .send(CoreEvent::PrometheusAlertsReady { cluster_id, alerts })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_fetch_kubelet_node_stats(
        &self,
        cluster_id: ClusterId,
        node_name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let gib = 1024_u64 * 1024 * 1024;
        let stats = KubeletNodeStats {
            cluster_id,
            node_name,
            fs_used_bytes: 34 * gib,
            fs_capacity_bytes: 100 * gib,
            fs_available_bytes: 66 * gib,
            image_fs_used_bytes: Some(12 * gib),
            cpu_cfs_throttled_percent: Some(4.5),
            psi_cpu_some_avg10: Some(0.18),
            psi_memory_some_avg10: Some(0.05),
            psi_io_some_avg10: Some(0.12),
            volumes: vec![KubeletVolumeStat {
                pvc_name: "pg-data-0".to_owned(),
                namespace: "payments".to_owned(),
                pod_name: "postgres-0".to_owned(),
                used_bytes: 18 * gib,
                capacity_bytes: 50 * gib,
                available_bytes: 32 * gib,
                inodes_used: Some(14_200),
                inodes_total: Some(1_048_576),
            }],
            collected_at_epoch_ms: self.mock_now_ms(),
        };
        drop(events.send(CoreEvent::KubeletNodeStatsReady(stats)).await);
        Ok(())
    }

    pub(crate) async fn mock_configure_external_prometheus(
        &self,
        cluster_id: ClusterId,
        prom_config: ExternalPrometheusConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if let Ok(mut cfg) = self.config.write() {
            let entry = cfg.cluster_override_or_inferred_mut(&cluster_id);
            entry.prometheus = Some(clustivo_types::PrometheusConfig {
                service_namespace: None,
                service_name: None,
                service_port: None,
                external_url: Some(prom_config.external_url.clone()),
                tenant_org_id: prom_config.tenant_org_id,
                allow_insecure_http: prom_config.allow_insecure_http,
                ..clustivo_types::PrometheusConfig::default()
            });
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "configure_external_prometheus".to_owned(),
                    summary: format!(
                        "Configured mock external Prometheus `{}` for `{cluster_id}`",
                        prom_config.external_url
                    ),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_upgrade_readiness_scan(
        &self,
        cluster_id: ClusterId,
        target_version: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let report = scan_upgrade_readiness(&snap, &target_version, self.mock_now_ms());
        drop(events.send(CoreEvent::UpgradeReadinessReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_inspect_tls_certs(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let certs = inspect_tls_certs(
            &snap,
            namespace.as_deref(),
            self.mock_now_ms(),
            DEFAULT_TLS_EXPIRY_WARN_DAYS,
        );
        drop(
            events
                .send(CoreEvent::TlsCertsReady { cluster_id, certs })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_analyze_cloud_iam(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let report = analyze_cloud_iam(&snap, self.mock_now_ms());
        drop(events.send(CoreEvent::CloudIamReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_export_sa_kubeconfig(
        &self,
        cluster_id: ClusterId,
        namespace: String,
        service_account: String,
        expiration_seconds: u64,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let kubeconfig_yaml = format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: {service_account}@{cluster_id}\nclusters:\n  - name: {cluster_id}\n    cluster:\n      server: https://mock.k8s.local\ncontexts:\n  - name: {service_account}@{cluster_id}\n    context:\n      cluster: {cluster_id}\n      namespace: {namespace}\n      user: {service_account}\nusers:\n  - name: {service_account}\n    user:\n      token: mock-sa-token-exp-{expiration_seconds}s\n"
        );
        drop(SafetyGuard::record_action_audit(
            self.store(),
            &cluster_id,
            MutationAction::ExportServiceAccountKubeconfig,
            &format!("ServiceAccount/{namespace}/{service_account}"),
            &format!(
                "Exported ServiceAccount kubeconfig (expiration_seconds={expiration_seconds}, token={REDACTED_MARKER})"
            ),
            self.mock_now_ms(),
        ));
        drop(
            events
                .send(CoreEvent::ServiceAccountKubeconfigExported {
                    cluster_id,
                    namespace,
                    service_account,
                    kubeconfig_yaml,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_security_reports(
        &self,
        cluster_id: ClusterId,
        target_image: Option<String>,
        include_sbom: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let img =
            target_image.unwrap_or_else(|| "ghcr.io/clustivo/checkout-api:v1.12.0".to_owned());
        let reports = vec![SecurityReportSummary {
            id: format!("mock-trivy-{}", cluster_id.0),
            cluster_id: cluster_id.clone(),
            namespace: Some("payments".to_owned()),
            resource_name: "checkout-api".to_owned(),
            image: Some(img),
            kind: if include_sbom {
                SecurityReportKind::SbomReport
            } else {
                SecurityReportKind::VulnerabilityReport
            },
            critical: 1,
            high: 2,
            medium: 4,
            low: 1,
            unknown: 0,
            items: vec![VulnerabilityItem {
                vuln_id: "CVE-2026-0001".to_owned(),
                pkg_name: "openssl".to_owned(),
                installed_version: "3.0.11".to_owned(),
                fixed_version: Some("3.0.15".to_owned()),
                severity: SecuritySeverity::Critical,
                title: "Mock TLS parser vulnerability".to_owned(),
                primary_url: Some("https://avd.aquasec.com/nvd/cve-2026-0001".to_owned()),
            }],
            sbom_component_count: include_sbom.then_some(48),
            scanned_at_epoch_ms: self.mock_now_ms(),
        }];
        drop(
            events
                .send(CoreEvent::SecurityReportsReady {
                    cluster_id,
                    reports,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_custom_policy_pack(
        &self,
        cluster_id: ClusterId,
        pack_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut pack = default_pod_security_policy_pack();
        if !pack_id.trim().is_empty() {
            pack.id = pack_id;
        }
        let report = evaluate_policy_pack(&snap, &pack, self.mock_now_ms());
        drop(events.send(CoreEvent::PolicyEvaluationReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_export_sarif(
        &self,
        cluster_id: ClusterId,
        _pack_id: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let san = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.clusters.get(&cluster_id).map(|c| c.sanitizer.clone())
        };
        let pack = default_pod_security_policy_pack();
        let pol = evaluate_policy_pack(&snap, &pack, self.mock_now_ms());
        let sarif_json = export_sarif_2_1_0_string(san.as_ref(), &[&pol]);
        drop(
            events
                .send(CoreEvent::SarifExportReady {
                    cluster_id,
                    sarif_json,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_fetch_openapi_schema(
        &self,
        cluster_id: ClusterId,
        api_version: String,
        kind: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let doc = OpenApiSchemaDoc {
            cluster_id,
            api_version,
            kind: kind.clone(),
            description: format!("OpenAPI v3 schema documentation for `{kind}` (mock)"),
            fields: vec![
                OpenApiFieldDoc {
                    name: "metadata".to_owned(),
                    field_type: "ObjectMeta".to_owned(),
                    description: "Standard object metadata".to_owned(),
                    required: true,
                    deprecated: false,
                    enum_values: Vec::new(),
                    children: Vec::new(),
                },
                OpenApiFieldDoc {
                    name: "spec".to_owned(),
                    field_type: "object".to_owned(),
                    description: format!("Desired specification of `{kind}`"),
                    required: false,
                    deprecated: false,
                    enum_values: Vec::new(),
                    children: Vec::new(),
                },
            ],
            source_spec: "openapi/v3".to_owned(),
        };
        drop(events.send(CoreEvent::OpenApiSchemaReady(doc)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_yaml_templates(
        &self,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let discovered = cluster_id.and_then(|cid| {
            self.world
                .read()
                .ok()
                .and_then(|w| w.clusters.get(&cid).map(|c| c.discovered_kinds.clone()))
        });
        let templates = list_yaml_templates(discovered.as_deref());
        drop(events.send(CoreEvent::YamlTemplatesListed(templates)).await);
        Ok(())
    }

    pub(crate) async fn mock_compute_rightsizing(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let pricing = self.config().pricing;
        let mut recommendations = compute_rightsizing_recommendations(&[&snap], &pricing);
        if let Some(ref ns) = namespace {
            recommendations.retain(|r| &r.namespace == ns);
        }
        drop(
            events
                .send(CoreEvent::RightsizingReady {
                    cluster_id,
                    recommendations,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_fetch_opencost_allocation(
        &self,
        cluster_id: ClusterId,
        window: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let pricing = self.config().pricing;
        let allocations = estimate_local_allocations(&cluster_id, &window, &snap, &pricing);
        drop(
            events
                .send(CoreEvent::OpenCostReady {
                    cluster_id,
                    allocations,
                })
                .await,
        );
        Ok(())
    }

    // --- Cloud Wizards, SSH, Local Dev, Plugins, Presets, AI & MCP ---

    pub(crate) async fn mock_discover_cloud_clusters(
        &self,
        provider: CloudProviderKind,
        region: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let reg = region.unwrap_or_else(|| match provider {
            CloudProviderKind::AwsEks => "us-east-1".to_owned(),
            CloudProviderKind::AzureAks => "eastus".to_owned(),
            CloudProviderKind::GcpGke => "europe-west1".to_owned(),
        });
        let clusters = vec![DiscoveredCloudCluster {
            provider,
            name: match provider {
                CloudProviderKind::AwsEks => "prod-us-east-eks".to_owned(),
                CloudProviderKind::AzureAks => "staging-eastus-aks".to_owned(),
                CloudProviderKind::GcpGke => "staging-eu-west-gke".to_owned(),
            },
            region: reg.clone(),
            account_or_project: "demo-account".to_owned(),
            version: Some("1.32".to_owned()),
            endpoint: Some("https://cluster.cloud.example".to_owned()),
            already_imported: false,
            import_command_hint: format!("mock import ({reg})"),
        }];
        drop(
            events
                .send(CoreEvent::CloudClustersDiscovered { provider, clusters })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_import_cloud_cluster(
        &self,
        cluster: DiscoveredCloudCluster,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "import_cloud_cluster".to_owned(),
                    summary: format!("Imported mock cloud cluster `{}`", cluster.name),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_ssh_config_hosts(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let hosts = vec![SshConfigHost {
            alias: "prod-bastion".to_owned(),
            hostname: Some("bastion.prod.internal".to_owned()),
            user: Some("ops".to_owned()),
            port: Some(22),
            proxy_jump: None,
            identity_file: Some("~/.ssh/id_ed25519".to_owned()),
            source: SshConfigHostSource::UserSshConfig,
            source_path: "~/.ssh/config".to_owned(),
        }];
        drop(events.send(CoreEvent::SshConfigHostsListed(hosts)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_local_dev_clusters(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let entries = self.catalog_entries();
        let snaps = self.mock_all_snapshots();
        let detected = detect_local_dev_clusters(&entries, &snaps);
        drop(
            events
                .send(CoreEvent::LocalDevClustersListed(detected))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_plugin_action(
        &self,
        plugin_id: String,
        cluster_id: Option<ClusterId>,
        target: Option<ObjectKey>,
        confirmation_name: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let effective_cid = cluster_id
            .clone()
            .or_else(|| target.as_ref().map(|k| k.cluster_id.clone()));
        let plugin_def = load_plugins(&self.paths())
            .ok()
            .and_then(|list| list.into_iter().find(|p| p.id == plugin_id));
        let read_only_safe = plugin_def.as_ref().is_some_and(|p| p.read_only_safe);
        if !read_only_safe {
            if cfg.global_read_only {
                return Err(AppError::read_only_blocked(format!(
                    "plugin `{plugin_id}` blocked: global read-only mode is enabled"
                )));
            }
            if let Some(ref cid) = effective_cid
                && SafetyGuard::is_effective_read_only(cid, &cfg)
            {
                return Err(AppError::read_only_blocked(format!(
                    "plugin `{plugin_id}` blocked: cluster `{cid}` is in read-only mode"
                )));
            }
        }
        if let Some(ref def) = plugin_def
            && def.confirm
            && let Some(ref cid) = effective_cid
            && SafetyGuard::is_effective_production(cid, &cfg)
        {
            let expected = target
                .as_ref()
                .map(|k| k.name.as_str())
                .unwrap_or(def.id.as_str());
            if confirmation_name.as_deref() != Some(expected) {
                return Err(AppError::confirmation_required(format!(
                    "type `{expected}` to confirm plugin `{}` in Production cluster `{cid}`",
                    def.id
                )));
            }
        }

        let target_str = target
            .as_ref()
            .map(ObjectKey::display_qualified)
            .or_else(|| cluster_id.map(|c| c.0))
            .unwrap_or_else(|| "global".to_owned());
        drop(
            events
                .send(CoreEvent::PluginActionCompleted(PluginExecutionResult {
                    plugin_id: plugin_id.clone(),
                    exit_code: 0,
                    stdout: format!("mock plugin `{plugin_id}` ran on `{target_str}`"),
                    stderr: String::new(),
                    duration_ms: 12,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_export_workspace_preset(
        &self,
        name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let (bundle, toml_content) =
            export_workspace_preset(&name, &cfg, &self.paths(), self.store(), self.mock_now_ms())?;
        drop(
            events
                .send(CoreEvent::WorkspacePresetExported {
                    name: bundle.name,
                    toml_content,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_import_workspace_preset(
        &self,
        toml_content: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let (bundle, summary) =
            import_workspace_preset(&toml_content, &mut cfg, &self.paths(), self.store(), false)?;
        if let Ok(mut guard) = self.config.write() {
            *guard = cfg;
        }
        drop(
            events
                .send(CoreEvent::WorkspacePresetImported {
                    name: bundle.name,
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_ai_agents(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let agents = vec![
            AiAgentInfo {
                id: "ollama".to_owned(),
                name: "Ollama (Local Mock)".to_owned(),
                provider: AiProviderKind::Ollama,
                binary_path: Some("/usr/local/bin/ollama".to_owned()),
                available: true,
                version: Some("0.5.0".to_owned()),
            },
            AiAgentInfo {
                id: "claude".to_owned(),
                name: "Claude Code (ACP CLI)".to_owned(),
                provider: AiProviderKind::AcpCli,
                binary_path: Some("/usr/local/bin/claude".to_owned()),
                available: true,
                version: None,
            },
        ];
        drop(events.send(CoreEvent::AiAgentsListed(agents)).await);
        Ok(())
    }

    pub(crate) async fn mock_send_ai_prompt(
        &self,
        session_id: AiSessionId,
        _agent_id: String,
        cluster_id: Option<ClusterId>,
        context_key: Option<ObjectKey>,
        prompt: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let safe_prompt = SafetyGuard::redact_text_secrets(&prompt);
        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::ToolCallNotice {
                    session_id: session_id.clone(),
                    tool_name: "context_redactor".to_owned(),
                    summary: "Redacted secrets before mock AI evaluation".to_owned(),
                }))
                .await,
        );
        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::TextDelta {
                    session_id: session_id.clone(),
                    text: format!("Mock Ask-First diagnosis for: {safe_prompt}"),
                }))
                .await,
        );

        let lower = safe_prompt.to_ascii_lowercase();
        if (lower.contains("scale") || lower.contains("restart") || lower.contains("delete"))
            && let Some(key) = context_key
        {
            let cid = cluster_id.unwrap_or_else(|| key.cluster_id.clone());
            let proposal_id = format!("mock-ai-prop-{}", self.next_snapshot_seq());
            let proposed_cmd = if lower.contains("scale") {
                CoreCommand::ScaleWorkload {
                    key: key.clone(),
                    replicas: 4,
                }
            } else if lower.contains("restart") {
                CoreCommand::RolloutRestart { key: key.clone() }
            } else {
                CoreCommand::DeleteResource {
                    key: key.clone(),
                    force: false,
                    confirmation_name: None,
                }
            };
            let proposal = self.ai_approvals().insert(PendingAiProposal {
                proposal: AiActionProposal {
                    proposal_id,
                    session_id: session_id.clone(),
                    cluster_id: cid,
                    title: format!("Proposed action on {}", key.name),
                    description: "Requires explicit Approve/Deny before execution.".to_owned(),
                    command_preview: format!("mock-apply {}", key.display_qualified()),
                    redacted_diff_before: "replicas: 2\n".to_owned(),
                    redacted_diff_after: "replicas: 4\n".to_owned(),
                    risk_tier: "standard".to_owned(),
                },
                command: Some(proposed_cmd),
            });
            drop(
                events
                    .send(CoreEvent::AiEvent(AiEvent::ApprovalRequired(proposal)))
                    .await,
            );
        }

        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::Completed {
                    session_id,
                    summary: "Mock AI turn finished".to_owned(),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_approve_ai_action(
        &self,
        proposal_id: String,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let pending = self
            .ai_approvals()
            .take(&proposal_id)
            .ok_or_else(|| AppError::not_found(format!("AI proposal `{proposal_id}` not found")))?;
        let summary = if let Some(cmd) = pending.command {
            let cfg = self.config();
            SafetyGuard::check_command(&cmd, &cfg)?;
            self.execute(cmd, events.clone(), cancel).await?;
            format!("Approved & executed `{}`", pending.proposal.title)
        } else {
            format!("Approved `{}`", pending.proposal.title)
        };
        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::ActionApproved {
                    proposal_id,
                    result_summary: summary,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_deny_ai_action(
        &self,
        proposal_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.ai_approvals().take(&proposal_id);
        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::ActionDenied { proposal_id }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_start_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let ds = Arc::new(StaticMcpDataSource {
            snapshots: self.mock_all_snapshots(),
            logs: BTreeMap::new(),
        });
        let status = self.mcp_server().start(cfg.mcp_config, ds).await?;
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn mock_stop_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().stop();
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn mock_mcp_server_status(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().status();
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    // --- Round 2 Mock Handlers ---

    pub(crate) async fn mock_list_wasm_extensions(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut extensions = discover_wasm_extension_summaries(&self.paths());
        let built_ins = vec![
            WasmExtensionSummary {
                id: "pod-slo-columns".to_owned(),
                name: "Pod SLO Burn-Rate Columns".to_owned(),
                version: "1.2.0".to_owned(),
                abi_version: CLUSTIVO_WASM_ABI_VERSION,
                description: "Adds read-only SLO error-budget burn-rate columns to Pod tables."
                    .to_owned(),
                author: Some("Clustivo Community".to_owned()),
                capabilities: vec!["read_resources".to_owned(), "custom_column".to_owned()],
                entrypoint_wasm: "pod_slo_columns.wasm".to_owned(),
                wasm_bytes: 48_128,
                valid: true,
                error: None,
                ..WasmExtensionSummary::default()
            },
            WasmExtensionSummary {
                id: "cost-efficiency-rules".to_owned(),
                name: "FinOps Efficiency Sanitizer".to_owned(),
                version: "0.9.4".to_owned(),
                abi_version: CLUSTIVO_WASM_ABI_VERSION,
                description:
                    "Flags overprovisioned GPU/memory requests inside the local Cluster Sanitizer."
                        .to_owned(),
                author: Some("Clustivo Community".to_owned()),
                capabilities: vec![
                    "read_resources".to_owned(),
                    "read_metrics".to_owned(),
                    "sanitizer_rule".to_owned(),
                ],
                entrypoint_wasm: "cost_rules.wasm".to_owned(),
                wasm_bytes: 61_440,
                valid: true,
                error: None,
                ..WasmExtensionSummary::default()
            },
        ];
        for ext in built_ins {
            if !extensions.iter().any(|existing| existing.id == ext.id) {
                extensions.push(ext);
            }
        }
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_keymaps(
        &self,
        bindings: Vec<KeymapBinding>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let normalized = normalize_keymap_bindings(bindings);
        let payload = serde_json::to_string(&normalized)?;
        self.store()
            .set_kv_json("keymaps", &payload, self.mock_now_ms())?;
        drop(
            events
                .send(CoreEvent::KeymapsLoaded {
                    bindings: normalized,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_load_keymaps(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let bindings = self
            .store()
            .get_kv_json("keymaps")?
            .and_then(|raw| serde_json::from_str::<Vec<KeymapBinding>>(&raw).ok())
            .unwrap_or_default();
        drop(events.send(CoreEvent::KeymapsLoaded { bindings }).await);
        Ok(())
    }

    pub(crate) async fn mock_fetch_traffic_overlay(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let all_edges = vec![
            TrafficEdgeMetric {
                source_workload: "api-gateway".to_owned(),
                target_workload: "checkout-api".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 142.5,
                error_rate_percent: 0.35,
                p95_latency_ms: Some(18.4),
                protocol: "http".to_owned(),
                source: TrafficOverlaySource::Istio,
            },
            TrafficEdgeMetric {
                source_workload: "checkout-api".to_owned(),
                target_workload: "postgres".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 88.2,
                error_rate_percent: 0.0,
                p95_latency_ms: Some(4.2),
                protocol: "tcp".to_owned(),
                source: TrafficOverlaySource::Hubble,
            },
            TrafficEdgeMetric {
                source_workload: "checkout-api".to_owned(),
                target_workload: "fraud-worker".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 34.7,
                error_rate_percent: 2.85,
                p95_latency_ms: Some(64.0),
                protocol: "grpc".to_owned(),
                source: TrafficOverlaySource::Combined,
            },
            TrafficEdgeMetric {
                source_workload: "ingress-nginx".to_owned(),
                target_workload: "web-frontend".to_owned(),
                source_namespace: Some("ingress-nginx".to_owned()),
                target_namespace: Some("default".to_owned()),
                requests_per_sec: 310.0,
                error_rate_percent: 0.12,
                p95_latency_ms: Some(11.6),
                protocol: "http".to_owned(),
                source: TrafficOverlaySource::Istio,
            },
        ];

        let edges = match namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ns) => all_edges
                .into_iter()
                .filter(|e| {
                    e.source_namespace.as_deref() == Some(ns)
                        || e.target_namespace.as_deref() == Some(ns)
                })
                .collect(),
            None => all_edges,
        };

        drop(
            events
                .send(CoreEvent::TrafficOverlayReady { cluster_id, edges })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_diff_local_manifests(
        &self,
        cluster_id: ClusterId,
        local_path: String,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let trimmed = local_path.trim();
        let path = std::path::Path::new(trimmed);

        let mut entries = if !trimmed.is_empty() && path.is_dir() {
            let live_manifests: Vec<Value> =
                extract_all_snapshot_manifests(&snap, namespace.as_deref())
                    .iter()
                    .map(SafetyGuard::redact_json_secrets)
                    .collect();
            let mut opts = LocalDriftOptions {
                include_cluster_only: false,
                ..LocalDriftOptions::default()
            };
            opts.scope.namespace = namespace.clone();
            let report = diff_local_directory_against_cluster(path, &live_manifests, &opts)
                .await
                .map_err(|err| {
                    AppError::internal(format!("failed diffing local manifests: {err}"))
                })?;
            report.entries
        } else {
            let ns = namespace.unwrap_or_else(|| "payments".to_owned());
            vec![
                LocalDriftEntry {
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some(ns.clone()),
                    name: "checkout-api".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: format!(
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  replicas: 5\n"
                    ),
                    live_yaml: Some(format!(
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  replicas: 3\n"
                    )),
                    summary: "--- live\n+++ local\n-  replicas: 3\n+  replicas: 5".to_owned(),
                },
                LocalDriftEntry {
                    api_version: "v1".to_owned(),
                    kind: "Service".to_owned(),
                    namespace: Some(ns.clone()),
                    name: "checkout-api".to_owned(),
                    status: LocalDriftStatus::InSync,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: format!(
                        "apiVersion: v1\nkind: Service\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  ports:\n    - port: 8080\n"
                    ),
                    live_yaml: Some(format!(
                        "apiVersion: v1\nkind: Service\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  ports:\n    - port: 8080\n"
                    )),
                    summary: "In sync with live cluster".to_owned(),
                },
                LocalDriftEntry {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    namespace: Some(ns),
                    name: "checkout-feature-flags".to_owned(),
                    status: LocalDriftStatus::LocalOnly,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: checkout-feature-flags\ndata:\n  ENABLE_NEW_LEDGER: \"true\"\n".to_owned(),
                    live_yaml: None,
                    summary: "Present locally only (not found in live cluster)".to_owned(),
                },
            ]
        };

        for entry in &mut entries {
            entry.local_yaml = SafetyGuard::redact_yaml_secrets(&entry.local_yaml);
            if let Some(ref live) = entry.live_yaml {
                entry.live_yaml = Some(SafetyGuard::redact_yaml_secrets(live));
            }
            entry.summary = SafetyGuard::redact_yaml_secrets(&entry.summary);
        }

        drop(
            events
                .send(CoreEvent::LocalDriftDiffReady {
                    cluster_id,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_webhooks(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let webhook_objs = vec![
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "kyverno-resource-validating-webhook-cfg" },
                "webhooks": [{
                    "name": "validate.kyverno.svc-fail",
                    "failurePolicy": "Fail",
                    "timeoutSeconds": 10,
                    "clientConfig": {
                        "service": {
                            "namespace": "kyverno",
                            "name": "kyverno-svc",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["*"],
                        "apiVersions": ["*"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["pods", "deployments"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "metadata": { "name": "istio-sidecar-injector" },
                "webhooks": [{
                    "name": "rev.namespace.sidecar-injector.istio.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 15,
                    "clientConfig": {
                        "service": {
                            "namespace": "istio-system",
                            "name": "istiod",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["pods"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "cert-manager-webhook" },
                "webhooks": [{
                    "name": "webhook.cert-manager.io",
                    "failurePolicy": "Fail",
                    "timeoutSeconds": 10,
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "NotIn",
                            "values": ["kube-system"]
                        }]
                    },
                    "clientConfig": {
                        "service": {
                            "namespace": "cert-manager",
                            "name": "cert-manager-webhook",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["cert-manager.io"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["certificates", "issuers"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "restrict-hostpath-volumes.clustivo.io" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "operations": ["CREATE", "UPDATE"],
                            "resources": ["pods"]
                        }]
                    },
                    "validations": [{
                        "expression": "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))",
                        "message": "hostPath volumes are forbidden"
                    }]
                }
            }),
        ];

        let services = vec![
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "kyverno-svc", "namespace": "kyverno" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "istiod", "namespace": "istio-system" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "cert-manager-webhook", "namespace": "cert-manager" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
        ];

        let endpoint_slices = vec![
            // kyverno-svc has 0 ready endpoints -> Critical failurePolicy: Fail cluster-bricking risk!
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "kyverno-svc-0001",
                    "namespace": "kyverno",
                    "labels": { "kubernetes.io/service-name": "kyverno-svc" }
                },
                "endpoints": [{
                    "addresses": ["10.244.1.19"],
                    "conditions": { "ready": false }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "istiod-0001",
                    "namespace": "istio-system",
                    "labels": { "kubernetes.io/service-name": "istiod" }
                },
                "endpoints": [{
                    "addresses": ["10.244.2.10", "10.244.2.11"],
                    "conditions": { "ready": true }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "cert-manager-webhook-0001",
                    "namespace": "cert-manager",
                    "labels": { "kubernetes.io/service-name": "cert-manager-webhook" }
                },
                "endpoints": [{
                    "addresses": ["10.244.3.5", "10.244.3.6"],
                    "conditions": { "ready": true }
                }]
            }),
        ];

        let report = analyze_webhook_objects(
            &cluster_id,
            &webhook_objs,
            &services,
            &endpoint_slices,
            &[],
            self.mock_now_ms(),
        );
        drop(
            events
                .send(CoreEvent::WebhooksReady { cluster_id, report })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_operators(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.mock_cluster_snapshot(&cluster_id)?;
        let now_ms = self.mock_now_ms();
        seed_mock_ecosystem_operators(&mut snap, &cluster_id, now_ms);
        let summaries = detect_operators(&snap, now_ms);
        drop(
            events
                .send(CoreEvent::OperatorsReady {
                    cluster_id,
                    summaries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        state_json: String,
    ) -> Result<(), AppError> {
        let _: Value = serde_json::from_str(&state_json).map_err(|err| {
            AppError::validation(format!("invalid UI workspace state JSON: {err}"))
        })?;
        self.store()
            .save_ui_workspace_state(&cluster_id, &state_json, self.mock_now_ms())?;
        Ok(())
    }

    pub(crate) async fn mock_load_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state_json = self.store().load_ui_workspace_state(&cluster_id)?;
        drop(
            events
                .send(CoreEvent::UiWorkspaceStateLoaded {
                    cluster_id,
                    state_json,
                })
                .await,
        );
        Ok(())
    }
}

fn seed_mock_ecosystem_operators(snap: &mut ClusterSnapshot, cluster_id: &ClusterId, now_ms: i64) {
    let mut add_op_record = |group: &str,
                             version: &str,
                             kind: &str,
                             plural: &str,
                             namespaced: bool,
                             ns: Option<&str>,
                             name: &str,
                             uid: &str,
                             summary_json: Value| {
        let kind_ref = ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        if !snap.discovered_kinds.contains(&kind_ref) {
            snap.discovered_kinds.push(kind_ref.clone());
        }
        snap.resources_by_kind
            .entry(kind_ref.canonical_key())
            .or_default()
            .push(ResourceRecord {
                key: ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: kind_ref,
                    namespace: ns.map(str::to_owned),
                    name: name.to_owned(),
                    uid: ResourceUid::from(uid),
                },
                created_at_epoch_ms: now_ms - 86_400_000,
                status_phase: "Ready".to_owned(),
                health: HealthLevel::Healthy,
                summary_json: Some(summary_json),
                ..ResourceRecord::default()
            });
    };

    // 1. cert-manager
    add_op_record(
        "cert-manager.io",
        "v1",
        "Certificate",
        "certificates",
        true,
        Some("payments"),
        "checkout-tls",
        "mock-op-cert-1",
        json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "metadata": { "name": "checkout-tls", "namespace": "payments" },
            "spec": {
                "secretName": "checkout-tls-secret",
                "issuerRef": { "name": "letsencrypt-prod", "kind": "ClusterIssuer" },
                "dnsNames": ["checkout.clustivo.io"]
            },
            "status": {
                "notAfter": "2027-06-01T00:00:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Ready" }]
            }
        }),
    );

    // 2. KEDA
    add_op_record(
        "keda.sh",
        "v1alpha1",
        "ScaledObject",
        "scaledobjects",
        true,
        Some("payments"),
        "checkout-worker-scaler",
        "mock-op-keda-1",
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": { "name": "checkout-worker-scaler", "namespace": "payments" },
            "spec": {
                "scaleTargetRef": { "name": "fraud-worker" },
                "minReplicaCount": 2,
                "maxReplicaCount": 20,
                "triggers": [{ "type": "kafka" }]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "ScaledObjectReady" },
                    { "type": "Active", "status": "True", "reason": "ScalerActive" }
                ]
            }
        }),
    );

    // 3. Karpenter
    add_op_record(
        "karpenter.sh",
        "v1",
        "NodePool",
        "nodepools",
        false,
        None,
        "general-purpose",
        "mock-op-karpenter-1",
        json!({
            "apiVersion": "karpenter.sh/v1",
            "kind": "NodePool",
            "metadata": { "name": "general-purpose" },
            "spec": {
                "limits": { "cpu": "64", "memory": "256Gi" },
                "disruption": { "consolidationPolicy": "WhenEmptyOrUnderutilized" }
            },
            "status": {
                "resources": { "cpu": "18", "memory": "72Gi" },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Ready" }]
            }
        }),
    );

    // 4. CloudNativePG (CNPG)
    add_op_record(
        "postgresql.cnpg.io",
        "v1",
        "Cluster",
        "clusters",
        true,
        Some("payments"),
        "pg-payments",
        "mock-op-cnpg-1",
        json!({
            "apiVersion": "postgresql.cnpg.io/v1",
            "kind": "Cluster",
            "metadata": { "name": "pg-payments", "namespace": "payments" },
            "spec": { "instances": 3 },
            "status": {
                "phase": "Cluster in healthy state",
                "readyInstances": 3,
                "instances": 3,
                "currentPrimary": "pg-payments-1",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "ClusterIsReady" }]
            }
        }),
    );

    // 5. External Secrets Operator (ESO)
    add_op_record(
        "external-secrets.io",
        "v1beta1",
        "ExternalSecret",
        "externalsecrets",
        true,
        Some("payments"),
        "stripe-api-keys",
        "mock-op-eso-1",
        json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "ExternalSecret",
            "metadata": { "name": "stripe-api-keys", "namespace": "payments" },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": { "name": "aws-secrets-manager", "kind": "ClusterSecretStore" },
                "target": { "name": "stripe-secret" }
            },
            "status": {
                "refreshTime": "2026-12-19T20:00:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "SecretSynced" }]
            }
        }),
    );

    // 6. KubeVirt
    add_op_record(
        "kubevirt.io",
        "v1",
        "VirtualMachine",
        "virtualmachines",
        true,
        Some("default"),
        "ubuntu-runner-vm",
        "mock-op-kv-1",
        json!({
            "apiVersion": "kubevirt.io/v1",
            "kind": "VirtualMachine",
            "metadata": { "name": "ubuntu-runner-vm", "namespace": "default" },
            "spec": {
                "running": true,
                "runStrategy": "Always"
            },
            "status": {
                "printableStatus": "Running",
                "ready": true,
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );

    // 7. OLM
    add_op_record(
        "operators.coreos.com",
        "v1alpha1",
        "ClusterServiceVersion",
        "clusterserviceversions",
        true,
        Some("operators"),
        "strimzi-cluster-operator.v0.45.0",
        "mock-op-olm-1",
        json!({
            "apiVersion": "operators.coreos.com/v1alpha1",
            "kind": "ClusterServiceVersion",
            "metadata": { "name": "strimzi-cluster-operator.v0.45.0", "namespace": "operators" },
            "spec": { "displayName": "Strimzi Kafka Operator", "version": "0.45.0" },
            "status": { "phase": "Succeeded", "reason": "InstallSucceeded" }
        }),
    );

    // 8. Prometheus Operator
    add_op_record(
        "monitoring.coreos.com",
        "v1",
        "Prometheus",
        "prometheuses",
        true,
        Some("monitoring"),
        "k8s-prom",
        "mock-op-prom-1",
        json!({
            "apiVersion": "monitoring.coreos.com/v1",
            "kind": "Prometheus",
            "metadata": { "name": "k8s-prom", "namespace": "monitoring" },
            "spec": { "replicas": 2, "retention": "15d" },
            "status": {
                "availableReplicas": 2,
                "replicas": 2,
                "conditions": [{ "type": "Available", "status": "True" }]
            }
        }),
    );
}

fn cluster_state_to_snapshot(cluster: &MockClusterState, now_ms: i64) -> ClusterSnapshot {
    let mut snap = ClusterSnapshot {
        cluster_id: cluster.catalog.cluster_id.clone(),
        cluster_name: cluster.catalog.cluster_name.clone(),
        connection_state: cluster.catalog.connection_state.clone(),
        read_only: cluster.catalog.read_only,
        server_version: cluster.catalog.server_version.clone(),
        namespaces: cluster.namespaces.clone(),
        discovered_kinds: cluster.discovered_kinds.clone(),
        control_plane: Some(cluster.control_plane.clone()),
        resources_by_kind: cluster.resources.clone(),
        captured_at_epoch_ms: now_ms,
    };

    // Ensure a sample Event record exists so timeline is non-empty when queried on mock clusters.
    let ev_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Event".to_owned(),
        plural: "events".to_owned(),
        namespaced: true,
        short_names: vec!["ev".to_owned()],
        category: clustivo_types::ResourceCategory::Cluster,
    };
    snap.resources_by_kind
        .entry(ev_kind.canonical_key())
        .or_insert_with(|| {
            vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cluster.catalog.cluster_id.clone(),
                    kind: ev_kind.clone(),
                    namespace: cluster.namespaces.first().cloned(),
                    name: "rollout-scaled.1801".to_owned(),
                    uid: ResourceUid::from("mock-ev-1"),
                },
                created_at_epoch_ms: now_ms - 60_000,
                status_phase: "Normal".to_owned(),
                health: HealthLevel::Healthy,
                summary_json: Some(json!({
                    "apiVersion": "v1",
                    "kind": "Event",
                    "type": "Normal",
                    "reason": "ScalingReplicaSet",
                    "message": "Scaled up replica set checkout-api to 3",
                    "involvedObject": { "kind": "Deployment", "name": "checkout-api" }
                })),
                ..ResourceRecord::default()
            }]
        });
    snap
}

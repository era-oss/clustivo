//! Pure-Rust OpenEverest v2 analysis engine covering:
//! - `core.openeverest.io/v1alpha1` (`Instance`, `Provider`)
//! - `backup.openeverest.io/v1alpha1` (`Backup`, `Restore`, `BackupStorage`, `BackupStorageClass`, `BackupClass`)
//! - `monitoring.openeverest.io/v1alpha1` (`MonitoringBinding`, `MonitoringClass`, `MonitoringDestination`)
//! - `extensions.openeverest.io/v1alpha1` (`Plugin`, `InstalledExtension`)
//!
//! Includes seamless fallback mapping for legacy v1 `everest.percona.com/v1alpha1` (`DatabaseCluster`,
//! `DatabaseEngine`, `DatabaseClusterBackup`, `DatabaseClusterRestore`, `BackupStorage`).
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use clustivo_types::{
    ClusterId, HealthLevel, ObjectKey, OpenEverestBackupRow, OpenEverestComponentSummary,
    OpenEverestDashboardReport, OpenEverestExtensionRow, OpenEverestInstanceRow, OpenEverestKpis,
    OpenEverestProviderRow, OpenEverestRestoreRow, OpenEverestStorageRow, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_bool, json_i64, json_str};

fn make_oe_key(
    cluster_id: &ClusterId,
    obj: &Value,
    default_group: &str,
    default_ver: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
) -> ObjectKey {
    let api_ver = json_str(obj, &["apiVersion"]).unwrap_or("");
    let (group, version) = api_ver
        .split_once('/')
        .map_or((default_group, default_ver), |(g, v)| (g, v));
    let uid = json_str(obj, &["metadata", "uid"]).unwrap_or("");
    let name = json_str(obj, &["metadata", "name"])
        .unwrap_or("unknown")
        .to_owned();
    let ns = if namespaced {
        json_str(obj, &["metadata", "namespace"]).map(str::to_owned)
    } else {
        None
    };
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: ns,
        name,
        uid: ResourceUid::from(uid),
    }
}

fn ns_matches(obj: &Value, filter: Option<&str>) -> bool {
    match filter {
        None | Some("") => true,
        Some(target) => json_str(obj, &["metadata", "namespace"]) == Some(target),
    }
}

fn classify_phase_health(phase: &str, available: Option<bool>, stalled: bool) -> HealthLevel {
    if stalled {
        return HealthLevel::Error;
    }
    let lower = phase.to_ascii_lowercase();
    if lower.contains("error")
        || lower.contains("fail")
        || lower.contains("unavail")
        || lower.contains("crash")
    {
        HealthLevel::Error
    } else if available == Some(true)
        || lower.contains("up")
        || lower.contains("ready")
        || lower.contains("succeed")
        || lower.contains("completed")
        || lower.contains("active")
        || lower.contains("running")
    {
        HealthLevel::Healthy
    } else if lower.contains("init")
        || lower.contains("pend")
        || lower.contains("creating")
        || lower.contains("upgrad")
        || lower.contains("restoring")
        || lower.contains("restore")
        || lower.contains("starting")
        || lower.contains("stopping")
        || lower.contains("restarting")
        || lower.contains("inprogress")
        || lower.contains("progress")
    {
        HealthLevel::Pending
    } else if lower.contains("pause") || lower.contains("degrad") || lower.contains("warn") {
        HealthLevel::Warning
    } else {
        HealthLevel::Unknown
    }
}

fn condition_flag(obj: &Value, cond_type: &str) -> Option<bool> {
    let conds = json_at(obj, &["status", "conditions"]).and_then(Value::as_array)?;
    for c in conds {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return match c.get("status").and_then(Value::as_str) {
                Some(s) if s.eq_ignore_ascii_case("True") => Some(true),
                Some(s) if s.eq_ignore_ascii_case("False") => Some(false),
                _ => None,
            };
        }
    }
    None
}

fn first_unhealthy_condition_msg(obj: &Value) -> Option<String> {
    let conds = json_at(obj, &["status", "conditions"]).and_then(Value::as_array)?;
    for c in conds {
        let ty = c.get("type").and_then(Value::as_str).unwrap_or("");
        let st = c.get("status").and_then(Value::as_str).unwrap_or("");
        let bad = (ty.eq_ignore_ascii_case("Stalled") && st.eq_ignore_ascii_case("True"))
            || (!ty.eq_ignore_ascii_case("Stalled") && st.eq_ignore_ascii_case("False"));
        if bad
            && let Some(msg) = c.get("message").and_then(Value::as_str)
            && !msg.trim().is_empty()
        {
            return Some(msg.trim().to_owned());
        }
    }
    None
}

fn extract_v2_components(obj: &Value) -> Vec<OpenEverestComponentSummary> {
    let mut out = Vec::new();
    let spec_map = json_at(obj, &["spec", "components"]).and_then(Value::as_object);
    let status_map = json_at(obj, &["status", "components"]).and_then(Value::as_object);
    if let Some(map) = spec_map {
        for (comp_name, cfg) in map {
            let st = status_map.and_then(|sm| sm.get(comp_name));
            let replicas = cfg
                .get("replicas")
                .and_then(Value::as_i64)
                .or_else(|| st.and_then(|s| s.get("replicas")).and_then(Value::as_i64));
            let ready_replicas = st
                .and_then(|s| s.get("readyReplicas"))
                .and_then(Value::as_i64)
                .or_else(|| st.and_then(|s| s.get("ready")).and_then(Value::as_i64));
            let storage_size = json_at(cfg, &["storage", "size"])
                .and_then(Value::as_str)
                .map(str::to_owned);
            let cpu = json_at(cfg, &["resources", "cpu"])
                .or_else(|| json_at(cfg, &["resources", "requests", "cpu"]))
                .and_then(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .or_else(|| v.as_f64().map(|n| n.to_string()))
                });
            let memory = json_at(cfg, &["resources", "memory"])
                .or_else(|| json_at(cfg, &["resources", "requests", "memory"]))
                .and_then(Value::as_str)
                .map(str::to_owned);
            out.push(OpenEverestComponentSummary {
                name: comp_name.clone(),
                replicas,
                ready_replicas,
                storage_size,
                cpu,
                memory,
            });
        }
    }
    out
}

/// Analyzes raw OpenEverest v2 (and legacy v1) JSON objects into an [`OpenEverestDashboardReport`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn analyze_openeverest_raw(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    api_version: Option<String>,
    is_v2: bool,
    instances_raw: &[Value],
    providers_raw: &[Value],
    backups_raw: &[Value],
    restores_raw: &[Value],
    storages_raw: &[Value],
    extensions_raw: &[Value],
) -> OpenEverestDashboardReport {
    let mut instances = Vec::new();
    for obj in instances_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let kind =
            json_str(obj, &["kind"]).unwrap_or(if is_v2 { "Instance" } else { "DatabaseCluster" });
        let is_v1 = kind.eq_ignore_ascii_case("DatabaseCluster")
            || json_str(obj, &["apiVersion"])
                .is_some_and(|av| av.starts_with("everest.percona.com/"));
        let key = if is_v1 {
            make_oe_key(
                cluster_id,
                obj,
                "everest.percona.com",
                "v1alpha1",
                "DatabaseCluster",
                "databaseclusters",
                true,
            )
        } else {
            make_oe_key(
                cluster_id,
                obj,
                "core.openeverest.io",
                "v1alpha1",
                "Instance",
                "instances",
                true,
            )
        };
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let (provider, version, topology, phase, available, stalled, pending_maint, components) =
            if is_v1 {
                let prov = json_str(obj, &["spec", "engine", "type"])
                    .unwrap_or("unknown")
                    .to_owned();
                let ver = json_str(obj, &["spec", "engine", "version"]).map(str::to_owned);
                let ph = json_str(obj, &["status", "status"])
                    .unwrap_or("unknown")
                    .to_owned();
                let replicas = json_i64(obj, &["spec", "engine", "replicas"]);
                let ready = json_i64(obj, &["status", "ready"]);
                let storage =
                    json_str(obj, &["spec", "engine", "storage", "size"]).map(str::to_owned);
                let cpu = json_at(obj, &["spec", "engine", "resources", "cpu"]).and_then(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .or_else(|| v.as_f64().map(|n| n.to_string()))
                });
                let memory =
                    json_str(obj, &["spec", "engine", "resources", "memory"]).map(str::to_owned);
                let comps = vec![OpenEverestComponentSummary {
                    name: "engine".to_owned(),
                    replicas,
                    ready_replicas: ready,
                    storage_size: storage,
                    cpu,
                    memory,
                }];
                (
                    prov,
                    ver,
                    None,
                    ph.clone(),
                    Some(ph.eq_ignore_ascii_case("up") || ph.eq_ignore_ascii_case("ready")),
                    false,
                    false,
                    comps,
                )
            } else {
                let prov = json_str(obj, &["spec", "providerRef", "name"])
                    .unwrap_or("unknown")
                    .to_owned();
                let ver = json_str(obj, &["status", "version"])
                    .or_else(|| json_str(obj, &["spec", "version"]))
                    .map(str::to_owned);
                let topo = json_str(obj, &["spec", "topology"]).map(str::to_owned);
                let ph = json_str(obj, &["status", "phase"])
                    .unwrap_or("Unknown")
                    .to_owned();
                let avail =
                    condition_flag(obj, "Available").or_else(|| condition_flag(obj, "Ready"));
                let stal = condition_flag(obj, "Stalled").unwrap_or(false);
                let maint = json_at(obj, &["status", "pendingMaintenance"])
                    .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
                let comps = extract_v2_components(obj);
                (prov, ver, topo, ph, avail, stal, maint, comps)
            };
        let health = classify_phase_health(&phase, available, stalled);
        let message = first_unhealthy_condition_msg(obj)
            .or_else(|| json_str(obj, &["status", "message"]).map(str::to_owned));
        instances.push(OpenEverestInstanceRow {
            key,
            namespace: ns,
            name,
            provider,
            version,
            topology,
            phase,
            available,
            stalled,
            pending_maintenance: pending_maint,
            is_v1,
            components,
            message,
            health,
        });
    }
    instances.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut providers = Vec::new();
    for obj in providers_raw {
        let kind =
            json_str(obj, &["kind"]).unwrap_or(if is_v2 { "Provider" } else { "DatabaseEngine" });
        let is_v1 = kind.eq_ignore_ascii_case("DatabaseEngine")
            || json_str(obj, &["apiVersion"])
                .is_some_and(|av| av.starts_with("everest.percona.com/"));
        if is_v1 && !ns_matches(obj, namespace) {
            continue;
        }
        let key = if is_v1 {
            make_oe_key(
                cluster_id,
                obj,
                "everest.percona.com",
                "v1alpha1",
                "DatabaseEngine",
                "databaseengines",
                true,
            )
        } else {
            make_oe_key(
                cluster_id,
                obj,
                "core.openeverest.io",
                "v1alpha1",
                "Provider",
                "providers",
                false,
            )
        };
        let name = key.name.clone();
        let ns = key.namespace.clone();
        let (contract_ver, default_ver, default_topo, versions_count, topologies, status, health) =
            if is_v1 {
                let st = json_str(obj, &["status", "status"])
                    .unwrap_or("unknown")
                    .to_owned();
                let ver = json_str(obj, &["status", "operatorVersion"]).map(str::to_owned);
                let vc = json_at(obj, &["status", "availableVersions", "engine"])
                    .and_then(Value::as_object)
                    .map_or(0, serde_json::Map::len);
                let hl = classify_phase_health(&st, None, false);
                (None, ver, None, vc, Vec::new(), st, hl)
            } else {
                let cv = json_str(obj, &["status", "contractVersion"]).map(str::to_owned);
                let dv = json_str(obj, &["spec", "defaultVersion"]).map(str::to_owned);
                let dt = json_str(obj, &["spec", "defaultTopology"]).map(str::to_owned);
                let vc = json_at(obj, &["spec", "versions"])
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let topos = json_at(obj, &["spec", "topologies"])
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t.get("name").and_then(Value::as_str))
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let ready = condition_flag(obj, "Ready").or_else(|| condition_flag(obj, "Valid"));
                let st = match ready {
                    Some(true) => "Ready".to_owned(),
                    Some(false) => "Degraded".to_owned(),
                    None => "Installed".to_owned(),
                };
                let hl = match ready {
                    Some(true) | None => HealthLevel::Healthy,
                    Some(false) => HealthLevel::Warning,
                };
                (cv, dv, dt, vc, topos, st, hl)
            };
        providers.push(OpenEverestProviderRow {
            key,
            name,
            namespace: ns,
            contract_version: contract_ver,
            default_version: default_ver,
            default_topology: default_topo,
            versions_count,
            topologies,
            status,
            is_v1,
            health,
        });
    }
    providers.sort_by(|a, b| a.name.cmp(&b.name));

    let mut backups = Vec::new();
    for obj in backups_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let kind = json_str(obj, &["kind"]).unwrap_or(if is_v2 {
            "Backup"
        } else {
            "DatabaseClusterBackup"
        });
        let is_v1 = kind.eq_ignore_ascii_case("DatabaseClusterBackup");
        let key = if is_v1 {
            make_oe_key(
                cluster_id,
                obj,
                "everest.percona.com",
                "v1alpha1",
                "DatabaseClusterBackup",
                "databaseclusterbackups",
                true,
            )
        } else {
            make_oe_key(
                cluster_id,
                obj,
                "backup.openeverest.io",
                "v1alpha1",
                "Backup",
                "backups",
                true,
            )
        };
        let state = json_str(obj, &["status", "state"])
            .unwrap_or("Unknown")
            .to_owned();
        let health = classify_phase_health(&state, None, false);
        let instance_name = json_str(obj, &["spec", "origin", "instanceRef", "name"])
            .or_else(|| json_str(obj, &["spec", "dbClusterName"]))
            .unwrap_or("-")
            .to_owned();
        let storage_name = json_str(obj, &["spec", "storageRef", "name"])
            .or_else(|| json_str(obj, &["spec", "backupStorageName"]))
            .map(str::to_owned);
        backups.push(OpenEverestBackupRow {
            namespace: key.namespace.clone().unwrap_or_default(),
            name: key.name.clone(),
            key,
            instance_name,
            storage_name,
            execution_mode: json_str(obj, &["status", "executionMode"]).map(str::to_owned),
            state,
            size: json_str(obj, &["status", "size"]).map(str::to_owned),
            started_at: json_str(obj, &["status", "startedAt"]).map(str::to_owned),
            completed_at: json_str(obj, &["status", "completedAt"])
                .or_else(|| json_str(obj, &["status", "completed"]))
                .map(str::to_owned),
            message: json_str(obj, &["status", "message"])
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
            health,
        });
    }
    backups.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)))
    });

    let mut restores = Vec::new();
    for obj in restores_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let kind = json_str(obj, &["kind"]).unwrap_or(if is_v2 {
            "Restore"
        } else {
            "DatabaseClusterRestore"
        });
        let is_v1 = kind.eq_ignore_ascii_case("DatabaseClusterRestore");
        let key = if is_v1 {
            make_oe_key(
                cluster_id,
                obj,
                "everest.percona.com",
                "v1alpha1",
                "DatabaseClusterRestore",
                "databaseclusterrestores",
                true,
            )
        } else {
            make_oe_key(
                cluster_id,
                obj,
                "backup.openeverest.io",
                "v1alpha1",
                "Restore",
                "restores",
                true,
            )
        };
        let state = json_str(obj, &["status", "state"])
            .unwrap_or("Unknown")
            .to_owned();
        let health = classify_phase_health(&state, None, false);
        let instance_name = json_str(obj, &["spec", "instanceRef", "name"])
            .or_else(|| json_str(obj, &["spec", "dbClusterName"]))
            .unwrap_or("-")
            .to_owned();
        restores.push(OpenEverestRestoreRow {
            namespace: key.namespace.clone().unwrap_or_default(),
            name: key.name.clone(),
            key,
            instance_name,
            execution_mode: json_str(obj, &["status", "executionMode"]).map(str::to_owned),
            state,
            started_at: json_str(obj, &["status", "startedAt"]).map(str::to_owned),
            completed_at: json_str(obj, &["status", "completedAt"]).map(str::to_owned),
            message: json_str(obj, &["status", "message"])
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
            health,
        });
    }
    restores.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut storages = Vec::new();
    for obj in storages_raw {
        let kind = json_str(obj, &["kind"]).unwrap_or("BackupStorage");
        let cluster_scoped = kind.eq_ignore_ascii_case("BackupStorageClass")
            || kind.eq_ignore_ascii_case("BackupClass");
        if !cluster_scoped && !ns_matches(obj, namespace) {
            continue;
        }
        let plural = match kind {
            "BackupStorageClass" => "backupstorageclasses",
            "BackupClass" => "backupclasses",
            _ => "backupstorages",
        };
        let default_group = if is_v2 {
            "backup.openeverest.io"
        } else {
            "everest.percona.com"
        };
        let key = make_oe_key(
            cluster_id,
            obj,
            default_group,
            "v1alpha1",
            kind,
            plural,
            !cluster_scoped,
        );
        let ready = condition_flag(obj, "Ready").unwrap_or(true);
        storages.push(OpenEverestStorageRow {
            namespace: key.namespace.clone(),
            name: key.name.clone(),
            key,
            kind: kind.to_owned(),
            storage_type: json_str(obj, &["spec", "backupStorageClassRef", "name"])
                .or_else(|| json_str(obj, &["spec", "type"]))
                .or_else(|| json_str(obj, &["spec", "provider"]))
                .map(str::to_owned),
            bucket: json_str(obj, &["spec", "location", "objectStore", "bucket"])
                .or_else(|| json_str(obj, &["spec", "bucket"]))
                .map(str::to_owned),
            region: json_str(obj, &["spec", "parameters", "region"])
                .or_else(|| json_str(obj, &["spec", "region"]))
                .map(str::to_owned),
            status: if ready { "Ready" } else { "Degraded" }.to_owned(),
            health: if ready {
                HealthLevel::Healthy
            } else {
                HealthLevel::Warning
            },
        });
    }
    storages
        .sort_by(|a, b| (&a.kind, &a.namespace, &a.name).cmp(&(&b.kind, &b.namespace, &b.name)));

    let mut extensions = Vec::new();
    for obj in extensions_raw {
        let kind = json_str(obj, &["kind"]).unwrap_or("Plugin");
        let cluster_scoped = matches!(kind, "MonitoringClass" | "Plugin" | "InstalledExtension");
        if !cluster_scoped && !ns_matches(obj, namespace) {
            continue;
        }
        let (default_group, plural) = match kind {
            "MonitoringBinding" => ("monitoring.openeverest.io", "monitoringbindings"),
            "MonitoringClass" => ("monitoring.openeverest.io", "monitoringclasses"),
            "MonitoringDestination" => ("monitoring.openeverest.io", "monitoringdestinations"),
            "InstalledExtension" => ("extensions.openeverest.io", "installedextensions"),
            _ => ("extensions.openeverest.io", "plugins"),
        };
        let key = make_oe_key(
            cluster_id,
            obj,
            default_group,
            "v1alpha1",
            kind,
            plural,
            !cluster_scoped,
        );
        let enabled = json_bool(obj, &["spec", "enabled"]);
        let ready = condition_flag(obj, "Ready");
        let status = match (enabled, ready) {
            (Some(false), _) => "Disabled",
            (_, Some(true)) => "Ready",
            (_, Some(false)) => "Degraded",
            _ => "Installed",
        }
        .to_owned();
        let health = match status.as_str() {
            "Degraded" => HealthLevel::Warning,
            "Disabled" => HealthLevel::Unknown,
            _ => HealthLevel::Healthy,
        };
        let summary = json_str(obj, &["spec", "version"])
            .or_else(|| json_str(obj, &["spec", "type"]))
            .or_else(|| json_str(obj, &["spec", "endpoint"]))
            .or_else(|| json_str(obj, &["spec", "instanceRef", "name"]))
            .unwrap_or(default_group)
            .to_owned();
        extensions.push(OpenEverestExtensionRow {
            api_group: key.kind.group.clone(),
            namespace: key.namespace.clone(),
            name: key.name.clone(),
            key,
            kind: kind.to_owned(),
            summary,
            status,
            health,
        });
    }
    extensions
        .sort_by(|a, b| (&a.api_group, &a.kind, &a.name).cmp(&(&b.api_group, &b.kind, &b.name)));

    let kpis = OpenEverestKpis {
        instances_ready: instances
            .iter()
            .filter(|i| i.health == HealthLevel::Healthy)
            .count(),
        instances_degraded: instances
            .iter()
            .filter(|i| matches!(i.health, HealthLevel::Error | HealthLevel::Warning))
            .count(),
        instances_total: instances.len(),
        providers_ready: providers
            .iter()
            .filter(|p| p.health == HealthLevel::Healthy)
            .count(),
        providers_total: providers.len(),
        backups_succeeded: backups
            .iter()
            .filter(|b| b.health == HealthLevel::Healthy)
            .count(),
        backups_failed: backups
            .iter()
            .filter(|b| b.health == HealthLevel::Error)
            .count(),
        backups_running: backups
            .iter()
            .filter(|b| b.health == HealthLevel::Pending)
            .count(),
        backups_total: backups.len(),
        restores_succeeded: restores
            .iter()
            .filter(|r| r.health == HealthLevel::Healthy)
            .count(),
        restores_failed: restores
            .iter()
            .filter(|r| r.health == HealthLevel::Error)
            .count(),
        restores_total: restores.len(),
        backup_storages_total: storages.len(),
        monitoring_bindings_total: extensions
            .iter()
            .filter(|e| e.kind == "MonitoringBinding")
            .count(),
        extensions_total: extensions
            .iter()
            .filter(|e| matches!(e.kind.as_str(), "Plugin" | "InstalledExtension"))
            .count(),
    };

    OpenEverestDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        api_version,
        is_v2,
        kpis,
        instances,
        providers,
        backups,
        restores,
        storages,
        extensions,
    }
}

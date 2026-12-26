//! Pure-Rust CloudNativePG (`postgresql.cnpg.io/v1`) analysis engine covering `Cluster`,
//! `Backup`, `ScheduledBackup`, `Pooler`, `Database`, `ImageCatalog`, and `ClusterImageCatalog`.
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use clustivo_types::{
    ClusterId, CnpgBackupRow, CnpgCatalogRow, CnpgClusterRow, CnpgDashboardReport, CnpgDatabaseRow,
    CnpgKpis, CnpgPoolerRow, CnpgScheduledBackupRow, HealthLevel, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_bool, json_i64, json_str};

fn make_cnpg_key(
    cluster_id: &ClusterId,
    obj: &Value,
    api_version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
) -> ObjectKey {
    let ver = api_version
        .split_once('/')
        .map_or(api_version, |(_, v)| v)
        .to_owned();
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
            group: "postgresql.cnpg.io".to_owned(),
            version: ver,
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

fn classify_cnpg_health(phase: &str, ready: i64, desired: i64) -> HealthLevel {
    let lower = phase.to_ascii_lowercase();
    if lower.contains("fail") || lower.contains("error") || lower.contains("unhealthy") {
        HealthLevel::Error
    } else if lower.contains("healthy")
        || lower.contains("completed")
        || lower.contains("running") && desired > 0 && ready >= desired
    {
        if desired > 0 && ready < desired {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        }
    } else if desired > 0 && ready >= desired && lower.is_empty() {
        HealthLevel::Healthy
    } else if lower.contains("start")
        || lower.contains("init")
        || lower.contains("progress")
        || lower.contains("switch")
        || lower.contains("upgrad")
        || lower.contains("pend")
        || lower.contains("setting")
        || lower.contains("creating")
    {
        HealthLevel::Pending
    } else if desired > 0 && ready < desired {
        HealthLevel::Warning
    } else {
        HealthLevel::Unknown
    }
}

fn latest_condition_message(obj: &Value) -> Option<String> {
    let conds = json_at(obj, &["status", "conditions"]).and_then(Value::as_array)?;
    for cond in conds {
        let status = cond.get("status").and_then(Value::as_str).unwrap_or("");
        if status.eq_ignore_ascii_case("False")
            && let Some(msg) = cond.get("message").and_then(Value::as_str)
            && !msg.trim().is_empty()
        {
            return Some(msg.trim().to_owned());
        }
    }
    conds
        .iter()
        .find_map(|c| c.get("message").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Analyzes raw CloudNativePG JSON objects into a [`CnpgDashboardReport`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn analyze_cnpg_raw(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    api_version: Option<String>,
    clusters_raw: &[Value],
    backups_raw: &[Value],
    scheduled_backups_raw: &[Value],
    poolers_raw: &[Value],
    databases_raw: &[Value],
    catalogs_raw: &[Value],
) -> CnpgDashboardReport {
    let ver_str = api_version
        .as_deref()
        .unwrap_or("v1")
        .trim_start_matches("postgresql.cnpg.io/");

    let mut clusters = Vec::new();
    for obj in clusters_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let key = make_cnpg_key(cluster_id, obj, ver_str, "Cluster", "clusters", true);
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let instances = json_i64(obj, &["spec", "instances"])
            .or_else(|| json_i64(obj, &["status", "instances"]))
            .unwrap_or(0);
        let ready_instances = json_i64(obj, &["status", "readyInstances"]).unwrap_or(0);
        let phase = json_str(obj, &["status", "phase"])
            .unwrap_or(if ready_instances >= instances && instances > 0 {
                "Cluster in healthy state"
            } else {
                "Unknown"
            })
            .to_owned();
        let health = classify_cnpg_health(&phase, ready_instances, instances);
        let storage_size = json_str(obj, &["spec", "storage", "size"]).map(str::to_owned);
        let image = json_str(obj, &["status", "image"])
            .or_else(|| json_str(obj, &["spec", "imageName"]))
            .map(str::to_owned);
        let message = if matches!(health, HealthLevel::Healthy) {
            None
        } else {
            latest_condition_message(obj)
        };
        clusters.push(CnpgClusterRow {
            key,
            namespace: ns,
            name,
            instances,
            ready_instances,
            phase,
            current_primary: json_str(obj, &["status", "currentPrimary"]).map(str::to_owned),
            image,
            storage_size,
            sync_topology: json_str(obj, &["status", "syncTopology"]).map(str::to_owned),
            last_successful_backup: json_str(obj, &["status", "lastSuccessfulBackup"])
                .map(str::to_owned),
            last_failed_backup: json_str(obj, &["status", "lastFailedBackup"]).map(str::to_owned),
            first_recoverability_point: json_str(obj, &["status", "firstRecoverabilityPoint"])
                .map(str::to_owned),
            message,
            health,
        });
    }
    clusters.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut backups = Vec::new();
    for obj in backups_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let key = make_cnpg_key(cluster_id, obj, ver_str, "Backup", "backups", true);
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let phase = json_str(obj, &["status", "phase"])
            .unwrap_or("pending")
            .to_owned();
        let lower = phase.to_ascii_lowercase();
        let health = if lower.contains("completed") || lower.contains("succeed") {
            HealthLevel::Healthy
        } else if lower.contains("fail") || lower.contains("error") {
            HealthLevel::Error
        } else if lower.contains("run") || lower.contains("start") || lower.contains("pend") {
            HealthLevel::Pending
        } else {
            HealthLevel::Unknown
        };
        backups.push(CnpgBackupRow {
            key,
            namespace: ns,
            name,
            cluster_name: json_str(obj, &["spec", "cluster", "name"])
                .unwrap_or("-")
                .to_owned(),
            method: json_str(obj, &["spec", "method"])
                .or_else(|| json_str(obj, &["status", "method"]))
                .unwrap_or("barmanObjectStore")
                .to_owned(),
            phase,
            started_at: json_str(obj, &["status", "startedAt"]).map(str::to_owned),
            stopped_at: json_str(obj, &["status", "stoppedAt"]).map(str::to_owned),
            destination_path: json_str(obj, &["status", "destinationPath"]).map(str::to_owned),
            error: json_str(obj, &["status", "error"])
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

    let mut scheduled_backups = Vec::new();
    for obj in scheduled_backups_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let key = make_cnpg_key(
            cluster_id,
            obj,
            ver_str,
            "ScheduledBackup",
            "scheduledbackups",
            true,
        );
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let suspended = json_bool(obj, &["spec", "suspend"]).unwrap_or(false);
        let health = if suspended {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };
        scheduled_backups.push(CnpgScheduledBackupRow {
            key,
            namespace: ns,
            name,
            cluster_name: json_str(obj, &["spec", "cluster", "name"])
                .unwrap_or("-")
                .to_owned(),
            schedule: json_str(obj, &["spec", "schedule"])
                .unwrap_or("-")
                .to_owned(),
            method: json_str(obj, &["spec", "method"])
                .unwrap_or("barmanObjectStore")
                .to_owned(),
            suspended,
            immediate: json_bool(obj, &["spec", "immediate"]).unwrap_or(false),
            last_schedule_time: json_str(obj, &["status", "lastScheduleTime"]).map(str::to_owned),
            next_schedule_time: json_str(obj, &["status", "nextScheduleTime"]).map(str::to_owned),
            health,
        });
    }
    scheduled_backups.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut poolers = Vec::new();
    for obj in poolers_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let key = make_cnpg_key(cluster_id, obj, ver_str, "Pooler", "poolers", true);
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let instances = json_i64(obj, &["spec", "instances"]).unwrap_or(1);
        let ready_instances = json_i64(obj, &["status", "readyInstances"])
            .or_else(|| json_i64(obj, &["status", "instances"]))
            .unwrap_or(0);
        let status = if instances > 0 && ready_instances >= instances {
            "Ready".to_owned()
        } else {
            format!("{ready_instances}/{instances} Ready")
        };
        let health = if instances > 0 && ready_instances >= instances {
            HealthLevel::Healthy
        } else if ready_instances > 0 {
            HealthLevel::Warning
        } else {
            HealthLevel::Pending
        };
        let service_name = Some(name.clone());
        poolers.push(CnpgPoolerRow {
            key,
            namespace: ns,
            name,
            cluster_name: json_str(obj, &["spec", "cluster", "name"])
                .unwrap_or("-")
                .to_owned(),
            pooler_type: json_str(obj, &["spec", "type"]).unwrap_or("rw").to_owned(),
            instances,
            ready_instances,
            pool_mode: json_str(obj, &["spec", "pgbouncer", "poolMode"]).map(str::to_owned),
            service_name,
            status,
            health,
        });
    }
    poolers.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut databases = Vec::new();
    for obj in databases_raw {
        if !ns_matches(obj, namespace) {
            continue;
        }
        let key = make_cnpg_key(cluster_id, obj, ver_str, "Database", "databases", true);
        let ns = key.namespace.clone().unwrap_or_default();
        let name = key.name.clone();
        let applied = json_bool(obj, &["status", "applied"]);
        let health = match applied {
            Some(true) => HealthLevel::Healthy,
            Some(false) => HealthLevel::Error,
            None => HealthLevel::Pending,
        };
        databases.push(CnpgDatabaseRow {
            key,
            namespace: ns,
            name: name.clone(),
            cluster_name: json_str(obj, &["spec", "cluster", "name"])
                .unwrap_or("-")
                .to_owned(),
            db_name: json_str(obj, &["spec", "name"]).unwrap_or(&name).to_owned(),
            owner: json_str(obj, &["spec", "owner"]).unwrap_or("-").to_owned(),
            reclaim_policy: json_str(obj, &["spec", "databaseReclaimPolicy"]).map(str::to_owned),
            applied,
            message: json_str(obj, &["status", "message"])
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
            health,
        });
    }
    databases.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));

    let mut catalogs = Vec::new();
    for obj in catalogs_raw {
        let kind = json_str(obj, &["kind"]).unwrap_or("ImageCatalog");
        let is_cluster = kind.eq_ignore_ascii_case("ClusterImageCatalog");
        if !is_cluster && !ns_matches(obj, namespace) {
            continue;
        }
        let plural = if is_cluster {
            "clusterimagecatalogs"
        } else {
            "imagecatalogs"
        };
        let key = make_cnpg_key(cluster_id, obj, ver_str, kind, plural, !is_cluster);
        let image_count = json_at(obj, &["spec", "images"])
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        catalogs.push(CnpgCatalogRow {
            namespace: key.namespace.clone(),
            name: key.name.clone(),
            key,
            kind: kind.to_owned(),
            image_count,
            is_cluster_scope: is_cluster,
        });
    }
    catalogs
        .sort_by(|a, b| (&a.kind, &a.namespace, &a.name).cmp(&(&b.kind, &b.namespace, &b.name)));

    let kpis = CnpgKpis {
        clusters_ready: clusters
            .iter()
            .filter(|c| c.health == HealthLevel::Healthy)
            .count(),
        clusters_degraded: clusters
            .iter()
            .filter(|c| matches!(c.health, HealthLevel::Error | HealthLevel::Warning))
            .count(),
        clusters_total: clusters.len(),
        instances_ready: clusters.iter().map(|c| c.ready_instances).sum(),
        instances_desired: clusters.iter().map(|c| c.instances).sum(),
        backups_completed: backups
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
        scheduled_backups_active: scheduled_backups.iter().filter(|s| !s.suspended).count(),
        scheduled_backups_suspended: scheduled_backups.iter().filter(|s| s.suspended).count(),
        scheduled_backups_total: scheduled_backups.len(),
        poolers_ready: poolers
            .iter()
            .filter(|p| p.health == HealthLevel::Healthy)
            .count(),
        poolers_total: poolers.len(),
        databases_applied: databases.iter().filter(|d| d.applied == Some(true)).count(),
        databases_total: databases.len(),
        catalogs_total: catalogs.len(),
    };

    CnpgDashboardReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        api_version,
        kpis,
        clusters,
        backups,
        scheduled_backups,
        poolers,
        databases,
        catalogs,
    }
}

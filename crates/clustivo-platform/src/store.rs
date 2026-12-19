//! Bundled SQLite WAL local store with monotonic schema migrations + atomic TOML persistence.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use clustivo_types::{
    AppConfig, AppError, ClusterId, PortForwardId, PortForwardSpec, PortForwardTarget,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::paths::StandardPaths;

/// Monotonic SQLite schema version stored in `PRAGMA user_version`.
pub const LATEST_SCHEMA_VERSION: u32 = 1;

/// Recorded mutation audit entry stored in SQLite (`audit_log` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: i64,
    pub cluster_id: ClusterId,
    pub action: String,
    pub object_ref: String,
    pub diff_summary: String,
    pub created_at_epoch_ms: i64,
}

/// Recorded sanitizer rule suppression stored in SQLite (`sanitizer_suppressions` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizerSuppression {
    pub cluster_id: ClusterId,
    pub rule_id: String,
    pub object_uid: String,
    pub reason: String,
    pub created_at_epoch_ms: i64,
}

/// Thread-safe bundled SQLite WAL persistence layer for Clustivo metadata, port-forwards,
/// sanitizer suppressions, bookmarks, and write-audit history.
pub struct LocalStore {
    conn: Mutex<Connection>,
}

impl LocalStore {
    /// Opens (or creates) `paths.sqlite_db_path()`, enables WAL mode & foreign keys, and runs
    /// idempotent schema migrations up to [`LATEST_SCHEMA_VERSION`].
    pub fn open(paths: &StandardPaths) -> Result<Self, AppError> {
        Self::open_path(&paths.sqlite_db_path())
    }

    /// Opens (or creates) a SQLite database at `db_path`.
    pub fn open_path(db_path: &Path) -> Result<Self, AppError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::storage(format!("failed creating db dir: {e}")))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| AppError::storage(format!("failed opening sqlite db: {e}")))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database with the full migrated schema (ideal for tests).
    pub fn open_in_memory() -> Result<Self, AppError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| AppError::storage(format!("failed opening in-memory sqlite db: {e}")))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    fn configure_and_migrate(&self) -> Result<(), AppError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )
        .map_err(|e| AppError::storage(format!("sqlite pragma setup failed: {e}")))?;

        let current_version: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| AppError::storage(format!("failed reading sqlite user_version: {e}")))?;

        if current_version < 1 {
            let tx = conn
                .transaction()
                .map_err(|e| AppError::storage(format!("migration tx start failed: {e}")))?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS saved_port_forwards (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    local_host TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    friendly_alias TEXT,
                    auto_reconnect INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS sanitizer_suppressions (
                    cluster_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    object_uid TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at_epoch_ms INTEGER NOT NULL,
                    PRIMARY KEY (cluster_id, rule_id, object_uid)
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cluster_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    object_ref TEXT NOT NULL,
                    diff_summary TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_log_cluster_time
                    ON audit_log (cluster_id, created_at_epoch_ms DESC);

                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at_epoch_ms INTEGER NOT NULL
                );

                PRAGMA user_version = 1;
                ",
            )
            .map_err(|e| AppError::storage(format!("schema v1 migration failed: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::storage(format!("schema v1 commit failed: {e}")))?;
        }

        Ok(())
    }

    /// Returns the current SQLite `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| AppError::storage(format!("failed reading schema_version: {e}")))
    }

    /// Appends a mutation audit entry and returns its row ID.
    pub fn record_audit(
        &self,
        cluster_id: &ClusterId,
        action: &str,
        object_ref: &str,
        diff_summary: &str,
        created_at_epoch_ms: i64,
    ) -> Result<i64, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "INSERT INTO audit_log (cluster_id, action, object_ref, diff_summary, created_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                cluster_id.as_str(),
                action,
                object_ref,
                diff_summary,
                created_at_epoch_ms
            ],
        )
        .map_err(|e| AppError::storage(format!("failed recording audit entry: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists recent mutation audit entries (optionally filtered by cluster).
    pub fn list_audit_entries(
        &self,
        cluster_id: Option<&ClusterId>,
        limit: usize,
    ) -> Result<Vec<AuditLogEntry>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let limit_i64 = i64::try_from(limit).unwrap_or(100);
        let mut out = Vec::new();
        if let Some(cid) = cluster_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, cluster_id, action, object_ref, diff_summary, created_at_epoch_ms
                     FROM audit_log WHERE cluster_id = ?1
                     ORDER BY created_at_epoch_ms DESC, id DESC LIMIT ?2",
                )
                .map_err(|e| AppError::storage(format!("audit query prepare failed: {e}")))?;
            let rows = stmt
                .query_map(params![cid.as_str(), limit_i64], map_audit_row)
                .map_err(|e| AppError::storage(format!("audit query failed: {e}")))?;
            for row in rows {
                out.push(
                    row.map_err(|e| AppError::storage(format!("audit row decode failed: {e}")))?,
                );
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, cluster_id, action, object_ref, diff_summary, created_at_epoch_ms
                     FROM audit_log ORDER BY created_at_epoch_ms DESC, id DESC LIMIT ?1",
                )
                .map_err(|e| AppError::storage(format!("audit query prepare failed: {e}")))?;
            let rows = stmt
                .query_map(params![limit_i64], map_audit_row)
                .map_err(|e| AppError::storage(format!("audit query failed: {e}")))?;
            for row in rows {
                out.push(
                    row.map_err(|e| AppError::storage(format!("audit row decode failed: {e}")))?,
                );
            }
        }
        Ok(out)
    }

    /// Upserts a saved port-forward profile.
    pub fn save_port_forward(&self, spec: &PortForwardSpec) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let target_json = serde_json::to_string(&spec.target)?;
        conn.execute(
            "INSERT INTO saved_port_forwards
                (id, cluster_id, namespace, target_json, local_host, local_port, friendly_alias, auto_reconnect)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                cluster_id = excluded.cluster_id,
                namespace = excluded.namespace,
                target_json = excluded.target_json,
                local_host = excluded.local_host,
                local_port = excluded.local_port,
                friendly_alias = excluded.friendly_alias,
                auto_reconnect = excluded.auto_reconnect",
            params![
                spec.id.0,
                spec.cluster_id.as_str(),
                spec.namespace,
                target_json,
                spec.local_host,
                i64::from(spec.local_port),
                spec.friendly_alias,
                i64::from(spec.auto_reconnect),
            ],
        )
        .map_err(|e| AppError::storage(format!("save_port_forward failed: {e}")))?;
        Ok(())
    }

    /// Lists all saved port-forward specs.
    pub fn list_port_forwards(&self) -> Result<Vec<PortForwardSpec>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, cluster_id, namespace, target_json, local_host, local_port, friendly_alias, auto_reconnect
                 FROM saved_port_forwards ORDER BY id ASC",
            )
            .map_err(|e| AppError::storage(format!("list_port_forwards prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                let target_raw: String = row.get(3)?;
                let port_i64: i64 = row.get(5)?;
                let auto_i64: i64 = row.get(7)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    target_raw,
                    row.get::<_, String>(4)?,
                    port_i64,
                    row.get::<_, Option<String>>(6)?,
                    auto_i64,
                ))
            })
            .map_err(|e| AppError::storage(format!("list_port_forwards query failed: {e}")))?;

        let mut out = Vec::new();
        for row in rows {
            let (id, cid, ns, target_raw, host, port_i64, alias, auto_i64) =
                row.map_err(|e| AppError::storage(format!("port_forward row error: {e}")))?;
            let target: PortForwardTarget = serde_json::from_str(&target_raw)?;
            out.push(PortForwardSpec {
                id: PortForwardId(id),
                cluster_id: ClusterId(cid),
                namespace: ns,
                target,
                local_host: host,
                local_port: u16::try_from(port_i64).unwrap_or(0),
                friendly_alias: alias,
                auto_reconnect: auto_i64 != 0,
            });
        }
        Ok(out)
    }

    /// Deletes a saved port-forward profile by ID.
    pub fn delete_port_forward(&self, id: &PortForwardId) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "DELETE FROM saved_port_forwards WHERE id = ?1",
            params![id.0],
        )
        .map_err(|e| AppError::storage(format!("delete_port_forward failed: {e}")))?;
        Ok(())
    }

    /// Upserts a sanitizer suppression rule.
    pub fn upsert_sanitizer_suppression(&self, sup: &SanitizerSuppression) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "INSERT INTO sanitizer_suppressions (cluster_id, rule_id, object_uid, reason, created_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(cluster_id, rule_id, object_uid) DO UPDATE SET
                reason = excluded.reason,
                created_at_epoch_ms = excluded.created_at_epoch_ms",
            params![
                sup.cluster_id.as_str(),
                sup.rule_id,
                sup.object_uid,
                sup.reason,
                sup.created_at_epoch_ms,
            ],
        )
        .map_err(|e| AppError::storage(format!("upsert_sanitizer_suppression failed: {e}")))?;
        Ok(())
    }

    /// Lists all sanitizer suppressions for a cluster.
    pub fn list_sanitizer_suppressions(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Vec<SanitizerSuppression>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let mut stmt = conn
            .prepare(
                "SELECT cluster_id, rule_id, object_uid, reason, created_at_epoch_ms
                 FROM sanitizer_suppressions WHERE cluster_id = ?1 ORDER BY rule_id, object_uid",
            )
            .map_err(|e| AppError::storage(format!("list_suppressions prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![cluster_id.as_str()], |row| {
                Ok(SanitizerSuppression {
                    cluster_id: ClusterId(row.get(0)?),
                    rule_id: row.get(1)?,
                    object_uid: row.get(2)?,
                    reason: row.get(3)?,
                    created_at_epoch_ms: row.get(4)?,
                })
            })
            .map_err(|e| AppError::storage(format!("list_suppressions query failed: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| AppError::storage(format!("suppression row error: {e}")))?);
        }
        Ok(out)
    }

    /// Stores a JSON blob in `kv_state` (e.g. serialized `DockLayout` or workspace tabs).
    pub fn set_kv_json(
        &self,
        key: &str,
        value_json: &str,
        now_epoch_ms: i64,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "INSERT INTO kv_state (key, value_json, updated_at_epoch_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at_epoch_ms = excluded.updated_at_epoch_ms",
            params![key, value_json, now_epoch_ms],
        )
        .map_err(|e| AppError::storage(format!("set_kv_json failed: {e}")))?;
        Ok(())
    }

    /// Reads a JSON blob from `kv_state`.
    pub fn get_kv_json(&self, key: &str) -> Result<Option<String>, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.query_row(
            "SELECT value_json FROM kv_state WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AppError::storage(format!("get_kv_json failed: {e}")))
    }
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    Ok(AuditLogEntry {
        id: row.get(0)?,
        cluster_id: ClusterId(row.get(1)?),
        action: row.get(2)?,
        object_ref: row.get(3)?,
        diff_summary: row.get(4)?,
        created_at_epoch_ms: row.get(5)?,
    })
}

/// Loads a TOML file, returning `T::default()` if the file does not exist yet.
pub fn read_toml_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, AppError> {
    match fs::read_to_string(path) {
        Ok(raw) => toml::from_str(&raw)
            .map_err(|e| AppError::config(format!("failed parsing {}: {e}", path.display()))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(err) => Err(AppError::config(format!(
            "failed reading {}: {err}",
            path.display()
        ))),
    }
}

/// Atomically writes `value` as pretty TOML via sibling temp file + fsync + rename.
pub fn write_toml_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), AppError> {
    let serialized = toml::to_string_pretty(value)
        .map_err(|e| AppError::config(format!("failed serializing toml: {e}")))?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| AppError::config(format!("failed creating config dir: {e}")))?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AppError::config(format!("failed creating temp config file: {e}")))?;
    tmp.write_all(serialized.as_bytes())
        .map_err(|e| AppError::config(format!("failed writing temp config file: {e}")))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::config(format!("failed syncing temp config file: {e}")))?;
    tmp.persist(path).map_err(|e| {
        AppError::config(format!(
            "failed atomically replacing {}: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Loads [`AppConfig`] from `paths.config_toml_path()`, falling back to defaults if absent.
pub fn load_config_or_default(paths: &StandardPaths) -> Result<AppConfig, AppError> {
    read_toml_or_default(&paths.config_toml_path())
}

/// Atomically saves [`AppConfig`] to `paths.config_toml_path()`.
pub fn save_config_atomic(paths: &StandardPaths, config: &AppConfig) -> Result<(), AppError> {
    write_toml_atomic(&paths.config_toml_path(), config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ThemeKind;

    #[test]
    fn sqlite_wal_migrations_and_crud_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let store = LocalStore::open(&paths).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

        let cid = ClusterId::from("prod-1");
        let row_id = store
            .record_audit(
                &cid,
                "scale",
                "default/web",
                "replicas 2 -> 4",
                1_750_000_000,
            )
            .unwrap();
        assert!(row_id > 0);
        let entries = store.list_audit_entries(Some(&cid), 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "scale");

        let pf = PortForwardSpec {
            id: PortForwardId::new("pf-1"),
            cluster_id: cid.clone(),
            namespace: "payments".to_owned(),
            target: PortForwardTarget::Service {
                name: "api".to_owned(),
                service_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 18080,
            friendly_alias: Some("payments-api".to_owned()),
            auto_reconnect: true,
        };
        store.save_port_forward(&pf).unwrap();
        assert_eq!(store.list_port_forwards().unwrap(), vec![pf]);
        store
            .delete_port_forward(&PortForwardId::new("pf-1"))
            .unwrap();
        assert!(store.list_port_forwards().unwrap().is_empty());

        let sup = SanitizerSuppression {
            cluster_id: cid.clone(),
            rule_id: "CLV-101".to_owned(),
            object_uid: "uid-abc".to_owned(),
            reason: "legacy job".to_owned(),
            created_at_epoch_ms: 1_750_000_100,
        };
        store.upsert_sanitizer_suppression(&sup).unwrap();
        assert_eq!(store.list_sanitizer_suppressions(&cid).unwrap(), vec![sup]);

        store
            .set_kv_json("dock_layout", r#"{"open":true}"#, 123)
            .unwrap();
        assert_eq!(
            store.get_kv_json("dock_layout").unwrap().as_deref(),
            Some(r#"{"open":true}"#)
        );
    }

    #[test]
    fn atomic_toml_config_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let default_cfg = load_config_or_default(&paths).unwrap();
        assert_eq!(default_cfg.theme, ThemeKind::Adaptive);

        let mut custom = default_cfg;
        custom.theme = ThemeKind::K9sDense;
        custom.global_read_only = true;
        custom.ui_font_scale = 1.15;
        save_config_atomic(&paths, &custom).unwrap();

        let reloaded = load_config_or_default(&paths).unwrap();
        assert_eq!(reloaded.theme, ThemeKind::K9sDense);
        assert!(reloaded.global_read_only);
        assert!((reloaded.ui_font_scale - 1.15).abs() < 0.001);
    }
}

//! Bundled SQLite WAL local store with monotonic schema migrations + atomic TOML persistence.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Condvar, Mutex};

use clustivo_types::{
    AppConfig, AppError, AppProject, AppProjectSelector, ChangeTimelineEntry, ChangeTimelineKind,
    ClusterId, ConfigSnapshotMeta, HealthLevel, KeymapEntry, PluginActionDef, PolicyPack,
    PortForwardId, PortForwardSpec, PortForwardTarget, ResourceUid, SavedPromQlSnippet,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::paths::{StandardPaths, enforce_private_file_permissions, ensure_private_dir};

/// Monotonic SQLite schema version stored in `PRAGMA user_version`.
pub const LATEST_SCHEMA_VERSION: u32 = 2;

/// Number of bounded read-only WAL connections kept for concurrent reads (`CONC-23`).
const WAL_READER_POOL_SIZE: usize = 4;

struct ReaderPool {
    conns: Mutex<Vec<Connection>>,
    available: Condvar,
    capacity: usize,
}

impl ReaderPool {
    fn open(db_path: &Path, size: usize) -> Result<Self, AppError> {
        let mut conns = Vec::with_capacity(size);
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        for _ in 0..size {
            let conn = Connection::open_with_flags(db_path, flags).map_err(|e| {
                AppError::storage(format!("failed opening sqlite WAL reader connection: {e}"))
            })?;
            conn.execute_batch(
                "
                PRAGMA query_only = ON;
                PRAGMA busy_timeout = 5000;
                ",
            )
            .map_err(|e| AppError::storage(format!("sqlite reader pragma setup failed: {e}")))?;
            conns.push(conn);
        }
        Ok(Self {
            conns: Mutex::new(conns),
            available: Condvar::new(),
            capacity: size,
        })
    }

    fn checkout(&self) -> Result<ReaderLease<'_>, AppError> {
        let mut guard = self
            .conns
            .lock()
            .map_err(|_| AppError::storage("sqlite reader pool mutex poisoned"))?;
        while guard.is_empty() {
            guard = self
                .available
                .wait(guard)
                .map_err(|_| AppError::storage("sqlite reader pool condvar poisoned"))?;
        }
        let conn = guard.pop();
        drop(guard);
        Ok(ReaderLease { pool: self, conn })
    }
}

struct ReaderLease<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl ReaderLease<'_> {
    fn conn(&self) -> Result<&Connection, AppError> {
        self.conn
            .as_ref()
            .ok_or_else(|| AppError::storage("sqlite reader lease missing connection"))
    }
}

impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take()
            && let Ok(mut guard) = self.pool.conns.lock()
        {
            guard.push(conn);
            self.pool.available.notify_one();
        }
    }
}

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
///
/// File-backed stores use a single writer [`Mutex<Connection>`] alongside a bounded pool of
/// read-only WAL connections (`SQLITE_OPEN_READ_ONLY`) so concurrent reads never block behind
/// writers (`CONC-23`). In-memory databases transparently use the primary connection.
pub struct LocalStore {
    conn: Mutex<Connection>,
    readers: Option<ReaderPool>,
}

impl LocalStore {
    /// Opens (or creates) `paths.sqlite_db_path()`, enforces private directory permissions
    /// (`0o700` on Unix), enables WAL mode & foreign keys, and runs idempotent schema migrations
    /// up to [`LATEST_SCHEMA_VERSION`].
    pub fn open(paths: &StandardPaths) -> Result<Self, AppError> {
        paths.ensure_private_dirs()?;
        Self::open_path(&paths.sqlite_db_path())
    }

    /// Opens (or creates) a SQLite database at `db_path`, enforcing `0o600` on Unix.
    pub fn open_path(db_path: &Path) -> Result<Self, AppError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            if is_shared_parent_dir(parent) {
                fs::create_dir_all(parent)
                    .map_err(|e| AppError::storage(format!("failed creating db dir: {e}")))?;
            } else {
                ensure_private_dir(parent)?;
            }
        }
        #[cfg(unix)]
        if !db_path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            drop(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(db_path),
            );
        }
        let conn = Connection::open(db_path)
            .map_err(|e| AppError::storage(format!("failed opening sqlite db: {e}")))?;
        let mut store = Self {
            conn: Mutex::new(conn),
            readers: None,
        };
        store.configure_and_migrate()?;
        enforce_sqlite_private_permissions(db_path)?;
        store.readers = Some(ReaderPool::open(db_path, WAL_READER_POOL_SIZE)?);
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database with the full migrated schema (ideal for tests).
    pub fn open_in_memory() -> Result<Self, AppError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| AppError::storage(format!("failed opening in-memory sqlite db: {e}")))?;
        let store = Self {
            conn: Mutex::new(conn),
            readers: None,
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    /// Returns the number of pooled read-only WAL connections (`0` for in-memory stores).
    #[must_use]
    pub fn reader_pool_size(&self) -> usize {
        self.readers.as_ref().map_or(0, |p| p.capacity)
    }

    /// Flushes and truncates the SQLite WAL file (`PRAGMA wal_checkpoint(TRUNCATE)`) for
    /// graceful application shutdown (`CONC-06`, `CONC-23`).
    pub fn checkpoint_wal(&self) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|e| AppError::storage(format!("sqlite wal_checkpoint failed: {e}")))?;
        if busy != 0 {
            tracing::debug!(
                busy,
                log_frames,
                checkpointed,
                "sqlite wal_checkpoint(TRUNCATE) finished with busy readers"
            );
        }
        Ok(())
    }

    fn with_read_conn<T, F>(&self, f: F) -> Result<T, AppError>
    where
        F: FnOnce(&Connection) -> Result<T, AppError>,
    {
        if let Some(pool) = &self.readers {
            let lease = pool.checkout()?;
            f(lease.conn()?)
        } else {
            let conn = self
                .conn
                .lock()
                .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
            f(&conn)
        }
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

        if current_version < 2 {
            let tx = conn
                .transaction()
                .map_err(|e| AppError::storage(format!("migration v2 tx start failed: {e}")))?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS timeline_events (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL,
                    namespace TEXT,
                    target_uid TEXT,
                    target_name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    timestamp_epoch_ms INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    detail TEXT,
                    health TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_timeline_events_cluster_time
                    ON timeline_events (cluster_id, timestamp_epoch_ms DESC);

                CREATE TABLE IF NOT EXISTS config_snapshots (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    resource_count INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_config_snapshots_cluster_time
                    ON config_snapshots (cluster_id, created_at_epoch_ms DESC);

                CREATE TABLE IF NOT EXISTS app_projects (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    color_hex TEXT,
                    selectors_json TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL,
                    updated_at_epoch_ms INTEGER NOT NULL
                );

                PRAGMA user_version = 2;
                ",
            )
            .map_err(|e| AppError::storage(format!("schema v2 migration failed: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::storage(format!("schema v2 commit failed: {e}")))?;
        }

        Ok(())
    }

    /// Returns the current SQLite `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32, AppError> {
        self.with_read_conn(|conn| {
            conn.query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(|e| AppError::storage(format!("failed reading schema_version: {e}")))
        })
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
        self.with_read_conn(|conn| {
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
                    out.push(row.map_err(|e| {
                        AppError::storage(format!("audit row decode failed: {e}"))
                    })?);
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
                    out.push(row.map_err(|e| {
                        AppError::storage(format!("audit row decode failed: {e}"))
                    })?);
                }
            }
            Ok(out)
        })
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
        self.with_read_conn(|conn| {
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
                    allow_non_loopback: false,
                });
            }
            Ok(out)
        })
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
        self.with_read_conn(|conn| {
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
                out.push(
                    row.map_err(|e| AppError::storage(format!("suppression row error: {e}")))?,
                );
            }
            Ok(out)
        })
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
        self.with_read_conn(|conn| {
            conn.query_row(
                "SELECT value_json FROM kv_state WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AppError::storage(format!("get_kv_json failed: {e}")))
        })
    }

    /// Deletes a key from `kv_state`.
    pub fn delete_kv_json(&self, key: &str) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute("DELETE FROM kv_state WHERE key = ?1", params![key])
            .map_err(|e| AppError::storage(format!("delete_kv_json failed: {e}")))?;
        Ok(())
    }

    /// Persists serialized per-cluster UI workspace state (open tabs, active filters, column
    /// widths) in SQLite `kv_state` (`F-02.6`, `F-03.5`).
    pub fn save_ui_workspace_state(
        &self,
        cluster_id: &ClusterId,
        state_json: &str,
        now_epoch_ms: i64,
    ) -> Result<(), AppError> {
        let key = ui_workspace_state_kv_key(cluster_id);
        self.set_kv_json(&key, state_json, now_epoch_ms)
    }

    /// Loads serialized per-cluster UI workspace state from SQLite `kv_state` (`F-02.6`, `F-03.5`).
    pub fn load_ui_workspace_state(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<Option<String>, AppError> {
        let key = ui_workspace_state_kv_key(cluster_id);
        self.get_kv_json(&key)
    }

    // --- Schema v2: Timeline Events (survives K8s 1-hour Event TTL) ---

    /// Upserts one or more [`ChangeTimelineEntry`] rows into `timeline_events`.
    pub fn upsert_timeline_events(
        &self,
        entries: &[ChangeTimelineEntry],
    ) -> Result<usize, AppError> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let tx = conn
            .transaction()
            .map_err(|e| AppError::storage(format!("timeline upsert tx start failed: {e}")))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO timeline_events
                        (id, cluster_id, namespace, target_uid, target_name, kind, timestamp_epoch_ms, summary, detail, health)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(id) DO UPDATE SET
                        namespace = excluded.namespace,
                        target_uid = excluded.target_uid,
                        target_name = excluded.target_name,
                        kind = excluded.kind,
                        timestamp_epoch_ms = excluded.timestamp_epoch_ms,
                        summary = excluded.summary,
                        detail = excluded.detail,
                        health = excluded.health",
                )
                .map_err(|e| AppError::storage(format!("timeline upsert prepare failed: {e}")))?;
            for entry in entries {
                let kind_str = timeline_kind_to_str(entry.kind);
                let health_str = health_level_to_str(entry.health);
                stmt.execute(params![
                    entry.id,
                    entry.cluster_id.as_str(),
                    entry.namespace.as_deref(),
                    entry.target_uid.as_ref().map(ResourceUid::as_str),
                    entry.target_name,
                    kind_str,
                    entry.timestamp_epoch_ms,
                    entry.summary,
                    entry.detail.as_deref(),
                    health_str,
                ])
                .map_err(|e| AppError::storage(format!("timeline upsert exec failed: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| AppError::storage(format!("timeline upsert commit failed: {e}")))?;
        Ok(entries.len())
    }

    /// Lists persisted timeline events for `cluster_id`, optionally filtered by namespace and
    /// `since_epoch_ms`, ordered newest-first.
    pub fn list_timeline_events(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
        since_epoch_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChangeTimelineEntry>, AppError> {
        self.with_read_conn(|conn| {
            let limit_i64 = i64::try_from(limit).unwrap_or(500);
            let since = since_epoch_ms.unwrap_or(i64::MIN);
            let mut out = Vec::new();
            if let Some(ns) = namespace {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, cluster_id, namespace, target_uid, target_name, kind, timestamp_epoch_ms, summary, detail, health
                         FROM timeline_events
                         WHERE cluster_id = ?1 AND namespace = ?2 AND timestamp_epoch_ms >= ?3
                         ORDER BY timestamp_epoch_ms DESC, id DESC LIMIT ?4",
                    )
                    .map_err(|e| AppError::storage(format!("timeline query prepare failed: {e}")))?;
                let rows = stmt
                    .query_map(
                        params![cluster_id.as_str(), ns, since, limit_i64],
                        map_timeline_row,
                    )
                    .map_err(|e| AppError::storage(format!("timeline query failed: {e}")))?;
                for row in rows {
                    out.push(row.map_err(|e| {
                        AppError::storage(format!("timeline row decode failed: {e}"))
                    })?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, cluster_id, namespace, target_uid, target_name, kind, timestamp_epoch_ms, summary, detail, health
                         FROM timeline_events
                         WHERE cluster_id = ?1 AND timestamp_epoch_ms >= ?2
                         ORDER BY timestamp_epoch_ms DESC, id DESC LIMIT ?3",
                    )
                    .map_err(|e| AppError::storage(format!("timeline query prepare failed: {e}")))?;
                let rows = stmt
                    .query_map(
                        params![cluster_id.as_str(), since, limit_i64],
                        map_timeline_row,
                    )
                    .map_err(|e| AppError::storage(format!("timeline query failed: {e}")))?;
                for row in rows {
                    out.push(row.map_err(|e| {
                        AppError::storage(format!("timeline row decode failed: {e}"))
                    })?);
                }
            }
            Ok(out)
        })
    }

    /// Prunes persisted timeline events older than `cutoff_epoch_ms` and returns rows deleted.
    pub fn prune_timeline_events_before(&self, cutoff_epoch_ms: i64) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "DELETE FROM timeline_events WHERE timestamp_epoch_ms < ?1",
            params![cutoff_epoch_ms],
        )
        .map_err(|e| AppError::storage(format!("prune_timeline_events_before failed: {e}")))
    }

    // --- Schema v2: Point-in-Time Config Snapshots (Time-Machine) ---

    /// Saves or replaces a point-in-time sanitized cluster config snapshot.
    pub fn save_config_snapshot(
        &self,
        meta: &ConfigSnapshotMeta,
        snapshot_json: &str,
    ) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let count_i64 = i64::try_from(meta.resource_count).unwrap_or(0);
        conn.execute(
            "INSERT INTO config_snapshots (id, cluster_id, label, resource_count, snapshot_json, created_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                label = excluded.label,
                resource_count = excluded.resource_count,
                snapshot_json = excluded.snapshot_json,
                created_at_epoch_ms = excluded.created_at_epoch_ms",
            params![
                meta.id,
                meta.cluster_id.as_str(),
                meta.label,
                count_i64,
                snapshot_json,
                meta.created_at_epoch_ms,
            ],
        )
        .map_err(|e| AppError::storage(format!("save_config_snapshot failed: {e}")))?;
        Ok(())
    }

    /// Lists saved snapshot metadata for `cluster_id`, newest first.
    pub fn list_config_snapshots(
        &self,
        cluster_id: &ClusterId,
        limit: usize,
    ) -> Result<Vec<ConfigSnapshotMeta>, AppError> {
        self.with_read_conn(|conn| {
            let limit_i64 = i64::try_from(limit).unwrap_or(100);
            let mut stmt = conn
                .prepare(
                    "SELECT id, cluster_id, label, resource_count, created_at_epoch_ms
                     FROM config_snapshots WHERE cluster_id = ?1
                     ORDER BY created_at_epoch_ms DESC, id DESC LIMIT ?2",
                )
                .map_err(|e| {
                    AppError::storage(format!("list_config_snapshots prepare failed: {e}"))
                })?;
            let rows = stmt
                .query_map(params![cluster_id.as_str(), limit_i64], |row| {
                    let count_i64: i64 = row.get(3)?;
                    Ok(ConfigSnapshotMeta {
                        id: row.get(0)?,
                        cluster_id: ClusterId(row.get(1)?),
                        label: row.get(2)?,
                        resource_count: usize::try_from(count_i64).unwrap_or(0),
                        created_at_epoch_ms: row.get(4)?,
                    })
                })
                .map_err(|e| {
                    AppError::storage(format!("list_config_snapshots query failed: {e}"))
                })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(
                    row.map_err(|e| AppError::storage(format!("config_snapshot row error: {e}")))?,
                );
            }
            Ok(out)
        })
    }

    /// Fetches a snapshot's metadata and serialized JSON payload by `id`.
    pub fn get_config_snapshot(
        &self,
        id: &str,
    ) -> Result<Option<(ConfigSnapshotMeta, String)>, AppError> {
        self.with_read_conn(|conn| {
            conn.query_row(
                "SELECT id, cluster_id, label, resource_count, snapshot_json, created_at_epoch_ms
                 FROM config_snapshots WHERE id = ?1",
                params![id],
                |row| {
                    let count_i64: i64 = row.get(3)?;
                    let meta = ConfigSnapshotMeta {
                        id: row.get(0)?,
                        cluster_id: ClusterId(row.get(1)?),
                        label: row.get(2)?,
                        resource_count: usize::try_from(count_i64).unwrap_or(0),
                        created_at_epoch_ms: row.get(5)?,
                    };
                    let payload: String = row.get(4)?;
                    Ok((meta, payload))
                },
            )
            .optional()
            .map_err(|e| AppError::storage(format!("get_config_snapshot failed: {e}")))
        })
    }

    /// Deletes a stored config snapshot by `id`.
    pub fn delete_config_snapshot(&self, id: &str) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute("DELETE FROM config_snapshots WHERE id = ?1", params![id])
            .map_err(|e| AppError::storage(format!("delete_config_snapshot failed: {e}")))?;
        Ok(())
    }

    // --- Schema v2: Application Projects (Cross-Namespace / Multi-Cluster Grouping) ---

    /// Upserts an [`AppProject`] into `app_projects`.
    pub fn upsert_app_project(&self, project: &AppProject) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let selectors_json = serde_json::to_string(&project.selectors)?;
        conn.execute(
            "INSERT INTO app_projects (id, name, description, color_hex, selectors_json, created_at_epoch_ms, updated_at_epoch_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                color_hex = excluded.color_hex,
                selectors_json = excluded.selectors_json,
                updated_at_epoch_ms = excluded.updated_at_epoch_ms",
            params![
                project.id,
                project.name,
                project.description,
                project.color_hex.as_deref(),
                selectors_json,
                project.created_at_epoch_ms,
                project.updated_at_epoch_ms,
            ],
        )
        .map_err(|e| AppError::storage(format!("upsert_app_project failed: {e}")))?;
        Ok(())
    }

    /// Lists all saved [`AppProject`]s ordered by name.
    pub fn list_app_projects(&self) -> Result<Vec<AppProject>, AppError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, name, description, color_hex, selectors_json, created_at_epoch_ms, updated_at_epoch_ms
                     FROM app_projects ORDER BY name ASC, id ASC",
                )
                .map_err(|e| AppError::storage(format!("list_app_projects prepare failed: {e}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })
                .map_err(|e| AppError::storage(format!("list_app_projects query failed: {e}")))?;

            let mut out = Vec::new();
            for row in rows {
                let (id, name, description, color_hex, selectors_raw, created, updated) =
                    row.map_err(|e| AppError::storage(format!("app_project row error: {e}")))?;
                let selectors: Vec<AppProjectSelector> = serde_json::from_str(&selectors_raw)?;
                out.push(AppProject {
                    id,
                    name,
                    description,
                    color_hex,
                    selectors,
                    created_at_epoch_ms: created,
                    updated_at_epoch_ms: updated,
                });
            }
            Ok(out)
        })
    }

    /// Deletes an [`AppProject`] by `project_id`.
    pub fn delete_app_project(&self, project_id: &str) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "DELETE FROM app_projects WHERE id = ?1",
            params![project_id],
        )
        .map_err(|e| AppError::storage(format!("delete_app_project failed: {e}")))?;
        Ok(())
    }
}

const fn timeline_kind_to_str(kind: ChangeTimelineKind) -> &'static str {
    match kind {
        ChangeTimelineKind::Rollout => "rollout",
        ChangeTimelineKind::HelmRevision => "helm_revision",
        ChangeTimelineKind::ConfigChange => "config_change",
        ChangeTimelineKind::KubernetesEvent => "kubernetes_event",
    }
}

fn timeline_kind_from_str(raw: &str) -> ChangeTimelineKind {
    match raw {
        "rollout" => ChangeTimelineKind::Rollout,
        "helm_revision" => ChangeTimelineKind::HelmRevision,
        "config_change" => ChangeTimelineKind::ConfigChange,
        _ => ChangeTimelineKind::KubernetesEvent,
    }
}

const fn health_level_to_str(health: HealthLevel) -> &'static str {
    match health {
        HealthLevel::Healthy => "healthy",
        HealthLevel::Warning => "warning",
        HealthLevel::Error => "error",
        HealthLevel::Pending => "pending",
        HealthLevel::Unknown => "unknown",
    }
}

fn health_level_from_str(raw: &str) -> HealthLevel {
    match raw {
        "healthy" => HealthLevel::Healthy,
        "warning" => HealthLevel::Warning,
        "error" => HealthLevel::Error,
        "pending" => HealthLevel::Pending,
        _ => HealthLevel::Unknown,
    }
}

fn map_timeline_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeTimelineEntry> {
    let kind_raw: String = row.get(5)?;
    let health_raw: String = row.get(9)?;
    let uid_opt: Option<String> = row.get(3)?;
    Ok(ChangeTimelineEntry {
        id: row.get(0)?,
        cluster_id: ClusterId(row.get(1)?),
        namespace: row.get(2)?,
        target_uid: uid_opt.map(ResourceUid),
        target_name: row.get(4)?,
        kind: timeline_kind_from_str(&kind_raw),
        timestamp_epoch_ms: row.get(6)?,
        summary: row.get(7)?,
        detail: row.get(8)?,
        health: health_level_from_str(&health_raw),
    })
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

fn is_shared_parent_dir(parent: &Path) -> bool {
    parent == Path::new(".") || parent == std::env::temp_dir()
}

fn enforce_sqlite_private_permissions(db_path: &Path) -> Result<(), AppError> {
    enforce_private_file_permissions(db_path)?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() {
            enforce_private_file_permissions(&sidecar_path)?;
        }
    }
    Ok(())
}

/// Atomically writes `value` as pretty TOML via sibling temp file (`0o600` on Unix) + fsync + rename.
pub fn write_toml_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), AppError> {
    let serialized = toml::to_string_pretty(value)
        .map_err(|e| AppError::config(format!("failed serializing toml: {e}")))?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if is_shared_parent_dir(parent) {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::config(format!("failed creating config dir: {e}")))?;
    } else {
        ensure_private_dir(parent)
            .map_err(|e| AppError::config(format!("failed creating private config dir: {e}")))?;
    }

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AppError::config(format!("failed creating temp config file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::config(format!("failed setting 0600 on temp file: {e}")))?;
    }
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
    enforce_private_file_permissions(path)
        .map_err(|e| AppError::config(format!("failed setting 0600 on {}: {e}", path.display())))?;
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

/// Root TOML document persisted to `plugins.toml` (`F-15.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginsFile {
    #[serde(default)]
    pub plugins: Vec<PluginActionDef>,
}

/// Root TOML document persisted to `promql.toml` (`F-10.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromQlFile {
    #[serde(default)]
    pub snippets: Vec<SavedPromQlSnippet>,
}

/// Root TOML document persisted to `keymaps.toml` (`F-02.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeymapsFile {
    #[serde(default)]
    pub keymaps: Vec<KeymapEntry>,
}

/// Root TOML document persisted to `policies.toml` (`F-13.7`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliciesFile {
    #[serde(default)]
    pub packs: Vec<PolicyPack>,
}

/// Loads declarative action plugins from `paths.plugins_toml_path()`, defaulting to empty.
pub fn load_plugins_or_default(paths: &StandardPaths) -> Result<PluginsFile, AppError> {
    read_toml_or_default(&paths.plugins_toml_path())
}

/// Atomically saves declarative action plugins to `paths.plugins_toml_path()`.
pub fn save_plugins_atomic(paths: &StandardPaths, file: &PluginsFile) -> Result<(), AppError> {
    write_toml_atomic(&paths.plugins_toml_path(), file)
}

/// Loads saved PromQL snippets from `paths.promql_toml_path()`, defaulting to empty.
pub fn load_promql_snippets_or_default(paths: &StandardPaths) -> Result<PromQlFile, AppError> {
    read_toml_or_default(&paths.promql_toml_path())
}

/// Atomically saves PromQL snippets to `paths.promql_toml_path()`.
pub fn save_promql_snippets_atomic(
    paths: &StandardPaths,
    file: &PromQlFile,
) -> Result<(), AppError> {
    write_toml_atomic(&paths.promql_toml_path(), file)
}

/// Canonical `kv_state` key storing serialized per-cluster UI workspace state (`F-02.6`, `F-03.5`).
#[must_use]
pub fn ui_workspace_state_kv_key(cluster_id: &ClusterId) -> String {
    format!("ui_workspace_state:{}", cluster_id.as_str())
}

/// Inserts or updates a keymap binding in-place by normalized `action`, preserving deterministic
/// ordering for atomic `keymaps.toml` persistence (`F-02.4`).
pub fn upsert_keymap_binding(bindings: &mut Vec<KeymapEntry>, binding: KeymapEntry) {
    let action = binding.action.trim();
    let chord = binding.chord.trim();
    if action.is_empty() || chord.is_empty() {
        return;
    }
    let normalized = KeymapEntry {
        action: action.to_owned(),
        chord: chord.to_owned(),
    };
    if let Some(existing) = bindings.iter_mut().find(|b| b.action == normalized.action) {
        *existing = normalized;
    } else {
        bindings.push(normalized);
    }
}

/// Loads custom keyboard shortcuts from `paths.keymaps_toml_path()`, defaulting to empty.
pub fn load_keymaps_or_default(paths: &StandardPaths) -> Result<KeymapsFile, AppError> {
    read_toml_or_default(&paths.keymaps_toml_path())
}

/// Atomically saves custom keyboard shortcuts to `paths.keymaps_toml_path()`.
pub fn save_keymaps_atomic(paths: &StandardPaths, file: &KeymapsFile) -> Result<(), AppError> {
    write_toml_atomic(&paths.keymaps_toml_path(), file)
}

/// Loads custom guardrail policy packs from `paths.policies_toml_path()`, defaulting to empty.
pub fn load_policies_or_default(paths: &StandardPaths) -> Result<PoliciesFile, AppError> {
    read_toml_or_default(&paths.policies_toml_path())
}

/// Atomically saves custom guardrail policy packs to `paths.policies_toml_path()`.
pub fn save_policies_atomic(paths: &StandardPaths, file: &PoliciesFile) -> Result<(), AppError> {
    write_toml_atomic(&paths.policies_toml_path(), file)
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
            allow_non_loopback: false,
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

    #[test]
    fn sqlite_v1_to_v2_migration_preserves_v1_data_and_supports_v2_crud() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("legacy_v1.db");

        // Seed a realistic schema v1 database directly via rusqlite.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE saved_port_forwards (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    local_host TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    friendly_alias TEXT,
                    auto_reconnect INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE sanitizer_suppressions (
                    cluster_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    object_uid TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at_epoch_ms INTEGER NOT NULL,
                    PRIMARY KEY (cluster_id, rule_id, object_uid)
                );
                CREATE TABLE audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cluster_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    object_ref TEXT NOT NULL,
                    diff_summary TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL
                );
                CREATE TABLE kv_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at_epoch_ms INTEGER NOT NULL
                );
                INSERT INTO audit_log (cluster_id, action, object_ref, diff_summary, created_at_epoch_ms)
                VALUES ('prod-1', 'restart', 'default/api', 'restarted', 1700000000);
                PRAGMA user_version = 1;
                ",
            )
            .unwrap();
        }

        // Opening via LocalStore must upgrade v1 -> v2 while preserving audit_log.
        let store = LocalStore::open_path(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 2);

        let cid = ClusterId::from("prod-1");
        let existing_audit = store.list_audit_entries(Some(&cid), 10).unwrap();
        assert_eq!(existing_audit.len(), 1);
        assert_eq!(existing_audit[0].object_ref, "default/api");

        // Timeline events CRUD + prune
        let events = vec![
            ChangeTimelineEntry {
                id: "ev-1".to_owned(),
                cluster_id: cid.clone(),
                namespace: Some("payments".to_owned()),
                target_uid: Some(ResourceUid::from("uid-1")),
                target_name: "checkout-api".to_owned(),
                kind: ChangeTimelineKind::Rollout,
                timestamp_epoch_ms: 1_750_000_100,
                summary: "Image bumped v1 -> v2".to_owned(),
                detail: Some("image: api:v2".to_owned()),
                health: HealthLevel::Healthy,
            },
            ChangeTimelineEntry {
                id: "ev-2".to_owned(),
                cluster_id: cid.clone(),
                namespace: Some("default".to_owned()),
                target_uid: None,
                target_name: "worker-1".to_owned(),
                kind: ChangeTimelineKind::KubernetesEvent,
                timestamp_epoch_ms: 1_750_000_500,
                summary: "OOMKilled".to_owned(),
                detail: None,
                health: HealthLevel::Error,
            },
        ];
        assert_eq!(store.upsert_timeline_events(&events).unwrap(), 2);
        let all_tl = store.list_timeline_events(&cid, None, None, 20).unwrap();
        assert_eq!(all_tl.len(), 2);
        assert_eq!(all_tl[0].id, "ev-2");
        let ns_tl = store
            .list_timeline_events(&cid, Some("payments"), None, 20)
            .unwrap();
        assert_eq!(ns_tl.len(), 1);
        assert_eq!(ns_tl[0].kind, ChangeTimelineKind::Rollout);
        assert_eq!(
            store.prune_timeline_events_before(1_750_000_200).unwrap(),
            1
        );
        assert_eq!(
            store
                .list_timeline_events(&cid, None, None, 20)
                .unwrap()
                .len(),
            1
        );

        // Config snapshots CRUD
        let snap_meta = ConfigSnapshotMeta {
            id: "snap-1".to_owned(),
            cluster_id: cid.clone(),
            label: "Pre-upgrade baseline".to_owned(),
            resource_count: 42,
            created_at_epoch_ms: 1_750_001_000,
        };
        store
            .save_config_snapshot(&snap_meta, r#"{"resources":[]}"#)
            .unwrap();
        let listed = store.list_config_snapshots(&cid, 10).unwrap();
        assert_eq!(listed, vec![snap_meta.clone()]);
        let fetched = store.get_config_snapshot("snap-1").unwrap().unwrap();
        assert_eq!(fetched.0, snap_meta);
        assert_eq!(fetched.1, r#"{"resources":[]}"#);
        store.delete_config_snapshot("snap-1").unwrap();
        assert!(store.get_config_snapshot("snap-1").unwrap().is_none());

        // App projects CRUD
        let project = AppProject {
            id: "proj-payments".to_owned(),
            name: "Payments".to_owned(),
            description: "Checkout & billing workloads".to_owned(),
            color_hex: Some("#3b82f6".to_owned()),
            selectors: vec![AppProjectSelector {
                cluster_id: cid,
                namespaces: vec!["payments".to_owned(), "billing".to_owned()],
                label_selector: Some("team=payments".to_owned()),
            }],
            created_at_epoch_ms: 1_750_002_000,
            updated_at_epoch_ms: 1_750_002_000,
        };
        store.upsert_app_project(&project).unwrap();
        assert_eq!(store.list_app_projects().unwrap(), vec![project]);
        store.delete_app_project("proj-payments").unwrap();
        assert!(store.list_app_projects().unwrap().is_empty());
    }

    #[test]
    fn typed_toml_files_round_trip_for_plugins_promql_keymaps_and_policies() {
        use clustivo_types::{
            MetricUnit, PluginScope, PolicyRule, PolicyRuleKind, SanitizerSeverity,
        };

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let plugins = PluginsFile {
            plugins: vec![PluginActionDef {
                id: "neat".to_owned(),
                name: "kubectl neat".to_owned(),
                description: "Strip noisy fields".to_owned(),
                shortcut: Some("ctrl+n".to_owned()),
                scope: PluginScope::Resource,
                kinds: vec!["Pod".to_owned()],
                command: "kubectl".to_owned(),
                args: vec!["neat".to_owned()],
                confirm: false,
                background: false,
                read_only_safe: false,
            }],
        };
        save_plugins_atomic(&paths, &plugins).unwrap();
        assert_eq!(load_plugins_or_default(&paths).unwrap(), plugins);

        let promql = PromQlFile {
            snippets: vec![SavedPromQlSnippet {
                id: "cfs".to_owned(),
                name: "CPU Throttling %".to_owned(),
                category: "CPU".to_owned(),
                query: "rate(container_cpu_cfs_throttled_periods_total[5m])".to_owned(),
                description: "CFS throttling ratio".to_owned(),
                unit: MetricUnit::Percent,
            }],
        };
        save_promql_snippets_atomic(&paths, &promql).unwrap();
        assert_eq!(load_promql_snippets_or_default(&paths).unwrap(), promql);

        let keymaps = KeymapsFile {
            keymaps: vec![KeymapEntry {
                action: "open_palette".to_owned(),
                chord: "mod+k".to_owned(),
            }],
        };
        save_keymaps_atomic(&paths, &keymaps).unwrap();
        assert_eq!(load_keymaps_or_default(&paths).unwrap(), keymaps);

        let policies = PoliciesFile {
            packs: vec![PolicyPack {
                id: "corp-baseline".to_owned(),
                name: "Corporate Baseline".to_owned(),
                version: "1.0.0".to_owned(),
                enabled: true,
                rules: vec![PolicyRule {
                    id: "CORP-001".to_owned(),
                    name: "Require owner label".to_owned(),
                    description: "Every workload must specify team owner".to_owned(),
                    severity: SanitizerSeverity::Warn,
                    kind: PolicyRuleKind::RequireLabel,
                    target_kinds: vec!["Deployment".to_owned()],
                    param: "team".to_owned(),
                    remediation: "Add metadata.labels.team".to_owned(),
                }],
            }],
        };
        save_policies_atomic(&paths, &policies).unwrap();
        assert_eq!(load_policies_or_default(&paths).unwrap(), policies);
    }

    #[test]
    fn ui_workspace_state_kv_and_keymap_upsert_helpers_work_cleanly() {
        let store = LocalStore::open_in_memory().unwrap();
        let cid = ClusterId::from("prod-us");
        assert_eq!(store.load_ui_workspace_state(&cid).unwrap(), None);

        let payload = r#"{"tabs":["pods","deploy"],"col_widths":{"name":260}}"#;
        store
            .save_ui_workspace_state(&cid, payload, 1_750_000_000)
            .unwrap();
        assert_eq!(
            store.load_ui_workspace_state(&cid).unwrap().as_deref(),
            Some(payload)
        );
        store
            .delete_kv_json(&ui_workspace_state_kv_key(&cid))
            .unwrap();
        assert_eq!(store.load_ui_workspace_state(&cid).unwrap(), None);

        let mut bindings = Vec::new();
        upsert_keymap_binding(
            &mut bindings,
            KeymapEntry {
                action: "open_palette".to_owned(),
                chord: "ctrl+k".to_owned(),
            },
        );
        upsert_keymap_binding(
            &mut bindings,
            KeymapEntry {
                action: "open_palette".to_owned(),
                chord: "mod+p".to_owned(),
            },
        );
        upsert_keymap_binding(
            &mut bindings,
            KeymapEntry {
                action: "  ".to_owned(),
                chord: "x".to_owned(),
            },
        );
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].chord, "mod+p");
    }

    #[cfg(unix)]
    #[test]
    fn unix_local_store_and_write_toml_atomic_enforce_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let store = LocalStore::open(&paths).unwrap();
        // Force a write so WAL/SHM sidecar files are materialized.
        store
            .record_audit(
                &ClusterId::from("prod-perm"),
                "scale",
                "default/web",
                "replicas 1 -> 2",
                1_750_000_000,
            )
            .unwrap();
        // Re-open to ensure existing DB + WAL/SHM sidecars are clamped to 0600 as well.
        drop(store);
        let _reopened = LocalStore::open(&paths).unwrap();

        for dir in [
            &paths.config_dir,
            &paths.data_dir,
            &paths.state_dir,
            &paths.cache_dir,
        ] {
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "directory `{}` must be 0o700, got {:o}",
                dir.display(),
                mode
            );
        }

        let db_path = paths.sqlite_db_path();
        let db_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "clustivo.db must be 0o600");

        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = std::path::PathBuf::from(sidecar);
            if sidecar_path.exists() {
                let mode = fs::metadata(&sidecar_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "SQLite sidecar `{}` must be 0o600, got {:o}",
                    sidecar_path.display(),
                    mode
                );
            }
        }

        let cfg = AppConfig::default();
        save_config_atomic(&paths, &cfg).unwrap();
        let cfg_mode = fs::metadata(paths.config_toml_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600, "config.toml must be 0o600");
    }

    #[test]
    fn wal_reader_pool_allows_concurrent_reads_while_writer_locked_and_checkpoints_wal() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("concurrent_wal.db");
        let store = Arc::new(LocalStore::open_path(&db_path).unwrap());
        assert_eq!(store.reader_pool_size(), WAL_READER_POOL_SIZE);

        let cid = ClusterId::from("prod-wal");
        store
            .record_audit(&cid, "apply", "default/cm", "updated", 1_750_000_000)
            .unwrap();
        store
            .set_kv_json("concurrent_key", r#"{"ok":true}"#, 1_750_000_001)
            .unwrap();

        // Hold the writer mutex while 4 reader threads execute queries concurrently;
        // if reads went through the writer mutex, all threads would deadlock on the barrier.
        let writer_guard = store.conn.lock().unwrap();
        let barrier = Arc::new(Barrier::new(WAL_READER_POOL_SIZE));
        let mut handles = Vec::new();
        for _ in 0..WAL_READER_POOL_SIZE {
            let store_clone = Arc::clone(&store);
            let barrier_clone = Arc::clone(&barrier);
            let cid_clone = cid.clone();
            handles.push(std::thread::spawn(move || {
                barrier_clone.wait();
                let audits = store_clone
                    .list_audit_entries(Some(&cid_clone), 10)
                    .unwrap();
                assert_eq!(audits.len(), 1);
                assert_eq!(
                    store_clone
                        .get_kv_json("concurrent_key")
                        .unwrap()
                        .as_deref(),
                    Some(r#"{"ok":true}"#)
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        drop(writer_guard);

        // Verify WAL checkpoint succeeds on both file-backed and in-memory stores.
        store.checkpoint_wal().unwrap();

        let mem_store = LocalStore::open_in_memory().unwrap();
        assert_eq!(mem_store.reader_pool_size(), 0);
        mem_store
            .set_kv_json("mem_key", "123", 1_750_000_002)
            .unwrap();
        assert_eq!(
            mem_store.get_kv_json("mem_key").unwrap().as_deref(),
            Some("123")
        );
        mem_store.checkpoint_wal().unwrap();
    }
}

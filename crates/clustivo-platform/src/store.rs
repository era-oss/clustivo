//! Bundled SQLite WAL local store with monotonic schema migrations + atomic TOML persistence.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Condvar, Mutex};

use clustivo_types::{
    AppConfig, AppError, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin,
    AppErrorSessionFilter, AppErrorSeverity, AppErrorSource, AppProject, AppProjectSelector,
    BillingImportSummary, BillingProviderKind, BillingReconciliationReport, ChangeTimelineEntry,
    ChangeTimelineKind, ClusterId, ConfigSnapshotMeta, CustomGvkViewConfig, CustomThemeSpec,
    ErrorKind, FavoriteResourceRef, HealthLevel, KeymapEntry, PluginActionDef, PolicyPack,
    PortForwardId, PortForwardSpec, PortForwardTarget, ResourceUid, SavedPromQlSnippet,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::paths::{StandardPaths, enforce_private_file_permissions, ensure_private_dir};

/// Monotonic SQLite schema version stored in `PRAGMA user_version`.
pub const LATEST_SCHEMA_VERSION: u32 = 4;

/// Maximum number of persisted rows retained in `app_error_logs`.
pub const MAX_STORED_APP_ERROR_LOGS: usize = 2_000;

/// Sliding window (milliseconds) for collapsing identical burst error log records.
pub const APP_ERROR_BURST_WINDOW_MS: i64 = 60_000;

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
    pub impersonated_as: Option<String>,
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

    /// Opens an existing `paths.sqlite_db_path()` strictly read-only with zero directory creation,
    /// chmod, migrations, or write handles (ideal for GUI diagnostic polling).
    pub fn open_read_only(paths: &StandardPaths) -> Result<Self, AppError> {
        Self::open_read_only_path(&paths.sqlite_db_path())
    }

    /// Opens an existing SQLite database at `db_path` strictly read-only (`SQLITE_OPEN_READ_ONLY
    /// | SQLITE_OPEN_NO_MUTEX`, `PRAGMA query_only = ON`).
    pub fn open_read_only_path(db_path: &Path) -> Result<Self, AppError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags)
            .map_err(|e| AppError::storage(format!("failed opening sqlite db read-only: {e}")))?;
        conn.execute_batch(
            "
            PRAGMA query_only = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )
        .map_err(|e| AppError::storage(format!("sqlite read-only pragma setup failed: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
            readers: None,
        })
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

    /// Flushes and truncates the SQLite WAL file (`PRAGMA wal_checkpoint(TRUNCATE)`) after
    /// refreshing planner statistics (`PRAGMA optimize;`) for graceful application shutdown
    /// (`CONC-06`, `CONC-23`).
    pub fn checkpoint_wal(&self) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute_batch("PRAGMA optimize;")
            .map_err(|e| AppError::storage(format!("sqlite optimize failed: {e}")))?;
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

    /// Runs `PRAGMA optimize;` so SQLite updates planner statistics for hot indexes.
    pub fn optimize(&self) -> Result<(), AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute_batch("PRAGMA optimize;")
            .map_err(|e| AppError::storage(format!("sqlite optimize failed: {e}")))?;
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
            PRAGMA temp_store = MEMORY;
            PRAGMA wal_autocheckpoint = 1000;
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

        if current_version < 3 {
            let tx = conn
                .transaction()
                .map_err(|e| AppError::storage(format!("migration v3 tx start failed: {e}")))?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS app_error_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_epoch_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    error_kind TEXT,
                    error_code TEXT,
                    os_errno INTEGER,
                    cluster_id TEXT,
                    message TEXT NOT NULL,
                    detail TEXT,
                    callsite TEXT,
                    thread_name TEXT,
                    span_trace_json TEXT NOT NULL DEFAULT '[]',
                    session_id TEXT,
                    app_version TEXT,
                    schema_version INTEGER,
                    origin TEXT NOT NULL DEFAULT 'live',
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    first_seen_epoch_ms INTEGER,
                    last_seen_epoch_ms INTEGER,
                    fingerprint TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_app_error_logs_time
                    ON app_error_logs (timestamp_epoch_ms DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_app_error_logs_sev_src
                    ON app_error_logs (severity, source, timestamp_epoch_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_app_error_logs_fingerprint_time
                    ON app_error_logs (fingerprint, timestamp_epoch_ms DESC);

                PRAGMA user_version = 3;
                ",
            )
            .map_err(|e| AppError::storage(format!("schema v3 migration failed: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::storage(format!("schema v3 commit failed: {e}")))?;
        }

        if current_version < 4 {
            let tx = conn
                .transaction()
                .map_err(|e| AppError::storage(format!("migration v4 tx start failed: {e}")))?;
            let has_impersonated_as: bool = {
                let mut stmt = tx
                    .prepare("PRAGMA table_info(audit_log)")
                    .map_err(|e| AppError::storage(format!("audit_log table_info failed: {e}")))?;
                let cols = stmt
                    .query_map([], |row| row.get::<_, String>(1))
                    .map_err(|e| AppError::storage(format!("audit_log column scan failed: {e}")))?;
                let mut found = false;
                for col in cols {
                    let name = col.map_err(|e| {
                        AppError::storage(format!("audit_log column read failed: {e}"))
                    })?;
                    if name == "impersonated_as" {
                        found = true;
                        break;
                    }
                }
                found
            };
            if !has_impersonated_as {
                tx.execute_batch("ALTER TABLE audit_log ADD COLUMN impersonated_as TEXT;")
                    .map_err(|e| {
                        AppError::storage(format!(
                            "schema v4 migration (audit_log.impersonated_as) failed: {e}"
                        ))
                    })?;
            }
            tx.execute_batch("PRAGMA user_version = 4;")
                .map_err(|e| AppError::storage(format!("schema v4 version bump failed: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::storage(format!("schema v4 commit failed: {e}")))?;
        }

        // Additive idempotent table for object-level ★ Favorites watchlist (`FL-05`),
        // created without bumping `user_version` so existing v3 DBs & daemons remain compatible.
        // Also ensure composite index exists for namespace-filtered timeline queries.
        conn.execute_batch(
            "
            CREATE INDEX IF NOT EXISTS idx_audit_log_time
                ON audit_log (created_at_epoch_ms DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_timeline_events_time
                ON timeline_events (timestamp_epoch_ms);
            CREATE INDEX IF NOT EXISTS idx_timeline_events_cluster_ns_time
                ON timeline_events (cluster_id, namespace, timestamp_epoch_ms DESC);
            CREATE TABLE IF NOT EXISTS favorite_resources (
                cluster_id TEXT NOT NULL,
                group_name TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL,
                plural TEXT NOT NULL DEFAULT '',
                namespace TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                label_note TEXT,
                pinned_at_epoch_ms INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (cluster_id, group_name, kind, namespace, name)
            );
            CREATE INDEX IF NOT EXISTS idx_favorite_resources_cluster
                ON favorite_resources (cluster_id, pinned_at_epoch_ms DESC);
            CREATE TABLE IF NOT EXISTS billing_imports (
                import_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                provider TEXT NOT NULL,
                source_filename TEXT NOT NULL,
                currency TEXT NOT NULL DEFAULT 'USD',
                period_start TEXT,
                period_end TEXT,
                total_rows_parsed INTEGER NOT NULL DEFAULT 0,
                skipped_rows INTEGER NOT NULL DEFAULT 0,
                total_billed_usd REAL NOT NULL DEFAULT 0.0,
                tagged_billed_usd REAL NOT NULL DEFAULT 0.0,
                untagged_or_orphan_usd REAL NOT NULL DEFAULT 0.0,
                imported_at_epoch_ms INTEGER NOT NULL,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_billing_imports_time
                ON billing_imports (imported_at_epoch_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_app_error_logs_cluster_time
                ON app_error_logs (cluster_id, timestamp_epoch_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_app_error_logs_time_sev
                ON app_error_logs (timestamp_epoch_ms, severity);
            CREATE INDEX IF NOT EXISTS idx_app_error_logs_time_cluster_nonnull
                ON app_error_logs (timestamp_epoch_ms, cluster_id) WHERE cluster_id IS NOT NULL;
            ",
        )
        .map_err(|e| AppError::storage(format!("additive table setup failed: {e}")))?;

        Ok(())
    }

    /// Lists all persisted object-level `★ Favorites` ordered newest-first (`FL-05`).
    pub fn list_favorites(
        &self,
        cluster_id: Option<&ClusterId>,
    ) -> Result<Vec<FavoriteResourceRef>, AppError> {
        self.with_read_conn(|conn| {
            let mut out = Vec::new();
            let map_row = |row: &rusqlite::Row<'_>| {
                let ns_raw: String = row.get(5)?;
                Ok(FavoriteResourceRef {
                    cluster_id: ClusterId::from(row.get::<_, String>(0)?),
                    group: row.get(1)?,
                    version: row.get(2)?,
                    kind: row.get(3)?,
                    plural: row.get(4)?,
                    namespace: (!ns_raw.is_empty()).then_some(ns_raw),
                    name: row.get(6)?,
                    label_note: row.get(7)?,
                    pinned_at_epoch_ms: row.get(8)?,
                })
            };
            if let Some(cid) = cluster_id {
                let mut stmt = conn
                    .prepare(
                        "SELECT cluster_id, group_name, version, kind, plural, namespace, name, label_note, pinned_at_epoch_ms
                         FROM favorite_resources
                         WHERE cluster_id = ?1
                         ORDER BY pinned_at_epoch_ms DESC, kind ASC, namespace ASC, name ASC",
                    )
                    .map_err(|e| AppError::storage(format!("favorites query prepare failed: {e}")))?;
                let rows = stmt
                    .query_map(params![cid.as_str()], map_row)
                    .map_err(|e| AppError::storage(format!("favorites query failed: {e}")))?;
                for row in rows {
                    out.push(
                        row.map_err(|e| AppError::storage(format!("favorites row decode failed: {e}")))?,
                    );
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT cluster_id, group_name, version, kind, plural, namespace, name, label_note, pinned_at_epoch_ms
                         FROM favorite_resources
                         ORDER BY pinned_at_epoch_ms DESC, cluster_id ASC, kind ASC, namespace ASC, name ASC",
                    )
                    .map_err(|e| AppError::storage(format!("favorites query prepare failed: {e}")))?;
                let rows = stmt
                    .query_map([], map_row)
                    .map_err(|e| AppError::storage(format!("favorites query failed: {e}")))?;
                for row in rows {
                    out.push(
                        row.map_err(|e| AppError::storage(format!("favorites row decode failed: {e}")))?,
                    );
                }
            }
            Ok(out)
        })
    }

    /// Toggles an object-level `★ Favorite` pin in SQLite and returns `(is_now_favorite, all_favorites)` (`FL-05`).
    pub fn toggle_favorite(
        &self,
        fav: &FavoriteResourceRef,
    ) -> Result<(bool, Vec<FavoriteResourceRef>), AppError> {
        let is_now_fav = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
            let ns = fav.namespace.as_deref().unwrap_or("");
            let deleted = conn
                .execute(
                    "DELETE FROM favorite_resources
                     WHERE cluster_id = ?1 AND group_name = ?2 AND kind = ?3 AND namespace = ?4 AND name = ?5",
                    params![fav.cluster_id.as_str(), &fav.group, &fav.kind, ns, &fav.name],
                )
                .map_err(|e| AppError::storage(format!("favorite delete failed: {e}")))?;
            if deleted > 0 {
                false
            } else {
                conn.execute(
                    "INSERT OR REPLACE INTO favorite_resources
                     (cluster_id, group_name, version, kind, plural, namespace, name, label_note, pinned_at_epoch_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        fav.cluster_id.as_str(),
                        &fav.group,
                        &fav.version,
                        &fav.kind,
                        &fav.plural,
                        ns,
                        &fav.name,
                        &fav.label_note,
                        fav.pinned_at_epoch_ms,
                    ],
                )
                .map_err(|e| AppError::storage(format!("favorite insert failed: {e}")))?;
                true
            }
        };
        let all = self.list_favorites(None)?;
        Ok((is_now_fav, all))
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
        self.record_audit_with_impersonation(
            cluster_id,
            action,
            object_ref,
            diff_summary,
            created_at_epoch_ms,
            None,
        )
    }

    /// Appends a mutation audit entry capturing an optional RBAC impersonation identity (`P0-1`).
    pub fn record_audit_with_impersonation(
        &self,
        cluster_id: &ClusterId,
        action: &str,
        object_ref: &str,
        diff_summary: &str,
        created_at_epoch_ms: i64,
        impersonated_as: Option<&str>,
    ) -> Result<i64, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "INSERT INTO audit_log (cluster_id, action, object_ref, diff_summary, created_at_epoch_ms, impersonated_as)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cluster_id.as_str(),
                action,
                object_ref,
                diff_summary,
                created_at_epoch_ms,
                impersonated_as,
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
                    .prepare_cached(
                        "SELECT id, cluster_id, action, object_ref, diff_summary, created_at_epoch_ms, impersonated_as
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
                    .prepare_cached(
                        "SELECT id, cluster_id, action, object_ref, diff_summary, created_at_epoch_ms, impersonated_as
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
                    .prepare_cached(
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
                    .prepare_cached(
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

    // --- Schema v3: Application Error Logs & Diagnostics ---

    /// Inserts an [`AppErrorLogEntry`] into `app_error_logs` or collapses it into a matching
    /// burst record from the same session within [`APP_ERROR_BURST_WINDOW_MS`] (60 s),
    /// enforcing the [`MAX_STORED_APP_ERROR_LOGS`] (2,000-row) retention cap.
    pub fn insert_or_collapse_app_error_log(
        &self,
        entry: &AppErrorLogEntry,
    ) -> Result<AppErrorLogEntry, AppError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let tx = conn
            .transaction()
            .map_err(|e| AppError::storage(format!("app_error_logs tx start failed: {e}")))?;

        let fingerprint = compute_app_error_fingerprint(entry);
        let window_start = entry
            .timestamp_epoch_ms
            .saturating_sub(APP_ERROR_BURST_WINDOW_MS);
        let window_end = entry
            .timestamp_epoch_ms
            .saturating_add(APP_ERROR_BURST_WINDOW_MS);

        let existing: Option<AppErrorLogEntry> = tx
            .query_row(
                "SELECT id, timestamp_epoch_ms, severity, source, target, error_kind, error_code,
                        os_errno, cluster_id, message, detail, callsite, thread_name,
                        span_trace_json, session_id, app_version, schema_version, origin,
                        occurrence_count, first_seen_epoch_ms, last_seen_epoch_ms
                 FROM app_error_logs
                 WHERE fingerprint = ?1
                   AND session_id IS ?2
                   AND timestamp_epoch_ms BETWEEN ?3 AND ?4
                 ORDER BY timestamp_epoch_ms DESC, id DESC
                 LIMIT 1",
                params![
                    fingerprint,
                    entry.session_id.as_deref(),
                    window_start,
                    window_end
                ],
                map_app_error_log_row,
            )
            .optional()
            .map_err(|e| AppError::storage(format!("app_error_logs burst lookup failed: {e}")))?;

        let saved = if let Some(mut prev) = existing {
            let add_count = entry.occurrence_count.max(1);
            prev.occurrence_count = prev.occurrence_count.saturating_add(add_count);
            let prev_first = prev.first_seen_epoch_ms.unwrap_or(prev.timestamp_epoch_ms);
            let incoming_first = entry
                .first_seen_epoch_ms
                .unwrap_or(entry.timestamp_epoch_ms);
            let prev_last = prev.last_seen_epoch_ms.unwrap_or(prev.timestamp_epoch_ms);
            let incoming_last = entry.last_seen_epoch_ms.unwrap_or(entry.timestamp_epoch_ms);
            prev.first_seen_epoch_ms = Some(prev_first.min(incoming_first));
            prev.last_seen_epoch_ms = Some(prev_last.max(incoming_last));
            prev.timestamp_epoch_ms = prev.timestamp_epoch_ms.max(entry.timestamp_epoch_ms);

            if prev.error_kind.is_none() {
                prev.error_kind = entry.error_kind;
            }
            if prev.error_code.is_none() {
                prev.error_code.clone_from(&entry.error_code);
            }
            if prev.os_errno.is_none() {
                prev.os_errno = entry.os_errno;
            }
            if prev.callsite.is_none() {
                prev.callsite.clone_from(&entry.callsite);
            }
            if prev.thread_name.is_none() {
                prev.thread_name.clone_from(&entry.thread_name);
            }
            if prev.span_trace.is_empty() && !entry.span_trace.is_empty() {
                prev.span_trace.clone_from(&entry.span_trace);
            }
            if prev.app_version.is_none() {
                prev.app_version.clone_from(&entry.app_version);
            }
            if prev.schema_version.is_none() {
                prev.schema_version = entry.schema_version.or(Some(LATEST_SCHEMA_VERSION));
            }
            prev.detail = merge_burst_detail(prev.detail.as_deref(), entry.detail.as_deref());

            let error_kind_str = prev.error_kind.map(error_kind_to_str);
            let span_trace_json = serde_json::to_string(&prev.span_trace)?;
            tx.execute(
                "UPDATE app_error_logs
                 SET timestamp_epoch_ms = ?1,
                     error_kind = ?2,
                     error_code = ?3,
                     os_errno = ?4,
                     detail = ?5,
                     callsite = ?6,
                     thread_name = ?7,
                     span_trace_json = ?8,
                     app_version = ?9,
                     schema_version = ?10,
                     occurrence_count = ?11,
                     first_seen_epoch_ms = ?12,
                     last_seen_epoch_ms = ?13
                 WHERE id = ?14",
                params![
                    prev.timestamp_epoch_ms,
                    error_kind_str,
                    prev.error_code.as_deref(),
                    prev.os_errno,
                    prev.detail.as_deref(),
                    prev.callsite.as_deref(),
                    prev.thread_name.as_deref(),
                    span_trace_json,
                    prev.app_version.as_deref(),
                    prev.schema_version.map(i64::from),
                    i64::from(prev.occurrence_count),
                    prev.first_seen_epoch_ms,
                    prev.last_seen_epoch_ms,
                    i64::try_from(prev.id).unwrap_or(0),
                ],
            )
            .map_err(|e| AppError::storage(format!("app_error_logs burst update failed: {e}")))?;
            prev
        } else {
            let mut next = entry.clone();
            next.occurrence_count = next.occurrence_count.max(1);
            next.first_seen_epoch_ms =
                Some(next.first_seen_epoch_ms.unwrap_or(next.timestamp_epoch_ms));
            next.last_seen_epoch_ms =
                Some(next.last_seen_epoch_ms.unwrap_or(next.timestamp_epoch_ms));
            if next.schema_version.is_none() {
                next.schema_version = Some(LATEST_SCHEMA_VERSION);
            }
            let error_kind_str = next.error_kind.map(error_kind_to_str);
            let span_trace_json = serde_json::to_string(&next.span_trace)?;

            tx.execute(
                "INSERT INTO app_error_logs (
                    timestamp_epoch_ms, severity, source, target, error_kind, error_code,
                    os_errno, cluster_id, message, detail, callsite, thread_name,
                    span_trace_json, session_id, app_version, schema_version, origin,
                    occurrence_count, first_seen_epoch_ms, last_seen_epoch_ms, fingerprint
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16, ?17,
                    ?18, ?19, ?20, ?21
                 )",
                params![
                    next.timestamp_epoch_ms,
                    next.severity.as_db_str(),
                    next.source.as_str(),
                    next.target,
                    error_kind_str,
                    next.error_code.as_deref(),
                    next.os_errno,
                    next.cluster_id.as_ref().map(ClusterId::as_str),
                    next.message,
                    next.detail.as_deref(),
                    next.callsite.as_deref(),
                    next.thread_name.as_deref(),
                    span_trace_json,
                    next.session_id.as_deref(),
                    next.app_version.as_deref(),
                    next.schema_version.map(i64::from),
                    next.origin.as_str(),
                    i64::from(next.occurrence_count),
                    next.first_seen_epoch_ms,
                    next.last_seen_epoch_ms,
                    fingerprint,
                ],
            )
            .map_err(|e| AppError::storage(format!("app_error_logs insert failed: {e}")))?;

            next.id = u64::try_from(tx.last_insert_rowid()).unwrap_or(0);

            let max_rows = i64::try_from(MAX_STORED_APP_ERROR_LOGS).unwrap_or(2_000);
            // Check existence at OFFSET max_rows via rowid B-tree before running the full
            // retention DELETE so inserts below the cap skip temp-table deletion while still
            // enforcing the exact cap immediately even after direct SQL inserts.
            let has_excess: bool = tx
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM app_error_logs LIMIT 1 OFFSET ?1)")
                .and_then(|mut stmt| stmt.query_row(params![max_rows], |row| row.get(0)))
                .map_err(|e| {
                    AppError::storage(format!("app_error_logs retention check failed: {e}"))
                })?;
            if has_excess {
                tx.prepare_cached(
                    "DELETE FROM app_error_logs
                     WHERE id IN (
                         SELECT id FROM app_error_logs
                         ORDER BY timestamp_epoch_ms DESC, id DESC
                         LIMIT -1 OFFSET ?1
                     )",
                )
                .and_then(|mut stmt| stmt.execute(params![max_rows]))
                .map_err(|e| {
                    AppError::storage(format!("app_error_logs retention prune failed: {e}"))
                })?;
            }
            next
        };

        tx.commit()
            .map_err(|e| AppError::storage(format!("app_error_logs tx commit failed: {e}")))?;
        Ok(saved)
    }

    /// Queries persisted application error logs on the WAL `ReaderPool`, returning
    /// `(matching_entries, total_stored_rows)`.
    pub fn list_app_error_logs(
        &self,
        filter: &AppErrorLogFilter,
        current_session_id: Option<&str>,
    ) -> Result<(Vec<AppErrorLogEntry>, usize), AppError> {
        self.with_read_conn(|conn| {
            let total_i64: i64 = conn
                .query_row("SELECT COUNT(*) FROM app_error_logs", [], |row| row.get(0))
                .map_err(|e| AppError::storage(format!("app_error_logs count failed: {e}")))?;
            let total_stored = usize::try_from(total_i64).unwrap_or(0);

            let mut clauses: Vec<String> = Vec::new();
            let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();
            if let Some(exact) = filter.exact_severity {
                clauses.push(format!("severity = ?{}", bind_values.len() + 1));
                bind_values.push(rusqlite::types::Value::Text(exact.as_db_str().to_owned()));
            }
            if let Some(min) = filter.min_severity {
                match min {
                    AppErrorSeverity::Info => {}
                    AppErrorSeverity::Warn => {
                        clauses.push(
                            "severity IN ('warn', 'warning', 'error', 'err', 'panic', 'fatal')"
                                .to_owned(),
                        );
                    }
                    AppErrorSeverity::Error => {
                        clauses.push("severity IN ('error', 'err', 'panic', 'fatal')".to_owned());
                    }
                    AppErrorSeverity::Panic => {
                        clauses.push("severity IN ('panic', 'fatal')".to_owned());
                    }
                }
            }
            if let Some(source) = filter.source {
                clauses.push(format!("source = ?{}", bind_values.len() + 1));
                bind_values.push(rusqlite::types::Value::Text(source.as_str().to_owned()));
            }
            if let Some(ref cid) = filter.cluster_id {
                clauses.push(format!("cluster_id = ?{}", bind_values.len() + 1));
                bind_values.push(rusqlite::types::Value::Text(cid.as_str().to_owned()));
            }
            match filter.session {
                AppErrorSessionFilter::All => {}
                AppErrorSessionFilter::CurrentSession => {
                    if let Some(cur) = current_session_id {
                        clauses.push(format!("session_id = ?{}", bind_values.len() + 1));
                        bind_values.push(rusqlite::types::Value::Text(cur.to_owned()));
                    } else {
                        clauses.push("origin = 'live'".to_owned());
                    }
                }
                AppErrorSessionFilter::History => {
                    if let Some(cur) = current_session_id {
                        clauses.push(format!(
                            "(session_id IS NULL OR session_id != ?{})",
                            bind_values.len() + 1
                        ));
                        bind_values.push(rusqlite::types::Value::Text(cur.to_owned()));
                    } else {
                        clauses.push("origin != 'live'".to_owned());
                    }
                }
            }
            let has_search_query = filter
                .search_query
                .as_deref()
                .is_some_and(|q| !q.trim().is_empty());
            let limit = filter.limit.clamp(1, MAX_STORED_APP_ERROR_LOGS);
            let limit_sql = if has_search_query {
                String::new()
            } else {
                let placeholder = bind_values.len() + 1;
                bind_values.push(rusqlite::types::Value::Integer(
                    i64::try_from(limit).unwrap_or(2_000),
                ));
                format!(" LIMIT ?{placeholder}")
            };
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", clauses.join(" AND "))
            };
            let sql = format!(
                "SELECT id, timestamp_epoch_ms, severity, source, target, error_kind, error_code,
                        os_errno, cluster_id, message, detail, callsite, thread_name,
                        span_trace_json, session_id, app_version, schema_version, origin,
                        occurrence_count, first_seen_epoch_ms, last_seen_epoch_ms
                 FROM app_error_logs{where_sql}
                 ORDER BY timestamp_epoch_ms DESC, id DESC{limit_sql}"
            );

            let mut stmt = conn.prepare_cached(&sql).map_err(|e| {
                AppError::storage(format!("app_error_logs query prepare failed: {e}"))
            })?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(bind_values.iter()),
                    map_app_error_log_row,
                )
                .map_err(|e| AppError::storage(format!("app_error_logs query failed: {e}")))?;

            let mut out = Vec::new();
            for row in rows {
                let mut entry = row.map_err(|e| {
                    AppError::storage(format!("app_error_logs row decode failed: {e}"))
                })?;
                if entry.origin == AppErrorLogOrigin::Live
                    && current_session_id
                        .is_some_and(|cur| entry.session_id.as_deref() != Some(cur))
                {
                    entry.origin = AppErrorLogOrigin::Database;
                }
                if app_error_entry_matches_filter(&entry, filter, current_session_id) {
                    out.push(entry);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Ok((out, total_stored))
        })
    }

    /// Deletes persisted rows in `app_error_logs` (either up to `cleared_before_epoch_ms` or all).
    pub fn clear_app_error_logs(
        &self,
        cleared_before_epoch_ms: Option<i64>,
    ) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let deleted = if let Some(before) = cleared_before_epoch_ms {
            conn.execute(
                "DELETE FROM app_error_logs WHERE timestamp_epoch_ms <= ?1",
                params![before],
            )
            .map_err(|e| AppError::storage(format!("clear_app_error_logs failed: {e}")))?
        } else {
            conn.execute("DELETE FROM app_error_logs", [])
                .map_err(|e| AppError::storage(format!("clear_app_error_logs failed: {e}")))?
        };
        Ok(deleted)
    }

    /// Returns on-disk SQLite/WAL byte sizes and per-table row counts for Diagnostics & About views.
    pub fn storage_stats(&self) -> Result<LocalStoreStorageStats, AppError> {
        self.with_read_conn(|conn| {
            let db_path = conn.path().filter(|p| !p.is_empty()).map(str::to_owned);
            let db_bytes = db_path
                .as_deref()
                .and_then(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                .unwrap_or_else(|| {
                    let pages: i64 = conn
                        .query_row("PRAGMA page_count", [], |r| r.get(0))
                        .unwrap_or(0);
                    let page_size: i64 = conn
                        .query_row("PRAGMA page_size", [], |r| r.get(0))
                        .unwrap_or(0);
                    pages.max(0).saturating_mul(page_size.max(0)) as u64
                });
            let wal_bytes = db_path
                .as_deref()
                .and_then(|p| std::fs::metadata(format!("{p}-wal")).ok().map(|m| m.len()))
                .unwrap_or(0);
            let count_table = |table: &str| -> u64 {
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|n| n.max(0) as u64)
                .unwrap_or(0)
            };
            Ok(LocalStoreStorageStats {
                db_bytes,
                wal_bytes,
                audit_log_rows: count_table("audit_log"),
                timeline_event_rows: count_table("timeline_events"),
                app_error_log_rows: count_table("app_error_logs"),
                config_snapshot_rows: count_table("config_snapshots"),
                favorite_rows: count_table("favorite_resources"),
            })
        })
    }

    /// Returns aggregated severity and top-cluster counts for `app_error_logs` since
    /// `since_epoch_ms` (e.g. last 24 h burst overview).
    pub fn app_error_log_summary_since(
        &self,
        since_epoch_ms: i64,
    ) -> Result<AppErrorLogSummary, AppError> {
        self.with_read_conn(|conn| {
            let mut summary = AppErrorLogSummary::default();
            let mut sev_stmt = conn
                .prepare_cached(
                    "SELECT severity, COUNT(*) FROM app_error_logs
                     WHERE timestamp_epoch_ms >= ?1
                     GROUP BY severity",
                )
                .map_err(|e| AppError::storage(format!("error summary query failed: {e}")))?;
            let sev_rows = sev_stmt
                .query_map(params![since_epoch_ms], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.max(0) as u64,
                    ))
                })
                .map_err(|e| AppError::storage(format!("error summary query map failed: {e}")))?;
            for r in sev_rows {
                let (sev, cnt) =
                    r.map_err(|e| AppError::storage(format!("error summary row failed: {e}")))?;
                summary.total = summary.total.saturating_add(cnt);
                match sev.to_ascii_lowercase().as_str() {
                    "panic" => summary.panic_count = summary.panic_count.saturating_add(cnt),
                    "error" => summary.error_count = summary.error_count.saturating_add(cnt),
                    "warn" | "warning" => {
                        summary.warn_count = summary.warn_count.saturating_add(cnt);
                    }
                    _ => summary.info_count = summary.info_count.saturating_add(cnt),
                }
            }

            let mut cl_stmt = conn
                .prepare_cached(
                    "SELECT cluster_id, COUNT(*) AS cnt FROM app_error_logs
                     WHERE timestamp_epoch_ms >= ?1 AND cluster_id IS NOT NULL AND cluster_id != ''
                     GROUP BY cluster_id
                     ORDER BY cnt DESC, cluster_id ASC
                     LIMIT 10",
                )
                .map_err(|e| AppError::storage(format!("error cluster summary failed: {e}")))?;
            let cl_rows = cl_stmt
                .query_map(params![since_epoch_ms], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.max(0) as u64,
                    ))
                })
                .map_err(|e| AppError::storage(format!("error cluster summary map failed: {e}")))?;
            for r in cl_rows {
                summary.top_clusters.push(
                    r.map_err(|e| AppError::storage(format!("error cluster row failed: {e}")))?,
                );
            }
            Ok(summary)
        })
    }

    /// Persists a parsed [`BillingReconciliationReport`] into the additive `billing_imports` table
    /// (keeping `LATEST_SCHEMA_VERSION = 4`).
    ///
    /// Raw billing CSV contents are intentionally NOT persisted in SQLite.
    pub fn save_billing_import(
        &self,
        report: &BillingReconciliationReport,
    ) -> Result<(), AppError> {
        let s = &report.summary;
        if s.import_id.trim().is_empty() {
            return Err(AppError::validation("billing import_id must not be empty"));
        }
        let provider_str = serde_json::to_value(s.provider)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "auto_detect".to_owned());
        let report_json = serde_json::to_string(report)
            .map_err(|e| AppError::storage(format!("failed serializing billing report: {e}")))?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        conn.execute(
            "INSERT OR REPLACE INTO billing_imports (
                import_id, label, provider, source_filename, currency,
                period_start, period_end, total_rows_parsed, skipped_rows,
                total_billed_usd, tagged_billed_usd, untagged_or_orphan_usd,
                imported_at_epoch_ms, report_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                &s.import_id,
                &s.label,
                provider_str,
                &s.source_filename,
                &s.currency,
                &s.period_start,
                &s.period_end,
                i64::try_from(s.total_rows_parsed).unwrap_or(i64::MAX),
                i64::try_from(s.skipped_rows).unwrap_or(i64::MAX),
                s.total_billed_usd,
                s.tagged_billed_usd,
                s.untagged_or_orphan_usd,
                s.imported_at_epoch_ms,
                report_json,
            ],
        )
        .map_err(|e| AppError::storage(format!("save_billing_import failed: {e}")))?;
        Ok(())
    }

    /// Lists all persisted local Cloud Billing CSV import summaries, newest-first (`P2-2`).
    pub fn list_billing_imports(&self) -> Result<Vec<BillingImportSummary>, AppError> {
        self.with_read_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT import_id, label, provider, source_filename, currency,
                            period_start, period_end, total_rows_parsed, skipped_rows,
                            total_billed_usd, tagged_billed_usd, untagged_or_orphan_usd,
                            imported_at_epoch_ms
                     FROM billing_imports
                     ORDER BY imported_at_epoch_ms DESC, import_id ASC",
                )
                .map_err(|e| {
                    AppError::storage(format!("list_billing_imports prepare failed: {e}"))
                })?;
            let rows = stmt
                .query_map([], |row| {
                    let provider_raw: String = row.get(2)?;
                    let provider = serde_json::from_value::<BillingProviderKind>(
                        serde_json::Value::String(provider_raw),
                    )
                    .unwrap_or_default();
                    Ok(BillingImportSummary {
                        import_id: row.get(0)?,
                        label: row.get(1)?,
                        provider,
                        source_filename: row.get(3)?,
                        currency: row.get(4)?,
                        period_start: row.get(5)?,
                        period_end: row.get(6)?,
                        total_rows_parsed: row.get::<_, i64>(7)?.max(0) as u64,
                        skipped_rows: row.get::<_, i64>(8)?.max(0) as u64,
                        total_billed_usd: row.get(9)?,
                        tagged_billed_usd: row.get(10)?,
                        untagged_or_orphan_usd: row.get(11)?,
                        imported_at_epoch_ms: row.get(12)?,
                    })
                })
                .map_err(|e| {
                    AppError::storage(format!("list_billing_imports query failed: {e}"))
                })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| {
                    AppError::storage(format!("list_billing_imports row decode failed: {e}"))
                })?);
            }
            Ok(out)
        })
    }

    /// Loads a full persisted [`BillingReconciliationReport`] by `import_id` (`P2-2`).
    pub fn load_billing_import_report(
        &self,
        import_id: &str,
    ) -> Result<Option<BillingReconciliationReport>, AppError> {
        self.with_read_conn(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT report_json FROM billing_imports WHERE import_id = ?1",
                    params![import_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| {
                    AppError::storage(format!("load_billing_import_report query failed: {e}"))
                })?;
            match raw {
                Some(json) => {
                    let report = serde_json::from_str(&json).map_err(|e| {
                        AppError::storage(format!(
                            "load_billing_import_report JSON decode failed: {e}"
                        ))
                    })?;
                    Ok(Some(report))
                }
                None => Ok(None),
            }
        })
    }

    /// Deletes a persisted billing import by `import_id`. Returns `true` if a row was removed.
    pub fn delete_billing_import(&self, import_id: &str) -> Result<bool, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        let deleted = conn
            .execute(
                "DELETE FROM billing_imports WHERE import_id = ?1",
                params![import_id],
            )
            .map_err(|e| AppError::storage(format!("delete_billing_import failed: {e}")))?;
        Ok(deleted > 0)
    }

    /// Retains only the newest `max_rows` entries in `audit_log` (ordered by
    /// `created_at_epoch_ms DESC, id DESC`) and returns the number of rows deleted.
    pub fn prune_audit_log_excess(&self, max_rows: usize) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        if max_rows == 0 {
            return conn
                .execute("DELETE FROM audit_log", [])
                .map_err(|e| AppError::storage(format!("prune_audit_log_excess failed: {e}")));
        }
        let keep = i64::try_from(max_rows).unwrap_or(i64::MAX);
        conn.execute(
            "DELETE FROM audit_log
             WHERE id IN (
                 SELECT id FROM audit_log
                 ORDER BY created_at_epoch_ms DESC, id DESC
                 LIMIT -1 OFFSET ?1
             )",
            params![keep],
        )
        .map_err(|e| AppError::storage(format!("prune_audit_log_excess failed: {e}")))
    }

    /// Retains at most `keep_per_cluster` newest snapshots per `cluster_id` in
    /// `config_snapshots` (ordered by `created_at_epoch_ms DESC, id DESC`) and returns
    /// the number of rows deleted.
    pub fn prune_config_snapshots_per_cluster(
        &self,
        keep_per_cluster: usize,
    ) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        if keep_per_cluster == 0 {
            return conn
                .execute("DELETE FROM config_snapshots", [])
                .map_err(|e| {
                    AppError::storage(format!("prune_config_snapshots_per_cluster failed: {e}"))
                });
        }
        let keep = i64::try_from(keep_per_cluster).unwrap_or(i64::MAX);
        conn.execute(
            "DELETE FROM config_snapshots
             WHERE id IN (
                 SELECT id FROM (
                     SELECT id,
                            ROW_NUMBER() OVER (
                                PARTITION BY cluster_id
                                ORDER BY created_at_epoch_ms DESC, id DESC
                            ) AS rn
                     FROM config_snapshots
                 )
                 WHERE rn > ?1
             )",
            params![keep],
        )
        .map_err(|e| AppError::storage(format!("prune_config_snapshots_per_cluster failed: {e}")))
    }

    /// Retains only the newest `max_rows` entries in `billing_imports` (ordered by
    /// `imported_at_epoch_ms DESC, import_id ASC`) and returns the number of rows deleted.
    pub fn prune_billing_imports_excess(&self, max_rows: usize) -> Result<usize, AppError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppError::storage("sqlite connection mutex poisoned"))?;
        if max_rows == 0 {
            return conn
                .execute("DELETE FROM billing_imports", [])
                .map_err(|e| {
                    AppError::storage(format!("prune_billing_imports_excess failed: {e}"))
                });
        }
        let keep = i64::try_from(max_rows).unwrap_or(i64::MAX);
        conn.execute(
            "DELETE FROM billing_imports
             WHERE import_id IN (
                 SELECT import_id FROM billing_imports
                 ORDER BY imported_at_epoch_ms DESC, import_id ASC
                 LIMIT -1 OFFSET ?1
             )",
            params![keep],
        )
        .map_err(|e| AppError::storage(format!("prune_billing_imports_excess failed: {e}")))
    }
}

/// On-disk size and table row-count snapshot returned by [`LocalStore::storage_stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalStoreStorageStats {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub audit_log_rows: u64,
    pub timeline_event_rows: u64,
    pub app_error_log_rows: u64,
    pub config_snapshot_rows: u64,
    pub favorite_rows: u64,
}

/// Aggregated severity & top-cluster counts returned by [`LocalStore::app_error_log_summary_since`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppErrorLogSummary {
    pub total: u64,
    pub panic_count: u64,
    pub error_count: u64,
    pub warn_count: u64,
    pub info_count: u64,
    pub top_clusters: Vec<(String, u64)>,
}

/// Evaluates whether `entry` satisfies all predicates in `filter`.
#[must_use]
pub fn app_error_entry_matches_filter(
    entry: &AppErrorLogEntry,
    filter: &AppErrorLogFilter,
    current_session_id: Option<&str>,
) -> bool {
    if let Some(exact) = filter.exact_severity
        && entry.severity != exact
    {
        return false;
    }
    if let Some(min) = filter.min_severity
        && entry.severity < min
    {
        return false;
    }
    if let Some(source) = filter.source
        && entry.source != source
    {
        return false;
    }
    if let Some(ref cid) = filter.cluster_id
        && entry.cluster_id.as_ref() != Some(cid)
    {
        return false;
    }
    match filter.session {
        AppErrorSessionFilter::All => {}
        AppErrorSessionFilter::CurrentSession => {
            if let Some(cur) = current_session_id {
                if entry.session_id.as_deref() != Some(cur) {
                    return false;
                }
            } else if entry.origin != AppErrorLogOrigin::Live {
                return false;
            }
        }
        AppErrorSessionFilter::History => {
            if let Some(cur) = current_session_id {
                if entry.session_id.as_deref() == Some(cur) {
                    return false;
                }
            } else if entry.origin == AppErrorLogOrigin::Live {
                return false;
            }
        }
    }
    if let Some(raw_query) = filter.search_query.as_deref() {
        let needle = raw_query.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            let matches_any = entry.message.to_ascii_lowercase().contains(&needle)
                || entry.target.to_ascii_lowercase().contains(&needle)
                || entry.source.as_str().contains(&needle)
                || entry
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
                || entry
                    .error_code
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                || entry
                    .cluster_id
                    .as_ref()
                    .is_some_and(|c| c.as_str().to_ascii_lowercase().contains(&needle))
                || entry
                    .callsite
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&needle));
            if !matches_any {
                return false;
            }
        }
    }
    true
}

/// Computes a deterministic 128-bit hex burst-collapse fingerprint for an error log entry.
#[must_use]
pub fn compute_app_error_fingerprint(entry: &AppErrorLogEntry) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x1000_0000_01b3_cdef;
    let mut feed = |part: &str| {
        for &b in part.as_bytes() {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
            h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ u64::from(b);
        }
        h1 ^= 0xff;
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 ^= 0x55;
    };
    feed(entry.severity.as_db_str());
    feed(entry.source.as_str());
    feed(&entry.target);
    feed(&entry.message);
    feed(entry.callsite.as_deref().unwrap_or(""));
    feed(entry.cluster_id.as_ref().map_or("", ClusterId::as_str));
    format!("{h1:016x}{h2:016x}")
}

/// Merges a burst occurrence's `detail` into an existing record without unbounded growth.
#[must_use]
pub fn merge_burst_detail(existing: Option<&str>, incoming: Option<&str>) -> Option<String> {
    const MAX_SAMPLE_CHARS: usize = 320;
    match (existing, incoming) {
        (None, None) => None,
        (Some(prev), None) => Some(prev.to_owned()),
        (None, Some(inc)) => Some(inc.to_owned()),
        (Some(prev), Some(inc)) => {
            if prev == inc {
                return Some(prev.to_owned());
            }
            let base = prev
                .split_once("\nlatest_sample: ")
                .map_or(prev, |(head, _)| head);
            if base == inc {
                return Some(prev.to_owned());
            }
            let compact: String = inc
                .replace(['\r', '\n'], " ")
                .chars()
                .take(MAX_SAMPLE_CHARS)
                .collect();
            Some(format!("{base}\nlatest_sample: {compact}"))
        }
    }
}

const fn error_kind_to_str(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Config => "config",
        ErrorKind::Kubeconfig => "kubeconfig",
        ErrorKind::Auth => "auth",
        ErrorKind::SignInNeeded => "sign_in_needed",
        ErrorKind::Network => "network",
        ErrorKind::Forbidden => "forbidden",
        ErrorKind::NotFound => "not_found",
        ErrorKind::Conflict => "conflict",
        ErrorKind::ReadOnlyBlocked => "read_only_blocked",
        ErrorKind::ConfirmationRequired => "confirmation_required",
        ErrorKind::Validation => "validation",
        ErrorKind::Helm => "helm",
        ErrorKind::Terminal => "terminal",
        ErrorKind::Storage => "storage",
        ErrorKind::Keychain => "keychain",
        ErrorKind::UpdateCheckUnavailable => "update_check_unavailable",
        ErrorKind::Cancelled => "cancelled",
        ErrorKind::Unsupported => "unsupported",
        ErrorKind::Internal => "internal",
    }
}

fn error_kind_from_str(raw: &str) -> Option<ErrorKind> {
    match raw {
        "config" => Some(ErrorKind::Config),
        "kubeconfig" => Some(ErrorKind::Kubeconfig),
        "auth" => Some(ErrorKind::Auth),
        "sign_in_needed" => Some(ErrorKind::SignInNeeded),
        "network" => Some(ErrorKind::Network),
        "forbidden" => Some(ErrorKind::Forbidden),
        "not_found" => Some(ErrorKind::NotFound),
        "conflict" => Some(ErrorKind::Conflict),
        "read_only_blocked" => Some(ErrorKind::ReadOnlyBlocked),
        "confirmation_required" => Some(ErrorKind::ConfirmationRequired),
        "validation" => Some(ErrorKind::Validation),
        "helm" => Some(ErrorKind::Helm),
        "terminal" => Some(ErrorKind::Terminal),
        "storage" => Some(ErrorKind::Storage),
        "keychain" => Some(ErrorKind::Keychain),
        "update_check_unavailable" => Some(ErrorKind::UpdateCheckUnavailable),
        "cancelled" => Some(ErrorKind::Cancelled),
        "unsupported" => Some(ErrorKind::Unsupported),
        "internal" => Some(ErrorKind::Internal),
        _ => None,
    }
}

fn map_app_error_log_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AppErrorLogEntry> {
    let id_i64: i64 = row.get(0)?;
    let sev_raw: String = row.get(2)?;
    let src_raw: String = row.get(3)?;
    let err_kind_raw: Option<String> = row.get(5)?;
    let cid_raw: Option<String> = row.get(8)?;
    let span_json: String = row.get(13)?;
    let schema_i64: Option<i64> = row.get(16)?;
    let origin_raw: String = row.get(17)?;
    let count_i64: i64 = row.get(18)?;
    let span_trace: Vec<String> = serde_json::from_str(&span_json).unwrap_or_default();

    Ok(AppErrorLogEntry {
        id: u64::try_from(id_i64).unwrap_or(0),
        timestamp_epoch_ms: row.get(1)?,
        severity: AppErrorSeverity::parse_str(&sev_raw).unwrap_or(AppErrorSeverity::Error),
        source: AppErrorSource::from_str_lossy(&src_raw),
        target: row.get(4)?,
        error_kind: err_kind_raw.as_deref().and_then(error_kind_from_str),
        error_code: row.get(6)?,
        os_errno: row.get(7)?,
        cluster_id: cid_raw.map(ClusterId),
        message: row.get(9)?,
        detail: row.get(10)?,
        callsite: row.get(11)?,
        thread_name: row.get(12)?,
        span_trace,
        session_id: row.get(14)?,
        app_version: row.get(15)?,
        schema_version: schema_i64.and_then(|v| u32::try_from(v).ok()),
        origin: AppErrorLogOrigin::from_str_lossy(&origin_raw),
        occurrence_count: u32::try_from(count_i64).unwrap_or(1).max(1),
        first_seen_epoch_ms: row.get(19)?,
        last_seen_epoch_ms: row.get(20)?,
    })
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
        impersonated_as: row.get(6)?,
    })
}

/// Maximum TOML configuration file size accepted by [`read_toml_or_default`] (`4 MiB`).
const MAX_TOML_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Loads a TOML file, returning `T::default()` if the file does not exist yet.
///
/// Rejects symlinks, non-regular files, and files exceeding [`MAX_TOML_FILE_BYTES`] (`4 MiB`).
pub fn read_toml_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, AppError> {
    use std::io::Read;

    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(err) => {
            return Err(AppError::config(format!(
                "failed inspecting {}: {err}",
                path.display()
            )));
        }
    };
    if sym_meta.file_type().is_symlink() {
        return Err(AppError::config(format!(
            "refusing to read symlink config file {}",
            path.display()
        )));
    }
    if !sym_meta.file_type().is_file() {
        return Err(AppError::config(format!(
            "refusing to read non-regular config file {}",
            path.display()
        )));
    }
    if sym_meta.len() > MAX_TOML_FILE_BYTES {
        return Err(AppError::config(format!(
            "config file {} exceeds maximum size limit of {MAX_TOML_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(err) => {
            return Err(AppError::config(format!(
                "failed reading {}: {err}",
                path.display()
            )));
        }
    };
    let fd_meta = file
        .metadata()
        .map_err(|err| AppError::config(format!("failed inspecting {}: {err}", path.display())))?;
    if !fd_meta.file_type().is_file() {
        return Err(AppError::config(format!(
            "refusing to read non-regular config file {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_TOML_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| AppError::config(format!("failed reading {}: {err}", path.display())))?;
    if buf.len() as u64 > MAX_TOML_FILE_BYTES {
        return Err(AppError::config(format!(
            "config file {} exceeds maximum size limit of {MAX_TOML_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let raw = String::from_utf8(buf).map_err(|err| {
        AppError::config(format!(
            "failed decoding UTF-8 in {}: {err}",
            path.display()
        ))
    })?;
    toml::from_str(&raw)
        .map_err(|e| AppError::config(format!("failed parsing {}: {e}", path.display())))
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
    // On Unix, `tmp` was already chmod'd to 0o600 before atomic rename, so skip redundant chmod.
    #[cfg(not(unix))]
    enforce_private_file_permissions(path)
        .map_err(|e| AppError::config(format!("failed setting 0600 on {}: {e}", path.display())))?;
    Ok(())
}

/// Loads [`AppConfig`] from `paths.config_toml_path()`, falling back to defaults if absent.
pub fn load_config_or_default(paths: &StandardPaths) -> Result<AppConfig, AppError> {
    read_toml_or_default(&paths.config_toml_path())
}

/// Atomically saves [`AppConfig`] to `paths.config_toml_path()`.
///
/// Strips ephemeral runtime secrets (such as `web_server.auth_token`) before writing TOML so
/// plaintext bearer tokens are never persisted to `config.toml` (`DR-10`).
pub fn save_config_atomic(paths: &StandardPaths, config: &AppConfig) -> Result<(), AppError> {
    let mut sanitized = config.clone();
    sanitized.web_server.auth_token = None;
    write_toml_atomic(&paths.config_toml_path(), &sanitized)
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

/// Root TOML document persisted to `aliases.toml` (`F-02.2`), supporting global and per-cluster
/// custom `:command` resource aliases.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasesFile {
    /// Global alias table (`alias -> target`, e.g. `"po" -> "pods"`).
    #[serde(default)]
    pub aliases: std::collections::BTreeMap<String, String>,
    /// Per-cluster alias overrides (`cluster_id -> { alias -> target }`).
    #[serde(default)]
    pub clusters: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

impl AliasesFile {
    /// Returns the merged alias map for `cluster_id`, with per-cluster overrides taking precedence
    /// over global aliases.
    #[must_use]
    pub fn effective_for_cluster(
        &self,
        cluster_id: Option<&str>,
    ) -> std::collections::BTreeMap<String, String> {
        let mut merged = self.aliases.clone();
        if let Some(cid) = cluster_id
            && let Some(overrides) = self.clusters.get(cid)
        {
            for (k, v) in overrides {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged
    }
}

/// Loads custom command aliases from `paths.aliases_toml_path()`, defaulting to empty.
pub fn load_aliases_or_default(paths: &StandardPaths) -> Result<AliasesFile, AppError> {
    read_toml_or_default(&paths.aliases_toml_path())
}

/// Atomically saves custom command aliases to `paths.aliases_toml_path()`.
pub fn save_aliases_atomic(paths: &StandardPaths, file: &AliasesFile) -> Result<(), AppError> {
    write_toml_atomic(&paths.aliases_toml_path(), file)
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

/// Root TOML document persisted to `views.toml` (`F-21.5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewsFile {
    #[serde(default)]
    pub views: Vec<CustomGvkViewConfig>,
}

/// Loads custom JSONPath table column definitions from `paths.views_toml_path()`, defaulting to empty.
pub fn load_views_or_default(paths: &StandardPaths) -> Result<ViewsFile, AppError> {
    read_toml_or_default(&paths.views_toml_path())
}

/// Atomically saves custom JSONPath table column definitions to `paths.views_toml_path()`.
pub fn save_views_atomic(paths: &StandardPaths, file: &ViewsFile) -> Result<(), AppError> {
    write_toml_atomic(&paths.views_toml_path(), file)
}

/// Maximum number of custom community theme TOML packs loaded from `<config_dir>/themes/`.
pub const MAX_CUSTOM_THEMES: usize = 64;

/// Maximum byte size allowed for a single custom theme TOML file (`64 KiB`).
pub const MAX_CUSTOM_THEME_FILE_BYTES: u64 = 64 * 1024;

fn is_valid_theme_id_slug(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_valid_rrggbb_hex(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

/// Validates a [`CustomThemeSpec`] (`F-21.8`): strict slug ID and `#RRGGBB` hex colors.
pub fn validate_custom_theme(theme: &CustomThemeSpec) -> Result<(), AppError> {
    if !is_valid_theme_id_slug(&theme.id) {
        return Err(AppError::validation(format!(
            "invalid custom theme id `{}`: must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            theme.id
        )));
    }
    let name = theme.name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(AppError::validation(
            "custom theme name must be 1..=128 characters",
        ));
    }
    for (field, hex) in [
        ("bg_canvas", theme.bg_canvas.as_str()),
        ("bg_surface", theme.bg_surface.as_str()),
        ("bg_elevated", theme.bg_elevated.as_str()),
        ("border_base", theme.border_base.as_str()),
        ("text_primary", theme.text_primary.as_str()),
        ("text_muted", theme.text_muted.as_str()),
        ("accent_hex", theme.accent_hex.as_str()),
    ] {
        if !is_valid_rrggbb_hex(hex) {
            return Err(AppError::validation(format!(
                "custom theme `{}` field `{field}` must be `#RRGGBB` hex, got `{hex}`",
                theme.id
            )));
        }
    }
    for (field, opt_hex) in [
        ("ok_hex", theme.ok_hex.as_deref()),
        ("warn_hex", theme.warn_hex.as_deref()),
        ("err_hex", theme.err_hex.as_deref()),
    ] {
        if let Some(hex) = opt_hex
            && !is_valid_rrggbb_hex(hex)
        {
            return Err(AppError::validation(format!(
                "custom theme `{}` field `{field}` must be `#RRGGBB` hex, got `{hex}`",
                theme.id
            )));
        }
    }
    Ok(())
}

/// Loads validated community theme packs from `<config_dir>/themes/*.toml` (`F-21.8`).
///
/// Refuses symlinks (`symlink_metadata`), enforces [`MAX_CUSTOM_THEMES`] and
/// [`MAX_CUSTOM_THEME_FILE_BYTES`], and skips malformed/invalid files with a warning log.
pub fn load_custom_themes(paths: &StandardPaths) -> Result<Vec<CustomThemeSpec>, AppError> {
    let dir = paths.themes_dir();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(AppError::validation(format!(
                "refusing to read custom themes from symlink directory `{}`",
                dir.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => return Ok(Vec::new()),
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(AppError::config(format!(
                "failed inspecting themes dir `{}`: {err}",
                dir.display()
            )));
        }
    }

    let entries = fs::read_dir(&dir).map_err(|err| {
        AppError::config(format!(
            "failed reading themes dir `{}`: {err}",
            dir.display()
        ))
    })?;

    let mut themes = Vec::new();
    for entry_res in entries {
        if themes.len() >= MAX_CUSTOM_THEMES {
            tracing::warn!(
                limit = MAX_CUSTOM_THEMES,
                "custom theme count cap reached; ignoring remaining files"
            );
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            tracing::warn!(path = %path.display(), "skipping symlink or non-file in themes dir");
            continue;
        }
        if meta.len() > MAX_CUSTOM_THEME_FILE_BYTES {
            tracing::warn!(
                path = %path.display(),
                size = meta.len(),
                "skipping oversized custom theme file"
            );
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let parsed: CustomThemeSpec = match toml::from_str(&raw) {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping invalid theme TOML");
                continue;
            }
        };
        if let Err(err) = validate_custom_theme(&parsed) {
            tracing::warn!(path = %path.display(), error = %err, "skipping invalid custom theme");
            continue;
        }
        themes.push(parsed);
    }

    themes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(themes)
}

/// Validates and atomically writes a [`CustomThemeSpec`] to `<config_dir>/themes/<id>.toml`.
/// Refuses symlinks on both the `themes` directory and the target file.
pub fn save_custom_theme_atomic(
    paths: &StandardPaths,
    theme: &CustomThemeSpec,
) -> Result<std::path::PathBuf, AppError> {
    validate_custom_theme(theme)?;
    let dir = paths.themes_dir();
    if let Ok(meta) = fs::symlink_metadata(&dir)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to write custom theme into symlink directory `{}`",
            dir.display()
        )));
    }
    ensure_private_dir(&dir)?;

    let target = dir.join(format!("{}.toml", theme.id));
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::validation(format!(
            "refusing to overwrite symlink custom theme `{}`",
            target.display()
        )));
    }
    write_toml_atomic(&target, theme)?;
    Ok(target)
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
    fn save_config_atomic_strips_web_server_auth_token_from_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let mut cfg = AppConfig::default();
        cfg.web_server.enabled = true;
        cfg.web_server.auth_token = Some(clustivo_types::RedactedSecret::new(
            "super-secret-web-bearer-token-987654321",
        ));
        save_config_atomic(&paths, &cfg).unwrap();

        let raw_toml = fs::read_to_string(paths.config_toml_path()).unwrap();
        assert!(
            !raw_toml.contains("super-secret-web-bearer-token-987654321"),
            "config.toml must never persist web_server.auth_token in plaintext"
        );
        assert!(
            !raw_toml.contains("auth_token"),
            "config.toml must omit web_server.auth_token field"
        );

        let reloaded = load_config_or_default(&paths).unwrap();
        assert!(reloaded.web_server.enabled);
        assert!(reloaded.web_server.auth_token.is_none());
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

        // Opening via LocalStore must upgrade v1 -> v3 while preserving audit_log.
        let store = LocalStore::open_path(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

        let cid = ClusterId::from("prod-1");
        let existing_audit = store.list_audit_entries(Some(&cid), 10).unwrap();
        assert_eq!(existing_audit.len(), 1);
        assert_eq!(existing_audit[0].object_ref, "default/api");
        assert_eq!(existing_audit[0].impersonated_as, None);

        store
            .record_audit_with_impersonation(
                &cid,
                "impersonation_start",
                "cluster/session",
                "started impersonation",
                1_700_000_001,
                Some("alice@corp.com [devs]"),
            )
            .unwrap();
        let updated_audit = store.list_audit_entries(Some(&cid), 10).unwrap();
        assert_eq!(updated_audit.len(), 2);
        assert_eq!(
            updated_audit[0].impersonated_as.as_deref(),
            Some("alice@corp.com [devs]")
        );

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

    fn sample_error_entry(ts: i64, msg: &str, session: Option<&str>) -> AppErrorLogEntry {
        AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: ts,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: Some(ErrorKind::Forbidden),
            error_code: Some("K8S_WATCH_403".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from("prod-us-east")),
            message: msg.to_owned(),
            detail: Some("HTTP 403 Forbidden".to_owned()),
            callsite: Some("crates/clustivo-k8s/src/watch.rs:88".to_owned()),
            thread_name: Some("worker-1".to_owned()),
            span_trace: vec!["watch_pods".to_owned()],
            session_id: session.map(str::to_owned),
            app_version: Some("0.1.0".to_owned()),
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(ts),
            last_seen_epoch_ms: Some(ts),
        }
    }

    #[test]
    fn sqlite_v2_to_v3_migration_preserves_all_v2_tables_and_creates_indexes() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("legacy_v2.db");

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
                CREATE TABLE timeline_events (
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
                CREATE TABLE config_snapshots (
                    id TEXT PRIMARY KEY,
                    cluster_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    resource_count INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL
                );
                CREATE TABLE app_projects (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    color_hex TEXT,
                    selectors_json TEXT NOT NULL,
                    created_at_epoch_ms INTEGER NOT NULL,
                    updated_at_epoch_ms INTEGER NOT NULL
                );
                INSERT INTO saved_port_forwards VALUES ('pf-v2', 'prod-1', 'default', '{\"kind\":\"pod\",\"name\":\"web\",\"remote_port\":80}', '127.0.0.1', 8080, 'web', 1);
                INSERT INTO audit_log (cluster_id, action, object_ref, diff_summary, created_at_epoch_ms) VALUES ('prod-1', 'scale', 'default/api', '1->3', 1750000000);
                INSERT INTO timeline_events VALUES ('tl-v2', 'prod-1', 'default', NULL, 'api', 'rollout', 1750000010, 'scaled', NULL, 'healthy');
                INSERT INTO config_snapshots VALUES ('snap-v2', 'prod-1', 'baseline', 5, '{}', 1750000020);
                INSERT INTO app_projects VALUES ('proj-v2', 'Core', 'desc', NULL, '[]', 1750000030, 1750000030);
                PRAGMA user_version = 2;
                ",
            )
            .unwrap();
        }

        let store = LocalStore::open_path(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

        // All v2 tables preserved
        let cid = ClusterId::from("prod-1");
        assert_eq!(store.list_port_forwards().unwrap().len(), 1);
        assert_eq!(store.list_audit_entries(Some(&cid), 10).unwrap().len(), 1);
        assert_eq!(
            store
                .list_timeline_events(&cid, None, None, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.list_config_snapshots(&cid, 10).unwrap().len(), 1);
        assert_eq!(store.list_app_projects().unwrap().len(), 1);

        // Verify all 3 v3 indexes exist
        let idx_names: Vec<String> = store
            .with_read_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'app_error_logs'",
                    )
                    .unwrap();
                let names = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect();
                Ok(names)
            })
            .unwrap();
        assert!(idx_names.contains(&"idx_app_error_logs_time".to_owned()));
        assert!(idx_names.contains(&"idx_app_error_logs_sev_src".to_owned()));
        assert!(idx_names.contains(&"idx_app_error_logs_fingerprint_time".to_owned()));
        assert!(idx_names.contains(&"idx_app_error_logs_cluster_time".to_owned()));
        assert!(idx_names.contains(&"idx_app_error_logs_time_sev".to_owned()));
        assert!(idx_names.contains(&"idx_app_error_logs_time_cluster_nonnull".to_owned()));
    }

    #[test]
    fn app_error_logs_burst_collapse_filtering_clear_and_retention_cap() {
        let store = LocalStore::open_in_memory().unwrap();
        let base_ts = 1_750_000_000_000_i64;

        // 1. Burst collapse within 60s window for same session & fingerprint
        let first = store
            .insert_or_collapse_app_error_log(&sample_error_entry(
                base_ts,
                "RBAC forbidden",
                Some("gui-1-aaa"),
            ))
            .unwrap();
        assert_eq!(first.occurrence_count, 1);

        let mut second_in =
            sample_error_entry(base_ts + 25_000, "RBAC forbidden", Some("gui-1-aaa"));
        second_in.detail = Some("HTTP 403 retry #2".to_owned());
        let collapsed = store.insert_or_collapse_app_error_log(&second_in).unwrap();
        assert_eq!(collapsed.id, first.id);
        assert_eq!(collapsed.occurrence_count, 2);
        assert_eq!(collapsed.first_seen_epoch_ms, Some(base_ts));
        assert_eq!(collapsed.last_seen_epoch_ms, Some(base_ts + 25_000));
        assert!(
            collapsed
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("latest_sample: HTTP 403 retry #2"))
        );

        // Outside 60s window creates a distinct row
        let later = store
            .insert_or_collapse_app_error_log(&sample_error_entry(
                base_ts + 90_000,
                "RBAC forbidden",
                Some("gui-1-aaa"),
            ))
            .unwrap();
        assert_ne!(later.id, first.id);

        // Different session does not collapse
        let other_sess = store
            .insert_or_collapse_app_error_log(&sample_error_entry(
                base_ts + 5_000,
                "RBAC forbidden",
                Some("gui-2-bbb"),
            ))
            .unwrap();
        assert_ne!(other_sess.id, first.id);

        // Filtering by session & search
        let (live_only, total) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    session: AppErrorSessionFilter::CurrentSession,
                    ..AppErrorLogFilter::default()
                },
                Some("gui-1-aaa"),
            )
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(live_only.len(), 2);

        let (history_only, _) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    session: AppErrorSessionFilter::History,
                    ..AppErrorLogFilter::default()
                },
                Some("gui-1-aaa"),
            )
            .unwrap();
        assert_eq!(history_only.len(), 1);
        assert_eq!(history_only[0].origin, AppErrorLogOrigin::Database);

        // Clear before timestamp
        let deleted = store.clear_app_error_logs(Some(base_ts + 30_000)).unwrap();
        assert_eq!(deleted, 2);
        let (remaining, total_after) = store
            .list_app_error_logs(&AppErrorLogFilter::default(), None)
            .unwrap();
        assert_eq!(total_after, 1);
        assert_eq!(remaining.len(), 1);

        // Clear all
        assert_eq!(store.clear_app_error_logs(None).unwrap(), 1);

        // 2. Retention cap at MAX_STORED_APP_ERROR_LOGS (2,000)
        // Seed 2,005 rows directly inside a single transaction for speed, then verify
        // insert_or_collapse_app_error_log enforces the 2,000-row retention cap.
        {
            let mut conn = store.conn.lock().unwrap();
            let tx = conn.transaction().unwrap();
            for i in 0..2_005_i64 {
                tx.execute(
                    "INSERT INTO app_error_logs (
                        timestamp_epoch_ms, severity, source, target, message,
                        span_trace_json, origin, occurrence_count, fingerprint
                     ) VALUES (?1, 'error', 'core', 'test', ?2, '[]', 'live', 1, ?3)",
                    params![base_ts + i, format!("bulk error #{i}"), format!("fp-{i}")],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let newest = store
            .insert_or_collapse_app_error_log(&sample_error_entry(
                base_ts + 50_000,
                "final cap trigger",
                Some("gui-cap"),
            ))
            .unwrap();
        let (capped, total_capped) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    limit: MAX_STORED_APP_ERROR_LOGS,
                    ..AppErrorLogFilter::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(total_capped, MAX_STORED_APP_ERROR_LOGS);
        assert_eq!(capped.len(), MAX_STORED_APP_ERROR_LOGS);
        assert_eq!(capped[0].id, newest.id);
    }

    #[test]
    fn atomic_aliases_toml_round_trip_supports_global_and_per_cluster_tables() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let initial = load_aliases_or_default(&paths).unwrap();
        assert!(initial.aliases.is_empty());
        assert!(initial.clusters.is_empty());

        let mut file = AliasesFile::default();
        file.aliases.insert("po".to_owned(), "pods".to_owned());
        file.aliases
            .insert("dp".to_owned(), "deployments".to_owned());
        let mut prod_map = std::collections::BTreeMap::new();
        prod_map.insert("dp".to_owned(), "rollouts".to_owned());
        prod_map.insert("gw".to_owned(), "gateways".to_owned());
        file.clusters.insert("prod-east".to_owned(), prod_map);

        save_aliases_atomic(&paths, &file).unwrap();
        let reloaded = load_aliases_or_default(&paths).unwrap();
        assert_eq!(reloaded, file);

        let effective = reloaded.effective_for_cluster(Some("prod-east"));
        assert_eq!(effective.get("po").map(String::as_str), Some("pods"));
        assert_eq!(effective.get("dp").map(String::as_str), Some("rollouts"));
        assert_eq!(effective.get("gw").map(String::as_str), Some("gateways"));
    }

    #[test]
    fn views_toml_round_trip() {
        use clustivo_types::{CustomColumnFormatHint, CustomViewColumnDef};

        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        assert!(load_views_or_default(&paths).unwrap().views.is_empty());

        let file = ViewsFile {
            views: vec![CustomGvkViewConfig {
                gvk_key: "apps/v1/Deployment".to_owned(),
                columns: vec![CustomViewColumnDef {
                    header: "Strategy".to_owned(),
                    jsonpath: ".spec.strategy.type".to_owned(),
                    format_hint: CustomColumnFormatHint::Text,
                    wide_only: false,
                }],
            }],
        };
        save_views_atomic(&paths, &file).unwrap();
        assert_eq!(load_views_or_default(&paths).unwrap(), file);
    }

    #[test]
    fn custom_themes_validate_slug_hex_and_refuse_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        assert!(load_custom_themes(&paths).unwrap().is_empty());

        let valid = CustomThemeSpec {
            id: "solarized-dark".to_owned(),
            name: "Solarized Dark".to_owned(),
            is_dark: true,
            bg_canvas: "#002b36".to_owned(),
            bg_surface: "#073642".to_owned(),
            bg_elevated: "#094150".to_owned(),
            border_base: "#586e75".to_owned(),
            text_primary: "#eee8d5".to_owned(),
            text_muted: "#93a1a1".to_owned(),
            accent_hex: "#268bd2".to_owned(),
            ok_hex: Some("#859900".to_owned()),
            warn_hex: Some("#b58900".to_owned()),
            err_hex: Some("#dc322f".to_owned()),
        };
        save_custom_theme_atomic(&paths, &valid).unwrap();
        let loaded = load_custom_themes(&paths).unwrap();
        assert_eq!(loaded, vec![valid.clone()]);

        let mut bad_id = valid.clone();
        bad_id.id = "../escape".to_owned();
        assert!(validate_custom_theme(&bad_id).is_err());

        let mut bad_hex = valid;
        bad_hex.accent_hex = "blue".to_owned();
        assert!(validate_custom_theme(&bad_hex).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("evil.toml");
            fs::write(&outside_file, "id = \"evil\"").unwrap();
            let link = paths.themes_dir().join("evil.toml");
            symlink(&outside_file, &link).unwrap();
            // Symlinked theme is skipped on load.
            let loaded_after = load_custom_themes(&paths).unwrap();
            assert_eq!(loaded_after.len(), 1);
            assert_eq!(loaded_after[0].id, "solarized-dark");
        }
    }

    #[test]
    fn favorite_resources_persist_and_toggle_in_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("favorites.db");
        let cid = ClusterId::from("prod-us-east-eks");
        let fav = FavoriteResourceRef {
            cluster_id: cid.clone(),
            group: "kustomize.toolkit.fluxcd.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Kustomization".to_owned(),
            plural: "kustomizations".to_owned(),
            namespace: Some("payments".to_owned()),
            name: "apps".to_owned(),
            label_note: Some("critical".to_owned()),
            pinned_at_epoch_ms: 1_735_000_000_000,
        };

        {
            let store = LocalStore::open_path(&db_path).unwrap();
            assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
            assert!(store.list_favorites(None).unwrap().is_empty());

            let (added, all) = store.toggle_favorite(&fav).unwrap();
            assert!(added);
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].name, "apps");
            store.checkpoint_wal().unwrap();
        }

        // Reopen DB from disk to verify persistence across restarts
        let reopened = LocalStore::open_path(&db_path).unwrap();
        let loaded = reopened.list_favorites(Some(&cid)).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].namespace.as_deref(), Some("payments"));
        assert_eq!(loaded[0].label_note.as_deref(), Some("critical"));

        // Toggle again removes the favorite
        let (added_again, after_remove) = reopened.toggle_favorite(&fav).unwrap();
        assert!(!added_again);
        assert!(after_remove.is_empty());
    }

    #[test]
    fn storage_stats_and_error_log_summary_report_counts_and_top_clusters() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("stats.db");
        let store = LocalStore::open_path(&db_path).unwrap();
        let now = 1_750_000_000_000_i64;
        for (sev, cid, msg) in [
            (AppErrorSeverity::Error, Some("prod-a"), "err-1"),
            (AppErrorSeverity::Error, Some("prod-a"), "err-2"),
            (AppErrorSeverity::Warn, Some("prod-b"), "warn-1"),
        ] {
            let entry = AppErrorLogEntry {
                id: 0,
                timestamp_epoch_ms: now,
                severity: sev,
                source: AppErrorSource::K8s,
                target: "clustivo_k8s".to_owned(),
                error_kind: None,
                error_code: None,
                os_errno: None,
                cluster_id: cid.map(ClusterId::from),
                message: msg.to_owned(),
                detail: None,
                callsite: None,
                thread_name: None,
                span_trace: Vec::new(),
                session_id: Some("s1".to_owned()),
                app_version: None,
                schema_version: Some(LATEST_SCHEMA_VERSION),
                origin: AppErrorLogOrigin::Live,
                occurrence_count: 1,
                first_seen_epoch_ms: Some(now),
                last_seen_epoch_ms: Some(now),
            };
            store.insert_or_collapse_app_error_log(&entry).unwrap();
        }
        let stats = store.storage_stats().unwrap();
        assert!(stats.db_bytes > 0);
        assert_eq!(stats.app_error_log_rows, 3);

        let summary = store.app_error_log_summary_since(now - 60_000).unwrap();
        assert_eq!(summary.total, 3);
        assert_eq!(summary.error_count, 2);
        assert_eq!(summary.warn_count, 1);
        assert_eq!(summary.top_clusters[0], ("prod-a".to_owned(), 2));
        assert_eq!(summary.top_clusters[1], ("prod-b".to_owned(), 1));

        // Verify read-only handle reads stats/summary without taking a write lock or permitting writes.
        let ro_store = LocalStore::open_read_only_path(&db_path).unwrap();
        assert_eq!(ro_store.reader_pool_size(), 0);
        let ro_stats = ro_store.storage_stats().unwrap();
        assert_eq!(ro_stats.app_error_log_rows, 3);
        let ro_summary = ro_store.app_error_log_summary_since(now - 60_000).unwrap();
        assert_eq!(ro_summary.total, 3);
        assert!(
            ro_store
                .conn
                .lock()
                .unwrap()
                .execute("DELETE FROM app_error_logs", [])
                .is_err()
        );
    }

    #[test]
    fn retention_prune_helpers_and_sql_min_severity_filter_and_toml_bounds() {
        use clustivo_types::{
            BillingImportSummary, BillingProviderKind, BillingReconciliationReport,
        };

        let store = LocalStore::open_in_memory().unwrap();
        let base_ts = 1_750_000_000_000_i64;

        // 1. min_severity pushed into SQL matches exact semantics + LIMIT
        for (idx, (sev, msg)) in [
            (AppErrorSeverity::Info, "info msg"),
            (AppErrorSeverity::Warn, "warn msg"),
            (AppErrorSeverity::Error, "error msg"),
            (AppErrorSeverity::Panic, "panic msg"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut e = sample_error_entry(base_ts + idx as i64 * 1_000, msg, Some("s1"));
            e.severity = sev;
            store.insert_or_collapse_app_error_log(&e).unwrap();
        }
        let (warn_up, total) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    min_severity: Some(AppErrorSeverity::Warn),
                    ..AppErrorLogFilter::default()
                },
                Some("s1"),
            )
            .unwrap();
        assert_eq!(total, 4);
        assert_eq!(warn_up.len(), 3);
        assert_eq!(warn_up[0].severity, AppErrorSeverity::Panic);
        assert_eq!(warn_up[2].severity, AppErrorSeverity::Warn);

        let (limited, _) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    min_severity: Some(AppErrorSeverity::Warn),
                    limit: 2,
                    ..AppErrorLogFilter::default()
                },
                Some("s1"),
            )
            .unwrap();
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].severity, AppErrorSeverity::Panic);
        assert_eq!(limited[1].severity, AppErrorSeverity::Error);

        // current_session_id = None honors origin matching
        let (live_rows, _) = store
            .list_app_error_logs(
                &AppErrorLogFilter {
                    session: AppErrorSessionFilter::CurrentSession,
                    ..AppErrorLogFilter::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(live_rows.len(), 4);

        // 2. prune_audit_log_excess
        let cid_a = ClusterId::from("cluster-a");
        let cid_b = ClusterId::from("cluster-b");
        for i in 0..5_i64 {
            store
                .record_audit(&cid_a, "apply", &format!("cm/{i}"), "ok", base_ts + i)
                .unwrap();
        }
        assert_eq!(store.prune_audit_log_excess(2).unwrap(), 3);
        let remaining_audits = store.list_audit_entries(Some(&cid_a), 10).unwrap();
        assert_eq!(remaining_audits.len(), 2);
        assert_eq!(remaining_audits[0].object_ref, "cm/4");
        assert_eq!(remaining_audits[1].object_ref, "cm/3");

        // 3. prune_config_snapshots_per_cluster
        for (cid, prefix) in [(&cid_a, "a"), (&cid_b, "b")] {
            for i in 0..4_i64 {
                let meta = ConfigSnapshotMeta {
                    id: format!("{prefix}-{i}"),
                    cluster_id: cid.clone(),
                    label: format!("snap {i}"),
                    resource_count: 1,
                    created_at_epoch_ms: base_ts + i,
                };
                store.save_config_snapshot(&meta, "{}").unwrap();
            }
        }
        assert_eq!(store.prune_config_snapshots_per_cluster(2).unwrap(), 4);
        assert_eq!(store.list_config_snapshots(&cid_a, 10).unwrap().len(), 2);
        assert_eq!(store.list_config_snapshots(&cid_b, 10).unwrap().len(), 2);

        // 4. prune_billing_imports_excess
        for i in 0..4_i64 {
            let report = BillingReconciliationReport {
                summary: BillingImportSummary {
                    import_id: format!("imp-{i}"),
                    label: format!("Import {i}"),
                    provider: BillingProviderKind::AutoDetect,
                    source_filename: format!("bill-{i}.csv"),
                    currency: "USD".to_owned(),
                    period_start: None,
                    period_end: None,
                    total_rows_parsed: 1,
                    skipped_rows: 0,
                    total_billed_usd: 10.0,
                    tagged_billed_usd: 10.0,
                    untagged_or_orphan_usd: 0.0,
                    imported_at_epoch_ms: base_ts + i,
                },
                ..BillingReconciliationReport::default()
            };
            store.save_billing_import(&report).unwrap();
        }
        assert_eq!(store.prune_billing_imports_excess(2).unwrap(), 2);
        let remaining_imports = store.list_billing_imports().unwrap();
        assert_eq!(remaining_imports.len(), 2);
        assert_eq!(remaining_imports[0].import_id, "imp-3");
        assert_eq!(remaining_imports[1].import_id, "imp-2");

        // 5. optimize() succeeds
        store.optimize().unwrap();

        // 6. read_toml_or_default enforces size bound and rejects symlinks
        let tmp = tempfile::tempdir().unwrap();
        let big_toml = tmp.path().join("big.toml");
        fs::write(&big_toml, vec![b'#'; (MAX_TOML_FILE_BYTES + 1) as usize]).unwrap();
        assert!(read_toml_or_default::<AppConfig>(&big_toml).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = tmp.path().join("real.toml");
            fs::write(&target, "").unwrap();
            let link = tmp.path().join("link.toml");
            symlink(&target, &link).unwrap();
            assert!(read_toml_or_default::<AppConfig>(&link).is_err());
        }
    }
}

//! Local SQLite (WAL) store for settings, exclusions, cleanup history, and startup undo payloads.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{KraitError, KraitResult};
use crate::models::{AppSettings, CleanupActionMode, CleanupHistoryEntry, CleanupSummary};

const SETTINGS_KEY: &str = "app_settings";

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exclusions (
    path TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS cleanup_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_unix_secs INTEGER NOT NULL,
    kind TEXT NOT NULL,
    mode TEXT NOT NULL,
    removed_count INTEGER NOT NULL,
    freed_bytes INTEGER NOT NULL,
    moved_to_trash_bytes INTEGER NOT NULL,
    skipped_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS startup_undo (
    entry_id TEXT PRIMARY KEY,
    undo_payload TEXT NOT NULL,
    updated_unix_secs INTEGER NOT NULL
);
";

/// Persistent local-only SQLite store configured with WAL mode and foreign keys.
pub struct LocalStore {
    conn: Connection,
}

impl LocalStore {
    /// Opens or initializes the local SQLite database at `path`, creating parent directories
    /// and enabling WAL mode and foreign-key enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Io`] if parent directory creation fails, or [`KraitError::Store`]
    /// if SQLite fails to open or migrate the schema.
    pub fn open(path: &Path) -> KraitResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let conn = Connection::open(path).map_err(store_err)?;
        let _mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(store_err)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(store_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(store_err)?;

        Ok(Self { conn })
    }

    /// Loads persisted application settings or returns [`AppSettings::default`] when unset.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored JSON is corrupted.
    pub fn load_settings(&self) -> KraitResult<AppSettings> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1;",
                params![SETTINGS_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_err)?;

        match raw {
            Some(json) => serde_json::from_str(&json).map_err(store_err),
            None => Ok(AppSettings::default()),
        }
    }

    /// Persists application settings as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if serialization or the SQLite upsert fails.
    pub fn save_settings(&self, settings: &AppSettings) -> KraitResult<()> {
        let json = serde_json::to_string(settings).map_err(store_err)?;
        self.conn
            .execute(
                "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;",
                params![SETTINGS_KEY, json],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Lists all configured scan exclusions in sorted order.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails.
    pub fn list_exclusions(&self) -> KraitResult<Vec<PathBuf>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM exclusions ORDER BY path ASC;")
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(store_err)?;

        let mut paths = Vec::new();
        for row in rows {
            paths.push(PathBuf::from(row.map_err(store_err)?));
        }
        Ok(paths)
    }

    /// Adds an exclusion path (idempotent).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if `path` is not valid UTF-8, or [`KraitError::Store`]
    /// if the insert fails.
    pub fn add_exclusion(&self, path: &Path) -> KraitResult<()> {
        let text = path_to_utf8(path)?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO exclusions (path) VALUES (?1);",
                params![text],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Removes an exclusion path if present.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if `path` is not valid UTF-8, or [`KraitError::Store`]
    /// if the delete fails.
    pub fn remove_exclusion(&self, path: &Path) -> KraitResult<()> {
        let text = path_to_utf8(path)?;
        self.conn
            .execute("DELETE FROM exclusions WHERE path = ?1;", params![text])
            .map_err(store_err)?;
        Ok(())
    }

    /// Records a completed cleanup operation and returns its row ID.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if a counter overflows `i64` or the insert fails.
    pub fn record_cleanup(
        &self,
        kind: &str,
        mode: CleanupActionMode,
        summary: &CleanupSummary,
    ) -> KraitResult<i64> {
        let now = unix_now_secs()?;
        let mode_str = mode_to_str(mode);
        self.conn
            .execute(
                "INSERT INTO cleanup_history
                 (timestamp_unix_secs, kind, mode, removed_count, freed_bytes, moved_to_trash_bytes, skipped_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
                params![
                    now,
                    kind,
                    mode_str,
                    u64_to_i64(summary.removed_count)?,
                    u64_to_i64(summary.freed_bytes)?,
                    u64_to_i64(summary.moved_to_trash_bytes)?,
                    u64_to_i64(summary.skipped_count)?,
                ],
            )
            .map_err(store_err)?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Returns up to `limit` most recent cleanup history entries (newest first).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or a stored row is malformed.
    pub fn list_cleanup_history(&self, limit: usize) -> KraitResult<Vec<CleanupHistoryEntry>> {
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp_unix_secs, kind, mode, removed_count, freed_bytes,
                        moved_to_trash_bytes, skipped_count
                 FROM cleanup_history
                 ORDER BY id DESC
                 LIMIT ?1;",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![sql_limit], |row| {
                let id: i64 = row.get(0)?;
                let timestamp_unix_secs: i64 = row.get(1)?;
                let kind: String = row.get(2)?;
                let mode_raw: String = row.get(3)?;
                let removed_raw: i64 = row.get(4)?;
                let freed_raw: i64 = row.get(5)?;
                let trashed_raw: i64 = row.get(6)?;
                let skipped_raw: i64 = row.get(7)?;
                Ok((
                    id,
                    timestamp_unix_secs,
                    kind,
                    mode_raw,
                    removed_raw,
                    freed_raw,
                    trashed_raw,
                    skipped_raw,
                ))
            })
            .map_err(store_err)?;

        let mut entries = Vec::new();
        for row in rows {
            let (
                id,
                timestamp_unix_secs,
                kind,
                mode_raw,
                removed_raw,
                freed_raw,
                trashed_raw,
                skipped_raw,
            ) = row.map_err(store_err)?;
            entries.push(CleanupHistoryEntry {
                id,
                timestamp_unix_secs,
                kind,
                mode: mode_from_str(&mode_raw)?,
                removed_count: i64_to_u64(removed_raw)?,
                freed_bytes: i64_to_u64(freed_raw)?,
                moved_to_trash_bytes: i64_to_u64(trashed_raw)?,
                skipped_count: i64_to_u64(skipped_raw)?,
            });
        }
        Ok(entries)
    }

    /// Saves a reversible undo payload for a startup entry toggle.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the upsert fails.
    pub fn save_startup_undo(&self, entry_id: &str, undo_payload: &str) -> KraitResult<()> {
        let now = unix_now_secs()?;
        self.conn
            .execute(
                "INSERT INTO startup_undo (entry_id, undo_payload, updated_unix_secs)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(entry_id) DO UPDATE SET
                     undo_payload = excluded.undo_payload,
                     updated_unix_secs = excluded.updated_unix_secs;",
                params![entry_id, undo_payload, now],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Atomically retrieves and deletes the stored undo payload for `entry_id`.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the transaction fails.
    pub fn take_startup_undo(&self, entry_id: &str) -> KraitResult<Option<String>> {
        let tx = self.conn.unchecked_transaction().map_err(store_err)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT undo_payload FROM startup_undo WHERE entry_id = ?1;",
                params![entry_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_err)?;
        if payload.is_some() {
            tx.execute(
                "DELETE FROM startup_undo WHERE entry_id = ?1;",
                params![entry_id],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(payload)
    }
}

fn store_err(err: impl std::fmt::Display) -> KraitError {
    KraitError::Store(err.to_string())
}

fn path_to_utf8(path: &Path) -> KraitResult<&str> {
    path.to_str()
        .ok_or_else(|| KraitError::InvalidInput(format!("non-UTF-8 path: {}", path.display())))
}

fn unix_now_secs() -> KraitResult<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(store_err)?
        .as_secs();
    u64_to_i64(secs)
}

fn u64_to_i64(val: u64) -> KraitResult<i64> {
    i64::try_from(val).map_err(|_| KraitError::Store(format!("integer out of SQLite range: {val}")))
}

fn i64_to_u64(val: i64) -> KraitResult<u64> {
    u64::try_from(val).map_err(|_| KraitError::Store(format!("negative stored counter: {val}")))
}

const fn mode_to_str(mode: CleanupActionMode) -> &'static str {
    match mode {
        CleanupActionMode::Trash => "trash",
        CleanupActionMode::Permanent => "permanent",
    }
}

fn mode_from_str(raw: &str) -> KraitResult<CleanupActionMode> {
    match raw {
        "trash" => Ok(CleanupActionMode::Trash),
        "permanent" => Ok(CleanupActionMode::Permanent),
        other => Err(KraitError::Store(format!(
            "unknown cleanup mode in history: {other}"
        ))),
    }
}

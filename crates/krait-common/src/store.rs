//! Local SQLite (WAL) store for settings, exclusions, cleanup history, and startup undo payloads.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{KraitError, KraitResult};
use crate::guard::{
    DaemonMode, GuardSettings, IdleTrapFinding, SmartProfile, TimelineProcessEntry, TimelineSample,
};
use crate::i18n::LocalizedText;
use crate::models::{AppSettings, CleanupActionMode, CleanupHistoryEntry, CleanupSummary};
use crate::privacy::PrivacySettings;
use crate::security::{
    AllowlistEntry, AllowlistKind, QuarantineEntry, RuleDbStatus, SecuritySettings, VerdictKind,
};

const SETTINGS_KEY: &str = "app_settings";
const TIMELINE_WINDOW_SECS: i64 = 24 * 60 * 60;
const TIMELINE_MAX_ROWS: i64 = 1_440;
const IDLE_TRAP_MAX_ROWS: i64 = 200;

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
CREATE TABLE IF NOT EXISTS security_allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT,
    created_unix_secs INTEGER NOT NULL,
    UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS quarantine_entries (
    id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    quarantined_unix_secs INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rule_db_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version TEXT NOT NULL,
    rule_count INTEGER NOT NULL,
    hash_count INTEGER NOT NULL,
    signed_by_key_id TEXT,
    updated_unix_secs INTEGER NOT NULL,
    using_bundled_starter INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS security_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    download_usb_guard_enabled INTEGER NOT NULL,
    cloud_lookup_enabled INTEGER NOT NULL,
    malwarebazaar_enabled INTEGER NOT NULL,
    virustotal_api_key_configured INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS guard_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    daemon_mode TEXT NOT NULL,
    active_profile TEXT NOT NULL,
    idle_trap_enabled INTEGER NOT NULL,
    idle_threshold_secs INTEGER NOT NULL,
    idle_cpu_threshold REAL NOT NULL,
    idle_gpu_threshold REAL NOT NULL,
    focus_throttle_hogs INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_unix_secs INTEGER NOT NULL,
    cpu_percent REAL NOT NULL,
    memory_used_bytes INTEGER NOT NULL,
    memory_total_bytes INTEGER NOT NULL,
    disk_write_bytes_per_sec INTEGER NOT NULL,
    gpu_utilization_percent REAL,
    user_idle_secs INTEGER NOT NULL,
    top_processes_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_samples_ts
    ON timeline_samples (timestamp_unix_secs);
CREATE TABLE IF NOT EXISTS idle_trap_findings (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    detected_unix_secs INTEGER NOT NULL,
    finding_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idle_trap_findings_detected
    ON idle_trap_findings (detected_unix_secs DESC, seq DESC);
CREATE TABLE IF NOT EXISTS privacy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    clipper_guard_enabled INTEGER NOT NULL,
    sensitive_folder_watch_enabled INTEGER NOT NULL,
    watched_folders_json TEXT NOT NULL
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
            && !parent.exists()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                if let Some(ancestor) = parent.parent()
                    && !ancestor.as_os_str().is_empty()
                    && !ancestor.exists()
                {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o755)
                        .create(ancestor)?;
                    if let Ok(meta) = fs::symlink_metadata(ancestor)
                        && !meta.file_type().is_symlink()
                        && meta.is_dir()
                    {
                        let _ = fs::set_permissions(ancestor, fs::Permissions::from_mode(0o755));
                    }
                }
                match fs::DirBuilder::new().mode(0o700).create(parent) {
                    Ok(()) => {
                        if let Ok(meta) = fs::symlink_metadata(parent)
                            && !meta.file_type().is_symlink()
                            && meta.is_dir()
                        {
                            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(KraitError::Io(err)),
                }
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(path).map_err(store_err)?;
        let _mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(store_err)?;
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )
        .map_err(store_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(store_err)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let owner_only = fs::Permissions::from_mode(0o600);
            for suffix in ["", "-wal", "-shm"] {
                let candidate = if suffix.is_empty() {
                    path.to_path_buf()
                } else {
                    let mut os = path.as_os_str().to_os_string();
                    os.push(suffix);
                    PathBuf::from(os)
                };
                if fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file()) {
                    let _ = fs::set_permissions(&candidate, owner_only.clone());
                }
            }
        }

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
    /// Returns [`KraitError::Store`] if the statement fails.
    pub fn take_startup_undo(&self, entry_id: &str) -> KraitResult<Option<String>> {
        self.conn
            .query_row(
                "DELETE FROM startup_undo WHERE entry_id = ?1 RETURNING undo_payload;",
                params![entry_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_err)
    }

    /// Lists all user-configured security allowlist entries (oldest first).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or a stored row is malformed.
    pub fn list_allowlist(&self) -> KraitResult<Vec<AllowlistEntry>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, kind, value, note, created_unix_secs
                 FROM security_allowlist
                 ORDER BY id ASC;",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(store_err)?;

        let mut entries = Vec::new();
        for row in rows {
            let (id, kind_raw, value, note, created_unix_secs) = row.map_err(store_err)?;
            entries.push(AllowlistEntry {
                id,
                kind: allowlist_kind_from_str(&kind_raw)?,
                value,
                note,
                created_unix_secs,
            });
        }
        Ok(entries)
    }

    /// Adds (or updates the note on) a security allowlist entry.
    ///
    /// SHA-256 values are normalized to lowercase ASCII hex so duplicates collapse idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if `value` is blank, or [`KraitError::Store`]
    /// if the SQLite upsert fails.
    pub fn add_allowlist(
        &self,
        kind: AllowlistKind,
        value: &str,
        note: Option<&str>,
    ) -> KraitResult<AllowlistEntry> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(KraitError::InvalidInput(
                "allowlist value must not be empty".to_string(),
            ));
        }
        let stored_value = match kind {
            AllowlistKind::Sha256 => trimmed.to_ascii_lowercase(),
            AllowlistKind::Path => {
                if cfg!(windows) || is_windows_style_path(trimmed) {
                    normalize_windows_path(trimmed)
                } else {
                    trimmed.to_string()
                }
            }
        };
        let clean_note = note.map(str::trim).filter(|n| !n.is_empty());
        let now = unix_now_secs()?;

        let (id, kind_raw, out_value, out_note, created_unix_secs) = self
            .conn
            .query_row(
                "INSERT INTO security_allowlist (kind, value, note, created_unix_secs)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, value) DO UPDATE SET
                     note = COALESCE(excluded.note, security_allowlist.note)
                 RETURNING id, kind, value, note, created_unix_secs;",
                params![allowlist_kind_to_str(kind), stored_value, clean_note, now],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .map_err(store_err)?;

        Ok(AllowlistEntry {
            id,
            kind: allowlist_kind_from_str(&kind_raw)?,
            value: out_value,
            note: out_note,
            created_unix_secs,
        })
    }

    /// Removes a security allowlist entry by its row ID.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the delete fails.
    pub fn remove_allowlist(&self, id: i64) -> KraitResult<()> {
        self.conn
            .execute("DELETE FROM security_allowlist WHERE id = ?1;", params![id])
            .map_err(store_err)?;
        Ok(())
    }

    /// Checks whether a path or SHA-256 hex digest is present in the security allowlist.
    ///
    /// SHA-256 hex matching is always case-insensitive. Path matching is case-insensitive
    /// and slash-normalized on Windows (and for Windows drive/UNC paths).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if SQLite queries fail.
    pub fn is_allowlisted(&self, path: Option<&Path>, sha256: Option<&str>) -> KraitResult<bool> {
        if let Some(hash) = sha256.map(str::trim).filter(|s| !s.is_empty()) {
            let found: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM security_allowlist
                     WHERE kind = 'sha256' AND lower(value) = lower(?1)
                     LIMIT 1;",
                    params![hash],
                    |row| row.get(0),
                )
                .optional()
                .map_err(store_err)?;
            if found.is_some() {
                return Ok(true);
            }
        }

        if let Some(candidate) = path.and_then(Path::to_str).filter(|s| !s.trim().is_empty()) {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM security_allowlist WHERE kind = 'path';")
                .map_err(store_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(store_err)?;
            for row in rows {
                let stored = row.map_err(store_err)?;
                if allowlist_path_matches(&stored, candidate) {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// Inserts or replaces metadata for a quarantined item.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if `original_path` is not valid UTF-8, or
    /// [`KraitError::Store`] if serialization or the insert fails.
    pub fn insert_quarantine_entry(&self, entry: &QuarantineEntry) -> KraitResult<()> {
        if entry.score > 100 {
            return Err(KraitError::InvalidInput(format!(
                "quarantine score must be in 0..=100, got {}",
                entry.score
            )));
        }
        let path_text = path_to_utf8(&entry.original_path)?;
        let summary_json = serde_json::to_string(&entry.summary).map_err(store_err)?;
        self.conn
            .execute(
                "INSERT INTO quarantine_entries
                 (id, original_path, sha256, size_bytes, score, verdict, summary_json, quarantined_unix_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                     original_path = excluded.original_path,
                     sha256 = excluded.sha256,
                     size_bytes = excluded.size_bytes,
                     score = excluded.score,
                     verdict = excluded.verdict,
                     summary_json = excluded.summary_json,
                     quarantined_unix_secs = excluded.quarantined_unix_secs;",
                params![
                    entry.id,
                    path_text,
                    entry.sha256.to_ascii_lowercase(),
                    u64_to_i64(entry.size_bytes)?,
                    i64::from(entry.score),
                    verdict_to_str(entry.verdict),
                    summary_json,
                    entry.quarantined_unix_secs,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Lists all quarantine metadata records (newest first).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or a stored row is malformed.
    pub fn list_quarantine_entries(&self) -> KraitResult<Vec<QuarantineEntry>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, original_path, sha256, size_bytes, score, verdict, summary_json, quarantined_unix_secs
                 FROM quarantine_entries
                 ORDER BY quarantined_unix_secs DESC, id DESC;",
            )
            .map_err(store_err)?;
        let rows = stmt.query_map([], read_quarantine_row).map_err(store_err)?;

        let mut entries = Vec::new();
        for row in rows {
            entries.push(parse_quarantine_row(row.map_err(store_err)?)?);
        }
        Ok(entries)
    }

    /// Looks up a single quarantine entry by ID.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or the stored row is malformed.
    pub fn get_quarantine_entry(&self, id: &str) -> KraitResult<Option<QuarantineEntry>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, original_path, sha256, size_bytes, score, verdict, summary_json, quarantined_unix_secs
                 FROM quarantine_entries
                 WHERE id = ?1;",
                params![id],
                read_quarantine_row,
            )
            .optional()
            .map_err(store_err)?;
        row.map(parse_quarantine_row).transpose()
    }

    /// Deletes a quarantine metadata record by ID.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the delete fails.
    pub fn delete_quarantine_entry(&self, id: &str) -> KraitResult<()> {
        self.conn
            .execute("DELETE FROM quarantine_entries WHERE id = ?1;", params![id])
            .map_err(store_err)?;
        Ok(())
    }

    /// Loads the persisted rule database status, if any has been recorded.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored data is malformed.
    pub fn load_rule_db_status(&self) -> KraitResult<Option<RuleDbStatus>> {
        let row = self
            .conn
            .query_row(
                "SELECT version, rule_count, hash_count, signed_by_key_id, updated_unix_secs, using_bundled_starter
                 FROM rule_db_status
                 WHERE id = 1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        match row {
            None => Ok(None),
            Some((
                version,
                rule_count,
                hash_count,
                signed_by_key_id,
                updated_unix_secs,
                using_bundled_starter,
            )) => Ok(Some(RuleDbStatus {
                version,
                rule_count: i64_to_u64(rule_count)?,
                hash_count: i64_to_u64(hash_count)?,
                signed_by_key_id,
                updated_unix_secs,
                using_bundled_starter: i64_to_bool(using_bundled_starter)?,
            })),
        }
    }

    /// Persists the active rule database status.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if a counter overflows `i64` or the upsert fails.
    pub fn save_rule_db_status(&self, status: &RuleDbStatus) -> KraitResult<()> {
        self.conn
            .execute(
                "INSERT INTO rule_db_status
                 (id, version, rule_count, hash_count, signed_by_key_id, updated_unix_secs, using_bundled_starter)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                     version = excluded.version,
                     rule_count = excluded.rule_count,
                     hash_count = excluded.hash_count,
                     signed_by_key_id = excluded.signed_by_key_id,
                     updated_unix_secs = excluded.updated_unix_secs,
                     using_bundled_starter = excluded.using_bundled_starter;",
                params![
                    status.version,
                    u64_to_i64(status.rule_count)?,
                    u64_to_i64(status.hash_count)?,
                    status.signed_by_key_id,
                    status.updated_unix_secs,
                    i64::from(status.using_bundled_starter),
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Loads persisted Wave 2 security settings or returns [`SecuritySettings::default`].
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored flags are malformed.
    pub fn load_security_settings(&self) -> KraitResult<SecuritySettings> {
        let row = self
            .conn
            .query_row(
                "SELECT download_usb_guard_enabled, cloud_lookup_enabled, malwarebazaar_enabled,
                        virustotal_api_key_configured
                 FROM security_settings
                 WHERE id = 1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        match row {
            None => Ok(SecuritySettings::default()),
            Some((guard, cloud, mb, vt)) => Ok(SecuritySettings {
                download_usb_guard_enabled: i64_to_bool(guard)?,
                cloud_lookup_enabled: i64_to_bool(cloud)?,
                malwarebazaar_enabled: i64_to_bool(mb)?,
                virustotal_api_key_configured: i64_to_bool(vt)?,
            }),
        }
    }

    /// Persists Wave 2 security settings.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the upsert fails.
    pub fn save_security_settings(&self, settings: &SecuritySettings) -> KraitResult<()> {
        self.conn
            .execute(
                "INSERT INTO security_settings
                 (id, download_usb_guard_enabled, cloud_lookup_enabled, malwarebazaar_enabled,
                  virustotal_api_key_configured)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                     download_usb_guard_enabled = excluded.download_usb_guard_enabled,
                     cloud_lookup_enabled = excluded.cloud_lookup_enabled,
                     malwarebazaar_enabled = excluded.malwarebazaar_enabled,
                     virustotal_api_key_configured = excluded.virustotal_api_key_configured;",
                params![
                    i64::from(settings.download_usb_guard_enabled),
                    i64::from(settings.cloud_lookup_enabled),
                    i64::from(settings.malwarebazaar_enabled),
                    i64::from(settings.virustotal_api_key_configured),
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Loads persisted Wave 3A background guard settings or returns [`GuardSettings::default`].
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored values are malformed.
    pub fn load_guard_settings(&self) -> KraitResult<GuardSettings> {
        let row = self
            .conn
            .query_row(
                "SELECT daemon_mode, active_profile, idle_trap_enabled, idle_threshold_secs,
                        idle_cpu_threshold, idle_gpu_threshold, focus_throttle_hogs
                 FROM guard_settings
                 WHERE id = 1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, f64>(4)?,
                        row.get::<_, f64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        match row {
            None => Ok(GuardSettings::default()),
            Some((mode_raw, profile_raw, enabled, idle_secs, cpu_thr, gpu_thr, throttle)) => {
                Ok(GuardSettings {
                    daemon_mode: daemon_mode_from_str(&mode_raw)?,
                    active_profile: smart_profile_from_str(&profile_raw)?,
                    idle_trap_enabled: i64_to_bool(enabled)?,
                    idle_threshold_secs: i64_to_u64(idle_secs)?,
                    idle_cpu_threshold: f64_to_f32(cpu_thr)?,
                    idle_gpu_threshold: f64_to_f32(gpu_thr)?,
                    focus_throttle_hogs: i64_to_bool(throttle)?,
                })
            }
        }
    }

    /// Persists Wave 3A background guard settings.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if thresholds are non-finite, or [`KraitError::Store`]
    /// if a counter overflows `i64` or the upsert fails.
    pub fn save_guard_settings(&self, settings: &GuardSettings) -> KraitResult<()> {
        if !settings.idle_cpu_threshold.is_finite() || !settings.idle_gpu_threshold.is_finite() {
            return Err(KraitError::InvalidInput(
                "guard threshold percentages must be finite".to_string(),
            ));
        }
        self.conn
            .execute(
                "INSERT INTO guard_settings
                 (id, daemon_mode, active_profile, idle_trap_enabled, idle_threshold_secs,
                  idle_cpu_threshold, idle_gpu_threshold, focus_throttle_hogs)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                     daemon_mode = excluded.daemon_mode,
                     active_profile = excluded.active_profile,
                     idle_trap_enabled = excluded.idle_trap_enabled,
                     idle_threshold_secs = excluded.idle_threshold_secs,
                     idle_cpu_threshold = excluded.idle_cpu_threshold,
                     idle_gpu_threshold = excluded.idle_gpu_threshold,
                     focus_throttle_hogs = excluded.focus_throttle_hogs;",
                params![
                    daemon_mode_to_str(settings.daemon_mode),
                    smart_profile_to_str(settings.active_profile),
                    i64::from(settings.idle_trap_enabled),
                    u64_to_i64(settings.idle_threshold_secs)?,
                    f64::from(settings.idle_cpu_threshold),
                    f64::from(settings.idle_gpu_threshold),
                    i64::from(settings.focus_throttle_hogs),
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Inserts a 24h performance timeline sample, auto-pruning samples older than 24h
    /// relative to `sample.timestamp_unix_secs` and capping the ring buffer at `1_440` rows.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if floating-point metrics are non-finite, or
    /// [`KraitError::Store`] if serialization or SQLite statements fail.
    pub fn insert_timeline_sample(&self, sample: &TimelineSample) -> KraitResult<()> {
        if !sample.cpu_percent.is_finite()
            || sample
                .gpu_utilization_percent
                .is_some_and(|v| !v.is_finite())
            || sample
                .top_processes
                .iter()
                .any(|proc_entry| !proc_entry.cpu_percent.is_finite())
        {
            return Err(KraitError::InvalidInput(
                "timeline sample percentages must be finite".to_string(),
            ));
        }
        let top_processes_json = serde_json::to_string(&sample.top_processes).map_err(store_err)?;
        let cutoff = sample
            .timestamp_unix_secs
            .saturating_sub(TIMELINE_WINDOW_SECS);
        let mem_used = u64_to_i64(sample.memory_used_bytes)?;
        let mem_total = u64_to_i64(sample.memory_total_bytes)?;
        let disk_bps = u64_to_i64(sample.disk_write_bytes_per_sec)?;
        let idle_secs = u64_to_i64(sample.user_idle_secs)?;
        let gpu_util = sample.gpu_utilization_percent.map(f64::from);

        let tx = self.conn.unchecked_transaction().map_err(store_err)?;
        tx.execute(
            "INSERT INTO timeline_samples
             (timestamp_unix_secs, cpu_percent, memory_used_bytes, memory_total_bytes,
              disk_write_bytes_per_sec, gpu_utilization_percent, user_idle_secs, top_processes_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                sample.timestamp_unix_secs,
                f64::from(sample.cpu_percent),
                mem_used,
                mem_total,
                disk_bps,
                gpu_util,
                idle_secs,
                top_processes_json,
            ],
        )
        .map_err(store_err)?;
        tx.execute(
            "DELETE FROM timeline_samples WHERE timestamp_unix_secs < ?1;",
            params![cutoff],
        )
        .map_err(store_err)?;
        tx.execute(
            "DELETE FROM timeline_samples
             WHERE id NOT IN (
                 SELECT id FROM timeline_samples
                 ORDER BY timestamp_unix_secs DESC, id DESC
                 LIMIT ?1
             );",
            params![TIMELINE_MAX_ROWS],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Lists retained timeline samples with `timestamp_unix_secs >= since_unix_secs`
    /// in ascending timestamp order.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or a stored row is malformed.
    pub fn list_timeline_samples(&self, since_unix_secs: i64) -> KraitResult<Vec<TimelineSample>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT timestamp_unix_secs, cpu_percent, memory_used_bytes, memory_total_bytes,
                        disk_write_bytes_per_sec, gpu_utilization_percent, user_idle_secs,
                        top_processes_json
                 FROM timeline_samples
                 WHERE timestamp_unix_secs >= ?1
                 ORDER BY timestamp_unix_secs ASC, id ASC;",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![since_unix_secs], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, f64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<f64>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })
            .map_err(store_err)?;

        let mut samples = Vec::new();
        for row in rows {
            let (
                timestamp_unix_secs,
                cpu_raw,
                mem_used_raw,
                mem_total_raw,
                disk_bps_raw,
                gpu_raw,
                idle_raw,
                top_json,
            ) = row.map_err(store_err)?;
            let top_processes: Vec<TimelineProcessEntry> =
                serde_json::from_str(&top_json).map_err(store_err)?;
            samples.push(TimelineSample {
                timestamp_unix_secs,
                cpu_percent: f64_to_f32(cpu_raw)?,
                memory_used_bytes: i64_to_u64(mem_used_raw)?,
                memory_total_bytes: i64_to_u64(mem_total_raw)?,
                disk_write_bytes_per_sec: i64_to_u64(disk_bps_raw)?,
                gpu_utilization_percent: gpu_raw.map(f64_to_f32).transpose()?,
                user_idle_secs: i64_to_u64(idle_raw)?,
                top_processes,
            });
        }
        Ok(samples)
    }

    /// Inserts or updates an [`IdleTrapFinding`] and caps the table at the latest `200` rows.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if `score > 100` or float metrics are non-finite,
    /// or [`KraitError::Store`] if serialization or SQLite statements fail.
    pub fn insert_idle_trap_finding(&self, finding: &IdleTrapFinding) -> KraitResult<()> {
        if finding.id.trim().is_empty() {
            return Err(KraitError::InvalidInput(
                "idle trap finding id must not be empty".to_string(),
            ));
        }
        if finding.score > 100 {
            return Err(KraitError::InvalidInput(format!(
                "idle trap finding score must be in 0..=100, got {}",
                finding.score
            )));
        }
        if !finding.peak_cpu_percent.is_finite()
            || !finding.post_input_cpu_percent.is_finite()
            || !finding.drop_percent.is_finite()
            || finding.peak_gpu_percent.is_some_and(|v| !v.is_finite())
        {
            return Err(KraitError::InvalidInput(
                "idle trap finding percentages must be finite".to_string(),
            ));
        }
        let finding_json = serde_json::to_string(finding).map_err(store_err)?;
        let tx = self.conn.unchecked_transaction().map_err(store_err)?;
        tx.execute(
            "INSERT INTO idle_trap_findings (id, detected_unix_secs, finding_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 detected_unix_secs = excluded.detected_unix_secs,
                 finding_json = excluded.finding_json;",
            params![finding.id, finding.detected_unix_secs, finding_json],
        )
        .map_err(store_err)?;
        tx.execute(
            "DELETE FROM idle_trap_findings
             WHERE seq NOT IN (
                 SELECT seq FROM idle_trap_findings
                 ORDER BY detected_unix_secs DESC, seq DESC
                 LIMIT ?1
             );",
            params![IDLE_TRAP_MAX_ROWS],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Lists up to `limit` stored Idle-Trap findings in descending detection timestamp order.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored JSON is malformed.
    pub fn list_idle_trap_findings(&self, limit: usize) -> KraitResult<Vec<IdleTrapFinding>> {
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT finding_json
                 FROM idle_trap_findings
                 ORDER BY detected_unix_secs DESC, seq DESC
                 LIMIT ?1;",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![sql_limit], |row| row.get::<_, String>(0))
            .map_err(store_err)?;

        let mut findings = Vec::new();
        for row in rows {
            let json = row.map_err(store_err)?;
            findings.push(serde_json::from_str(&json).map_err(store_err)?);
        }
        Ok(findings)
    }

    /// Loads persisted Wave 3B privacy settings or returns [`PrivacySettings::default`]
    /// (both opt-in watchers `false`, empty `watched_folders`).
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::Store`] if the query fails or stored values are malformed.
    pub fn load_privacy_settings(&self) -> KraitResult<PrivacySettings> {
        let row = self
            .conn
            .query_row(
                "SELECT clipper_guard_enabled, sensitive_folder_watch_enabled, watched_folders_json
                 FROM privacy_settings
                 WHERE id = 1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        match row {
            None => Ok(PrivacySettings::default()),
            Some((clipper, folder_watch, folders_json)) => {
                let raw_folders: Vec<String> =
                    serde_json::from_str(&folders_json).map_err(store_err)?;
                Ok(PrivacySettings {
                    clipper_guard_enabled: i64_to_bool(clipper)?,
                    sensitive_folder_watch_enabled: i64_to_bool(folder_watch)?,
                    watched_folders: raw_folders.into_iter().map(PathBuf::from).collect(),
                })
            }
        }
    }

    /// Persists Wave 3B privacy settings into the single-row `privacy_settings` table (`id = 1`),
    /// validating UTF-8 / non-empty `watched_folders` and deduplicating repeated entries.
    ///
    /// # Errors
    ///
    /// Returns [`KraitError::InvalidInput`] if any watched folder path is empty or not valid UTF-8,
    /// or [`KraitError::Store`] if serialization or the SQLite upsert fails.
    pub fn save_privacy_settings(&self, settings: &PrivacySettings) -> KraitResult<()> {
        let mut seen = HashSet::new();
        let mut deduped = Vec::with_capacity(settings.watched_folders.len());
        for folder in &settings.watched_folders {
            let text = path_to_utf8(folder)?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(KraitError::InvalidInput(
                    "watched folder path must not be empty".to_string(),
                ));
            }
            let key = if cfg!(windows) || is_windows_style_path(trimmed) {
                normalize_windows_path(trimmed)
            } else {
                trimmed.to_string()
            };
            if seen.insert(key) {
                deduped.push(trimmed);
            }
        }

        let folders_json = serde_json::to_string(&deduped).map_err(store_err)?;
        self.conn
            .execute(
                "INSERT INTO privacy_settings
                 (id, clipper_guard_enabled, sensitive_folder_watch_enabled, watched_folders_json)
                 VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET
                     clipper_guard_enabled = excluded.clipper_guard_enabled,
                     sensitive_folder_watch_enabled = excluded.sensitive_folder_watch_enabled,
                     watched_folders_json = excluded.watched_folders_json;",
                params![
                    i64::from(settings.clipper_guard_enabled),
                    i64::from(settings.sensitive_folder_watch_enabled),
                    folders_json,
                ],
            )
            .map_err(store_err)?;
        Ok(())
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

const fn allowlist_kind_to_str(kind: AllowlistKind) -> &'static str {
    match kind {
        AllowlistKind::Path => "path",
        AllowlistKind::Sha256 => "sha256",
    }
}

fn allowlist_kind_from_str(raw: &str) -> KraitResult<AllowlistKind> {
    match raw {
        "path" => Ok(AllowlistKind::Path),
        "sha256" => Ok(AllowlistKind::Sha256),
        other => Err(KraitError::Store(format!(
            "unknown allowlist kind: {other}"
        ))),
    }
}

const fn verdict_to_str(verdict: VerdictKind) -> &'static str {
    match verdict {
        VerdictKind::Clean => "clean",
        VerdictKind::Suspicious => "suspicious",
        VerdictKind::Malicious => "malicious",
    }
}

fn verdict_from_str(raw: &str) -> KraitResult<VerdictKind> {
    match raw {
        "clean" => Ok(VerdictKind::Clean),
        "suspicious" => Ok(VerdictKind::Suspicious),
        "malicious" => Ok(VerdictKind::Malicious),
        other => Err(KraitError::Store(format!(
            "unknown quarantine verdict: {other}"
        ))),
    }
}

fn i64_to_bool(raw: i64) -> KraitResult<bool> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(KraitError::Store(format!(
            "invalid stored boolean integer: {other}"
        ))),
    }
}

#[allow(clippy::cast_possible_truncation)]
fn f64_to_f32(raw: f64) -> KraitResult<f32> {
    if !raw.is_finite() {
        return Err(KraitError::Store(format!("non-finite stored float: {raw}")));
    }
    let narrowed = raw as f32;
    if !narrowed.is_finite() {
        return Err(KraitError::Store(format!(
            "stored float out of f32 range: {raw}"
        )));
    }
    Ok(narrowed)
}

const fn daemon_mode_to_str(mode: DaemonMode) -> &'static str {
    match mode {
        DaemonMode::Off => "off",
        DaemonMode::Session => "session",
        DaemonMode::SystemService => "system_service",
    }
}

fn daemon_mode_from_str(raw: &str) -> KraitResult<DaemonMode> {
    match raw {
        "off" => Ok(DaemonMode::Off),
        "session" => Ok(DaemonMode::Session),
        "system_service" => Ok(DaemonMode::SystemService),
        other => Err(KraitError::Store(format!("unknown daemon mode: {other}"))),
    }
}

const fn smart_profile_to_str(profile: SmartProfile) -> &'static str {
    match profile {
        SmartProfile::Standard => "standard",
        SmartProfile::AfkGuard => "afk_guard",
        SmartProfile::FocusGame => "focus_game",
    }
}

fn smart_profile_from_str(raw: &str) -> KraitResult<SmartProfile> {
    match raw {
        "standard" => Ok(SmartProfile::Standard),
        "afk_guard" => Ok(SmartProfile::AfkGuard),
        "focus_game" => Ok(SmartProfile::FocusGame),
        other => Err(KraitError::Store(format!("unknown smart profile: {other}"))),
    }
}

type RawQuarantineRow = (String, String, String, i64, i64, String, String, i64);

fn read_quarantine_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawQuarantineRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

fn parse_quarantine_row(raw: RawQuarantineRow) -> KraitResult<QuarantineEntry> {
    let (
        id,
        original_path,
        sha256,
        size_raw,
        score_raw,
        verdict_raw,
        summary_json,
        quarantined_unix_secs,
    ) = raw;
    let score = u8::try_from(score_raw)
        .ok()
        .filter(|&s| s <= 100)
        .ok_or_else(|| KraitError::Store(format!("invalid quarantine score: {score_raw}")))?;
    let summary: LocalizedText = serde_json::from_str(&summary_json).map_err(store_err)?;
    Ok(QuarantineEntry {
        id,
        original_path: PathBuf::from(original_path),
        sha256,
        size_bytes: i64_to_u64(size_raw)?,
        score,
        verdict: verdict_from_str(&verdict_raw)?,
        summary,
        quarantined_unix_secs,
    })
}

fn is_windows_style_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    matches!(bytes, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        || s.starts_with(r"\\")
}

fn strip_windows_verbatim_drive_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        if rb.first().is_some_and(u8::is_ascii_alphabetic)
            && rb.get(1) == Some(&b':')
            && rb.get(2) == Some(&b'\\')
        {
            return rest;
        }
    }
    s
}

fn normalize_windows_path(s: &str) -> String {
    let replaced = s.trim().replace('/', "\\");
    let stripped = strip_windows_verbatim_drive_prefix(&replaced);
    let mut normalized = stripped.to_owned();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized.to_lowercase()
}

fn allowlist_path_matches(stored: &str, candidate: &str) -> bool {
    if cfg!(windows) || (is_windows_style_path(stored) && is_windows_style_path(candidate)) {
        normalize_windows_path(stored) == normalize_windows_path(candidate)
    } else {
        stored == candidate
    }
}

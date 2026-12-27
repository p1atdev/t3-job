use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::config::{RuntimePaths, reject_control_chars};
use crate::fs_sec::{
    append_secure_file, ensure_regular_file_0600, ensure_secure_dir, verify_optional_regular_0600,
};
use crate::pueue::{DoneResult, PueueTaskInfo, TaskLifecycle};
use crate::security::{
    SecretString, SignatureEncoding, random_id, redact_url, validate_alias, validate_header_name,
    validate_signature_prefix, validate_thread_id, validate_webhook_url,
};

pub const DEFAULT_SIGNATURE_HEADER: &str = "X-T3-Job-Signature";
pub const DEFAULT_SIGNATURE_PREFIX: &str = "sha256=";
pub const DEFAULT_HOOK_TTL_DAYS: u32 = 30;
pub const DEFAULT_LOG_TAIL_LINES: u32 = 30;
pub const MAX_LOG_TAIL_LINES: u32 = 30;
pub const DISPATCH_LEASE_SECS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WatchMode {
    #[default]
    AllOrFail,
    All,
    Each,
}

impl WatchMode {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AllOrFail => "all-or-fail",
            Self::All => "all",
            Self::Each => "each",
        }
    }

    /// Parses a watch mode (`all-or-fail`, `all`, or `each`).
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` does not match a supported watch mode.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all-or-fail" | "all_or_fail" => Ok(Self::AllOrFail),
            "all" => Ok(Self::All),
            "each" => Ok(Self::Each),
            other => bail!("invalid watch mode '{other}' (expected: all-or-fail, all, or each)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookPublicInfo {
    pub alias: String,
    pub url_masked: String,
    pub has_secret: bool,
    pub header: String,
    pub prefix: String,
    pub encoding: SignatureEncoding,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: Option<String>,
    pub expired: bool,
}

#[derive(Debug, Clone)]
pub struct HookRecord {
    pub alias: String,
    pub url: SecretString,
    pub secret: Option<SecretString>,
    pub header: String,
    pub prefix: String,
    pub encoding: SignatureEncoding,
    pub expires_at: Option<String>,
}

impl HookRecord {
    #[must_use]
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .is_some_and(|exp| exp.with_timezone(&Utc) <= now)
    }
}

#[derive(Debug, Clone)]
pub struct HookUpsertParams {
    pub alias: String,
    pub url: SecretString,
    pub secret: Option<SecretString>,
    pub header: Option<String>,
    pub prefix: Option<String>,
    pub encoding: Option<SignatureEncoding>,
    pub ttl_days: Option<u32>,
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherRecord {
    pub id: String,
    pub hook_alias: String,
    pub mode: WatchMode,
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub task_ids: Vec<u64>,
    pub log_tail_lines: u32,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub fired_at: Option<String>,
    pub last_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing)]
    pub baseline_history_seq: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WatcherCreateParams<'a> {
    pub hook_alias: &'a str,
    pub task_ids: &'a [u64],
    pub mode: WatchMode,
    pub label: Option<String>,
    pub thread_id: Option<String>,
    pub log_tail_lines: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredDispatch {
    pub id: i64,
    pub watch_id: String,
    pub hook_alias: String,
    pub event: String,
    pub outcome: String,
    pub status: String,
    pub payload_json: String,
    pub thread_id: Option<String>,
    pub watcher_state: Option<String>,
    pub router_forwarded_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub recorded_at: String,
    pub id: u64,
    pub group: Option<String>,
    pub label: Option<String>,
    pub path: Option<String>,
    pub result: String,
    pub exit_code: Option<i32>,
    pub enqueued_at: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawn_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_lookup: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchRecord {
    pub id: i64,
    pub watch_id: String,
    pub hook_alias: String,
    pub triggered_by_task_id: Option<u64>,
    pub outcome: String,
    pub status: String,
    pub http_status: Option<u16>,
    pub attempts: u32,
    pub error: Option<String>,
    pub created_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ClaimHookState {
    Ready(HookRecord),
    Missing,
    Expired,
}

#[derive(Debug, Clone)]
pub struct ClaimedDispatch {
    pub dispatch_id: i64,
    pub watcher: WatcherRecord,
    pub hook_state: ClaimHookState,
    pub event: String,
    pub outcome: String,
    pub triggered_by_task_id: Option<u64>,
    pub fired_at: String,
    pub tasks: Vec<PueueTaskInfo>,
}

#[derive(Debug, Clone)]
pub struct RetryableDispatch {
    pub dispatch_id: i64,
    pub watch_id: String,
    pub hook: HookRecord,
    pub event: String,
    pub outcome: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneSummary {
    pub expired_hooks_removed: usize,
    pub active_watchers_cancelled: usize,
    pub inactive_watchers_removed: usize,
}

#[derive(Debug)]
pub struct StateStore {
    conn: Connection,
    db_path: PathBuf,
    history_path: PathBuf,
}

impl StateStore {
    /// Opens or creates the SQLite state store after enforcing directory and file permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if permission checks fail, symlinks are detected, or SQLite initialization fails.
    pub fn open(paths: &RuntimePaths) -> Result<Self> {
        ensure_secure_dir(&paths.state_dir)?;
        ensure_regular_file_0600(&paths.db_path, true)?;

        let wal_path = sidecar_path(&paths.db_path, "-wal");
        let shm_path = sidecar_path(&paths.db_path, "-shm");
        let journal_path = sidecar_path(&paths.db_path, "-journal");
        verify_optional_regular_0600(&wal_path)?;
        verify_optional_regular_0600(&shm_path)?;
        verify_optional_regular_0600(&journal_path)?;

        let conn = Connection::open(&paths.db_path).with_context(|| {
            format!("failed to open SQLite database {}", paths.db_path.display())
        })?;
        conn.pragma_update(None, "busy_timeout", 5000i64)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        ensure_regular_file_0600(&paths.db_path, false)?;
        verify_optional_regular_0600(&wal_path)?;
        verify_optional_regular_0600(&shm_path)?;
        verify_optional_regular_0600(&journal_path)?;

        let mut store = Self {
            conn,
            db_path: paths.db_path.clone(),
            history_path: paths.history_path.clone(),
        };
        store.init_schema()?;
        Ok(store)
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    #[must_use]
    pub fn history_path(&self) -> &Path {
        &self.history_path
    }

    fn init_schema(&mut self) -> Result<()> {
        self.conn.execute_batch(
            r"
            CREATE TABLE IF NOT EXISTS hooks (
                alias TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                secret TEXT,
                signature_header TEXT NOT NULL,
                signature_prefix TEXT NOT NULL,
                signature_encoding TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT
            );

            CREATE TABLE IF NOT EXISTS watchers (
                id TEXT PRIMARY KEY,
                hook_alias TEXT NOT NULL,
                mode TEXT NOT NULL,
                label TEXT,
                thread_id TEXT,
                task_ids_json TEXT NOT NULL,
                log_tail_lines INTEGER NOT NULL DEFAULT 30,
                state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                fired_at TEXT,
                last_outcome TEXT,
                baseline_history_seq INTEGER NOT NULL DEFAULT 0,
                lease_expires_at TEXT,
                delivery_status TEXT,
                last_http_status INTEGER,
                last_error TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_watchers_state ON watchers(state);
            CREATE INDEX IF NOT EXISTS idx_watchers_hook ON watchers(hook_alias);

            CREATE TABLE IF NOT EXISTS watcher_task_fires (
                watch_id TEXT NOT NULL,
                task_id INTEGER NOT NULL,
                fired_at TEXT NOT NULL,
                PRIMARY KEY (watch_id, task_id)
            );

            CREATE TABLE IF NOT EXISTS dispatches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                watch_id TEXT NOT NULL,
                hook_alias TEXT NOT NULL,
                triggered_by_task_id INTEGER,
                event TEXT NOT NULL DEFAULT 'job.watch.completed',
                outcome TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                http_status INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                lease_expires_at TEXT,
                router_forwarded_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_dispatches_watch ON dispatches(watch_id);
            CREATE INDEX IF NOT EXISTS idx_dispatches_status ON dispatches(status);

            CREATE TABLE IF NOT EXISTS history (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                recorded_at TEXT NOT NULL,
                task_id INTEGER NOT NULL,
                group_name TEXT,
                label TEXT,
                path TEXT,
                result TEXT NOT NULL,
                exit_code INTEGER,
                spawn_error TEXT,
                enqueued_at TEXT,
                start_time TEXT,
                end_time TEXT,
                command TEXT,
                status_lookup TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_history_task_id ON history(task_id);
            ",
        )?;
        self.ensure_migrations()?;
        Ok(())
    }

    fn ensure_migrations(&mut self) -> Result<()> {
        let watcher_migrations = [
            (
                "baseline_history_seq",
                "ALTER TABLE watchers ADD COLUMN baseline_history_seq INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "lease_expires_at",
                "ALTER TABLE watchers ADD COLUMN lease_expires_at TEXT",
            ),
            (
                "delivery_status",
                "ALTER TABLE watchers ADD COLUMN delivery_status TEXT",
            ),
            (
                "last_http_status",
                "ALTER TABLE watchers ADD COLUMN last_http_status INTEGER",
            ),
            (
                "last_error",
                "ALTER TABLE watchers ADD COLUMN last_error TEXT",
            ),
            (
                "thread_id",
                "ALTER TABLE watchers ADD COLUMN thread_id TEXT",
            ),
        ];
        let dispatch_migrations = [
            (
                "event",
                "ALTER TABLE dispatches ADD COLUMN event TEXT NOT NULL DEFAULT 'job.watch.completed'",
            ),
            (
                "lease_expires_at",
                "ALTER TABLE dispatches ADD COLUMN lease_expires_at TEXT",
            ),
            (
                "router_forwarded_at",
                "ALTER TABLE dispatches ADD COLUMN router_forwarded_at TEXT",
            ),
        ];

        let watcher_cols = table_columns(&self.conn, "watchers")?;
        let dispatch_cols = table_columns(&self.conn, "dispatches")?;
        let needs_migration = watcher_migrations
            .iter()
            .any(|(c, _)| !watcher_cols.contains(*c))
            || dispatch_migrations
                .iter()
                .any(|(c, _)| !dispatch_cols.contains(*c));
        if !needs_migration {
            return Ok(());
        }

        // Re-check inside an IMMEDIATE write transaction to prevent concurrent migration races.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let watcher_cols_tx = table_columns(&tx, "watchers")?;
        for (col, ddl) in watcher_migrations {
            if !watcher_cols_tx.contains(col) {
                tx.execute(ddl, [])?;
            }
        }
        let dispatch_cols_tx = table_columns(&tx, "dispatches")?;
        for (col, ddl) in dispatch_migrations {
            if !dispatch_cols_tx.contains(col) {
                tx.execute(ddl, [])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Registers or updates a webhook hook alias.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, an empty secret is supplied, overwriting
    /// would hijack active watchers without `overwrite`, or the SQLite write fails.
    pub fn upsert_hook(&mut self, params: HookUpsertParams) -> Result<HookPublicInfo> {
        validate_alias(&params.alias)?;
        let validated_url = validate_webhook_url(params.url.expose())?;
        let header = params
            .header
            .unwrap_or_else(|| DEFAULT_SIGNATURE_HEADER.to_string());
        validate_header_name(&header)?;
        let prefix = params
            .prefix
            .unwrap_or_else(|| DEFAULT_SIGNATURE_PREFIX.to_string());
        validate_signature_prefix(&prefix)?;
        let encoding = params.encoding.unwrap_or(SignatureEncoding::Hex);

        // [P3-1] Reject explicit empty secret instead of silently treating as unsigned.
        let secret_val = match params.secret {
            Some(s) => {
                if s.is_empty() {
                    bail!("webhook secret cannot be empty (omit secret if unsigned)");
                }
                Some(s.expose().to_string())
            }
            None => None,
        };

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let ttl_days = params.ttl_days.unwrap_or(DEFAULT_HOOK_TTL_DAYS);
        let expires_at = if ttl_days == 0 {
            None
        } else {
            Some((now + ChronoDuration::days(i64::from(ttl_days))).to_rfc3339())
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT url, created_at FROM hooks WHERE alias = ?1",
                params![&params.alias],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        // [P2-4] Refuse overwriting an existing hook URL while active watchers depend on it
        // unless `overwrite` is explicitly requested.
        if let Some((existing_url, _)) = &existing
            && existing_url != validated_url.as_str()
            && !params.overwrite
        {
            let active_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM watchers WHERE hook_alias = ?1 AND state IN ('active', 'dispatching', 'delivery_failed')",
                params![&params.alias],
                |row| row.get(0),
            )?;
            if active_count > 0 {
                bail!(
                    "hook alias '{}' already has {active_count} active/pending watcher(s) bound to a different URL; use a thread-specific alias (e.g. 'thread-<id>') or pass --overwrite / overwrite=true",
                    params.alias
                );
            }
        }

        let created_at = existing.map_or_else(|| now_str.clone(), |(_, c)| c);

        tx.execute(
            r"
            INSERT INTO hooks (
                alias, url, secret, signature_header, signature_prefix, signature_encoding,
                created_at, updated_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(alias) DO UPDATE SET
                url = excluded.url,
                secret = excluded.secret,
                signature_header = excluded.signature_header,
                signature_prefix = excluded.signature_prefix,
                signature_encoding = excluded.signature_encoding,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at
            ",
            params![
                &params.alias,
                validated_url.as_str(),
                secret_val.as_deref(),
                &header,
                &prefix,
                encoding.as_str(),
                &created_at,
                &now_str,
                expires_at.as_deref(),
            ],
        )?;
        tx.commit()?;

        Ok(HookPublicInfo {
            alias: params.alias,
            url_masked: redact_url(validated_url.as_str()),
            has_secret: secret_val.is_some(),
            header,
            prefix,
            encoding,
            created_at,
            updated_at: now_str,
            expires_at,
            expired: false,
        })
    }

    /// Lists all registered hooks with masked URLs and secret presence flags.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the `hooks` table fails.
    pub fn list_hooks(&self) -> Result<Vec<HookPublicInfo>> {
        let now = Utc::now();
        let mut stmt = self.conn.prepare(
            r"
            SELECT alias, url, secret, signature_header, signature_prefix, signature_encoding,
                   created_at, updated_at, expires_at
            FROM hooks
            ORDER BY alias ASC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let alias: String = row.get(0)?;
            let raw_url: String = row.get(1)?;
            let raw_secret: Option<String> = row.get(2)?;
            let header: String = row.get(3)?;
            let prefix: String = row.get(4)?;
            let encoding_str: String = row.get(5)?;
            let created_at: String = row.get(6)?;
            let updated_at: String = row.get(7)?;
            let expires_at: Option<String> = row.get(8)?;
            Ok((
                alias,
                raw_url,
                raw_secret,
                header,
                prefix,
                encoding_str,
                created_at,
                updated_at,
                expires_at,
            ))
        })?;

        let mut out = Vec::new();
        for item in rows {
            let (
                alias,
                raw_url,
                raw_secret,
                header,
                prefix,
                encoding_str,
                created_at,
                updated_at,
                expires_at,
            ) = item?;
            let expired = expires_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|exp| exp.with_timezone(&Utc) <= now);
            out.push(HookPublicInfo {
                alias,
                url_masked: redact_url(&raw_url),
                has_secret: raw_secret.as_deref().is_some_and(|s| !s.is_empty()),
                header,
                prefix,
                encoding: SignatureEncoding::parse(&encoding_str).unwrap_or_default(),
                created_at,
                updated_at,
                expires_at,
                expired,
            });
        }
        Ok(out)
    }

    /// Deletes a hook alias and cancels any active/pending/failed watchers bound to it.
    ///
    /// # Errors
    ///
    /// Returns an error if `alias` is invalid or the SQLite transaction fails.
    pub fn remove_hook(&mut self, alias: &str) -> Result<(bool, usize)> {
        validate_alias(alias)?;
        let now_str = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = tx.execute("DELETE FROM hooks WHERE alias = ?1", params![alias])?;
        let cancelled = tx.execute(
            "UPDATE watchers SET state = 'cancelled', lease_expires_at = NULL, updated_at = ?1 WHERE hook_alias = ?2 AND state IN ('active', 'dispatching', 'delivery_failed')",
            params![&now_str, alias],
        )?;
        tx.commit()?;
        Ok((deleted > 0, cancelled))
    }

    /// Removes expired hooks, cancels their active watchers, and purges old inactive watchers.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQLite transaction fails.
    pub fn prune(&mut self, watch_retention_days: u32) -> Result<PruneSummary> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let cutoff = (now - ChronoDuration::days(i64::from(watch_retention_days))).to_rfc3339();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let mut expired_aliases = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT alias, expires_at FROM hooks WHERE expires_at IS NOT NULL")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for item in rows {
                let (alias, exp_str) = item?;
                if DateTime::parse_from_rfc3339(&exp_str)
                    .is_ok_and(|dt| dt.with_timezone(&Utc) <= now)
                {
                    expired_aliases.push(alias);
                }
            }
        }

        let mut active_watchers_cancelled = 0usize;
        for alias in &expired_aliases {
            tx.execute("DELETE FROM hooks WHERE alias = ?1", params![alias])?;
            active_watchers_cancelled += tx.execute(
                "UPDATE watchers SET state = 'cancelled', lease_expires_at = NULL, updated_at = ?1 WHERE hook_alias = ?2 AND state IN ('active', 'dispatching', 'delivery_failed')",
                params![&now_str, alias],
            )?;
        }

        let mut stale_watch_ids = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, updated_at FROM watchers WHERE state IN ('delivered', 'fired', 'cancelled')",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for item in rows {
                let (wid, updated) = item?;
                let is_stale = if watch_retention_days == 0 {
                    true
                } else {
                    DateTime::parse_from_rfc3339(&updated)
                        .ok()
                        .zip(DateTime::parse_from_rfc3339(&cutoff).ok())
                        .is_some_and(|(u, c)| u <= c)
                };
                if is_stale {
                    stale_watch_ids.push(wid);
                }
            }
        }

        for wid in &stale_watch_ids {
            tx.execute(
                "DELETE FROM watcher_task_fires WHERE watch_id = ?1",
                params![wid],
            )?;
            tx.execute("DELETE FROM dispatches WHERE watch_id = ?1", params![wid])?;
            tx.execute("DELETE FROM watchers WHERE id = ?1", params![wid])?;
        }

        tx.commit()?;
        Ok(PruneSummary {
            expired_hooks_removed: expired_aliases.len(),
            active_watchers_cancelled,
            inactive_watchers_removed: stale_watch_ids.len(),
        })
    }

    /// Creates an active watcher bound to an existing non-expired hook alias.
    ///
    /// # Errors
    ///
    /// Returns an error if inputs are invalid, the hook is missing or expired,
    /// or the SQLite transaction fails.
    pub fn create_watcher(&mut self, create: WatcherCreateParams<'_>) -> Result<WatcherRecord> {
        validate_alias(create.hook_alias)?;
        if let Some(lbl) = &create.label {
            reject_control_chars("watch label", lbl)?;
        }
        if let Some(tid) = &create.thread_id {
            validate_thread_id(tid)?;
        }
        if create.task_ids.is_empty() {
            bail!("watch requires at least one task id");
        }
        let mut uniq: BTreeSet<u64> = BTreeSet::new();
        for &id in create.task_ids {
            uniq.insert(id);
        }
        let sorted_ids: Vec<u64> = uniq.into_iter().collect();
        let clamped_lines = create.log_tail_lines.min(MAX_LOG_TAIL_LINES);

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let watch_id = random_id("w_")?;
        let task_ids_json = serde_json::to_string(&sorted_ids)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hook = load_hook_in_tx(&tx, create.hook_alias)?;
        let Some(hook) = hook else {
            bail!(
                "unknown hook alias '{}' (register it with `t3-job hook set` or `job_bind_hook`)",
                create.hook_alias
            );
        };
        if hook.is_expired_at(now) {
            bail!(
                "hook alias '{}' has expired; re-register it before creating a watch",
                create.hook_alias
            );
        }

        let baseline_seq: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM history", [], |row| {
                row.get(0)
            })?;

        tx.execute(
            r"
            INSERT INTO watchers (
                id, hook_alias, mode, label, thread_id, task_ids_json, log_tail_lines, state,
                created_at, updated_at, fired_at, last_outcome, baseline_history_seq,
                lease_expires_at, delivery_status, last_http_status, last_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, NULL, NULL, ?10, NULL, NULL, NULL, NULL)
            ",
            params![
                &watch_id,
                create.hook_alias,
                create.mode.as_str(),
                create.label.as_deref(),
                create.thread_id.as_deref(),
                &task_ids_json,
                i64::from(clamped_lines),
                &now_str,
                &now_str,
                baseline_seq,
            ],
        )?;
        tx.commit()?;

        Ok(WatcherRecord {
            id: watch_id,
            hook_alias: create.hook_alias.to_string(),
            mode: create.mode,
            label: create.label,
            thread_id: create.thread_id,
            task_ids: sorted_ids,
            log_tail_lines: clamped_lines,
            state: "active".to_string(),
            created_at: now_str.clone(),
            updated_at: now_str,
            fired_at: None,
            last_outcome: None,
            delivery_status: None,
            last_http_status: None,
            last_error: None,
            baseline_history_seq: baseline_seq,
            lease_expires_at: None,
        })
    }

    /// Lists active/pending/failed watchers, or all watchers when `include_inactive` is true.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the `watchers` table fails.
    pub fn list_watchers(&self, include_inactive: bool) -> Result<Vec<WatcherRecord>> {
        let sql = if include_inactive {
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome, delivery_status, last_http_status, last_error, baseline_history_seq, lease_expires_at, thread_id FROM watchers ORDER BY created_at DESC"
        } else {
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome, delivery_status, last_http_status, last_error, baseline_history_seq, lease_expires_at, thread_id FROM watchers WHERE state IN ('active', 'dispatching', 'delivery_failed') ORDER BY created_at DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], map_watcher_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Fetches a single watcher record by ID.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the `watchers` table fails.
    pub fn get_watcher(&self, watch_id: &str) -> Result<Option<WatcherRecord>> {
        self.conn
            .query_row(
                "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome, delivery_status, last_http_status, last_error, baseline_history_seq, lease_expires_at, thread_id FROM watchers WHERE id = ?1",
                params![watch_id],
                map_watcher_row,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Looks up a stored dispatch and its originating `thread_id` for deterministic routing.
    ///
    /// # Errors
    ///
    /// Returns an error if querying SQLite fails.
    pub fn get_dispatch_for_router(&self, dispatch_id: i64) -> Result<Option<StoredDispatch>> {
        self.conn
            .query_row(
                r"
                SELECT d.id, d.watch_id, d.hook_alias, d.event, d.outcome, d.status,
                       d.payload_json, w.thread_id, w.state, d.router_forwarded_at
                FROM dispatches d
                LEFT JOIN watchers w ON w.id = d.watch_id
                WHERE d.id = ?1
                ",
                params![dispatch_id],
                |row| {
                    Ok(StoredDispatch {
                        id: row.get(0)?,
                        watch_id: row.get(1)?,
                        hook_alias: row.get(2)?,
                        event: row.get(3)?,
                        outcome: row.get(4)?,
                        status: row.get(5)?,
                        payload_json: row.get(6)?,
                        thread_id: row.get(7)?,
                        watcher_state: row.get(8)?,
                        router_forwarded_at: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Atomically marks a dispatch as forwarded by the router (at-most-once guard).
    ///
    /// Returns `Ok(true)` iff this call transitioned `router_forwarded_at` from `NULL` to a timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQLite transaction fails.
    pub fn claim_dispatch_for_router_forward(&mut self, dispatch_id: i64) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            r"
            UPDATE dispatches
            SET router_forwarded_at = ?1
            WHERE id = ?2
              AND router_forwarded_at IS NULL
              AND NOT EXISTS (
                SELECT 1 FROM watchers w WHERE w.id = dispatches.watch_id AND w.state = 'cancelled'
              )
            ",
            params![&now_str, dispatch_id],
        )?;
        tx.commit()?;
        Ok(updated == 1)
    }

    /// Cancels an active, dispatching, or delivery-failed watcher.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQLite transaction fails.
    pub fn cancel_watcher(&mut self, watch_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE watchers SET state = 'cancelled', lease_expires_at = NULL, updated_at = ?1 WHERE id = ?2 AND state IN ('active', 'dispatching', 'delivery_failed')",
            params![&now_str, watch_id],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Lists dispatch audit records, optionally filtered by `watch_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the `dispatches` table fails.
    pub fn list_dispatches(&self, watch_id: Option<&str>) -> Result<Vec<DispatchRecord>> {
        let mut out = Vec::new();
        if let Some(wid) = watch_id {
            let mut stmt = self.conn.prepare(
                "SELECT id, watch_id, hook_alias, triggered_by_task_id, outcome, status, http_status, attempts, error, created_at, completed_at FROM dispatches WHERE watch_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![wid], map_dispatch_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, watch_id, hook_alias, triggered_by_task_id, outcome, status, http_status, attempts, error, created_at, completed_at FROM dispatches ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([], map_dispatch_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Records task completion in SQLite `history` AND appends to `history.jsonl` (0600, `O_NOFOLLOW`).
    ///
    /// # Errors
    ///
    /// Returns an error if appending to the history file or inserting into SQLite fails.
    pub fn record_history(&mut self, rec: &HistoryRecord) -> Result<()> {
        let mut line = serde_json::to_string(rec)?;
        line.push('\n');
        append_secure_file(&self.history_path, line.as_bytes())?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            r"
            INSERT INTO history (
                recorded_at, task_id, group_name, label, path, result, exit_code,
                spawn_error, enqueued_at, start_time, end_time, command, status_lookup
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ",
            params![
                &rec.recorded_at,
                u64_to_i64(rec.id)?,
                rec.group.as_deref(),
                rec.label.as_deref(),
                rec.path.as_deref(),
                &rec.result,
                rec.exit_code,
                rec.spawn_error.as_deref(),
                rec.enqueued_at.as_deref(),
                rec.start.as_deref(),
                rec.end.as_deref(),
                rec.command.as_deref(),
                rec.status_lookup.as_deref(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reads the most recent `limit` completion records in chronological order.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the `history` table fails.
    pub fn read_history(&self, limit: usize) -> Result<Vec<HistoryRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            r"
            SELECT recorded_at, task_id, group_name, label, path, result, exit_code,
                   enqueued_at, start_time, end_time, command, spawn_error, status_lookup
            FROM history
            ORDER BY seq DESC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map(params![usize_to_i64(limit)], |row| {
            Ok(HistoryRecord {
                recorded_at: row.get(0)?,
                id: i64_to_u64_sql(row.get(1)?, 1)?,
                group: row.get(2)?,
                label: row.get(3)?,
                path: row.get(4)?,
                result: row.get(5)?,
                exit_code: row.get(6)?,
                enqueued_at: row.get(7)?,
                start: row.get(8)?,
                end: row.get(9)?,
                command: row.get(10)?,
                spawn_error: row.get(11)?,
                status_lookup: row.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        out.reverse();
        Ok(out)
    }

    /// Atomically evaluates active watchers inside a `BEGIN IMMEDIATE` SQLite transaction.
    ///
    /// Claims dispatches with per-dispatch `lease_expires_at` so concurrent callbacks
    /// cannot double-fire and `pueue reset` ID reuse cannot trigger from stale history.
    ///
    /// # Errors
    ///
    /// Returns an error if querying or updating watchers/dispatches fails.
    pub fn claim_triggered_dispatches(
        &mut self,
        live_tasks: &BTreeMap<u64, PueueTaskInfo>,
        filter_watch_id: Option<&str>,
        trigger_task_id: Option<u64>,
    ) -> Result<Vec<ClaimedDispatch>> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let lease_str = (now + ChronoDuration::seconds(DISPATCH_LEASE_SECS)).to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let watchers = load_active_watchers(&tx, filter_watch_id)?;
        let ctx = ClaimContext {
            now,
            now_str: &now_str,
            lease_str: &lease_str,
            trigger_task_id,
        };
        let mut claimed = Vec::new();

        for watcher in watchers {
            if let Some(tid) = trigger_task_id
                && !watcher.task_ids.contains(&tid)
            {
                continue;
            }
            let task_infos = snapshot_watcher_tasks(&tx, &watcher, live_tasks)?;
            match watcher.mode {
                WatchMode::AllOrFail => {
                    if let Some(d) = evaluate_all_or_fail(&tx, &ctx, &watcher, task_infos)? {
                        claimed.push(d);
                    }
                }
                WatchMode::All => {
                    if let Some(d) = evaluate_all(&tx, &ctx, &watcher, task_infos)? {
                        claimed.push(d);
                    }
                }
                WatchMode::Each => {
                    claimed.extend(evaluate_each(&tx, &ctx, &watcher, &task_infos)?);
                }
            }
        }

        tx.commit()?;
        Ok(claimed)
    }

    /// Persists the complete JSON payload right before HTTP delivery so `watch retry` always
    /// resends the full payload even after transient errors, hook expiry, or mid-flight crashes.
    ///
    /// # Errors
    ///
    /// Returns an error if updating the `dispatches` row fails.
    pub fn store_dispatch_payload(&mut self, dispatch_id: i64, payload_json: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE dispatches SET payload_json = ?1 WHERE id = ?2",
            params![payload_json, dispatch_id],
        )?;
        Ok(())
    }

    /// Records the delivery outcome for a dispatch and updates its parent watcher state.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQLite transaction fails.
    pub fn finalize_dispatch(
        &mut self,
        dispatch_id: i64,
        payload_json: &str,
        delivered: bool,
        http_status: Option<u16>,
        attempts: u32,
        error: Option<&str>,
    ) -> Result<()> {
        let now_str = Utc::now().to_rfc3339();
        let status = if delivered { "delivered" } else { "failed" };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            r"
            UPDATE dispatches
            SET payload_json = ?1,
                status = ?2,
                http_status = ?3,
                attempts = ?4,
                error = ?5,
                completed_at = ?6,
                lease_expires_at = NULL
            WHERE id = ?7
            ",
            params![
                payload_json,
                status,
                http_status.map(i64::from),
                i64::from(attempts),
                error,
                &now_str,
                dispatch_id,
            ],
        )?;

        let watch_id: Option<String> = tx
            .query_row(
                "SELECT watch_id FROM dispatches WHERE id = ?1",
                params![dispatch_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(wid) = watch_id {
            update_watcher_state_after_dispatch(&tx, &wid, http_status, error, &now_str)?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Atomically claims failed dispatches or expired per-dispatch `pending` leases.
    ///
    /// Prevents double-delivery of in-flight dispatches in `Each` and other modes.
    ///
    /// # Errors
    ///
    /// Returns an error if querying or updating dispatches fails.
    pub fn claim_retryable_dispatches(
        &mut self,
        watch_id: Option<&str>,
    ) -> Result<Vec<RetryableDispatch>> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let lease_str = (now + ChronoDuration::seconds(DISPATCH_LEASE_SECS)).to_rfc3339();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let candidates = load_retryable_candidates(&tx, watch_id, &now_str)?;
        let mut out = Vec::new();
        for (dispatch_id, wid, hook_alias, event, outcome, payload_json) in candidates {
            let Some(hook) = load_hook_in_tx(&tx, &hook_alias)? else {
                tx.execute(
                    "UPDATE dispatches SET status = 'failed', lease_expires_at = NULL, error = 'hook not found', completed_at = ?1 WHERE id = ?2",
                    params![&now_str, dispatch_id],
                )?;
                continue;
            };
            if hook.is_expired_at(now) {
                tx.execute(
                    "UPDATE dispatches SET status = 'failed', lease_expires_at = NULL, error = 'hook expired', completed_at = ?1 WHERE id = ?2",
                    params![&now_str, dispatch_id],
                )?;
                continue;
            }
            tx.execute(
                "UPDATE dispatches SET status = 'pending', lease_expires_at = ?1, router_forwarded_at = NULL, error = NULL, completed_at = NULL WHERE id = ?2",
                params![&lease_str, dispatch_id],
            )?;
            tx.execute(
                "UPDATE watchers SET state = CASE WHEN state = 'active' THEN 'active' ELSE 'dispatching' END, lease_expires_at = ?1, delivery_status = 'pending', updated_at = ?2 WHERE id = ?3",
                params![&lease_str, &now_str, &wid],
            )?;
            out.push(RetryableDispatch {
                dispatch_id,
                watch_id: wid,
                hook,
                event,
                outcome,
                payload_json,
            });
        }

        tx.commit()?;
        Ok(out)
    }
}

struct ClaimContext<'a> {
    now: DateTime<Utc>,
    now_str: &'a str,
    lease_str: &'a str,
    trigger_task_id: Option<u64>,
}

struct DispatchClaimRequest {
    watcher: WatcherRecord,
    event: String,
    outcome: String,
    triggered_by_task_id: Option<u64>,
    tasks: Vec<PueueTaskInfo>,
}

struct PostWatchHistoryRow {
    group: Option<String>,
    label: Option<String>,
    path: Option<String>,
    result_str: String,
    exit_code: Option<i32>,
    spawn_error: Option<String>,
    enqueued_at: Option<String>,
    start: Option<String>,
    end: Option<String>,
    command: Option<String>,
}

fn load_active_watchers(
    tx: &rusqlite::Transaction<'_>,
    filter_watch_id: Option<&str>,
) -> Result<Vec<WatcherRecord>> {
    let mut watchers = Vec::new();
    if let Some(wid) = filter_watch_id {
        let mut stmt = tx.prepare(
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome, delivery_status, last_http_status, last_error, baseline_history_seq, lease_expires_at, thread_id FROM watchers WHERE id = ?1 AND state = 'active'",
        )?;
        for r in stmt.query_map(params![wid], map_watcher_row)? {
            watchers.push(r?);
        }
    } else {
        let mut stmt = tx.prepare(
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome, delivery_status, last_http_status, last_error, baseline_history_seq, lease_expires_at, thread_id FROM watchers WHERE state = 'active'",
        )?;
        for r in stmt.query_map([], map_watcher_row)? {
            watchers.push(r?);
        }
    }
    Ok(watchers)
}

fn snapshot_watcher_tasks(
    tx: &rusqlite::Transaction<'_>,
    watcher: &WatcherRecord,
    live_tasks: &BTreeMap<u64, PueueTaskInfo>,
) -> Result<Vec<PueueTaskInfo>> {
    // Live status first, else history STRICTLY AFTER watcher creation
    // (`seq > baseline_history_seq` & `recorded_at >= created_at`).
    let mut task_infos = Vec::with_capacity(watcher.task_ids.len());
    for &tid in &watcher.task_ids {
        if let Some(info) = live_tasks.get(&tid) {
            task_infos.push(info.clone());
        } else if let Some(hist) = load_post_watch_history_as_task(
            tx,
            tid,
            watcher.baseline_history_seq,
            &watcher.created_at,
        )? {
            task_infos.push(hist);
        } else {
            task_infos.push(PueueTaskInfo {
                id: tid,
                group: None,
                label: None,
                path: None,
                command: None,
                lifecycle: TaskLifecycle::Unknown("Missing".to_string()),
                enqueued_at: None,
                start: None,
                end: None,
                duration_secs: None,
            });
        }
    }
    Ok(task_infos)
}

fn evaluate_all_or_fail(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ClaimContext<'_>,
    watcher: &WatcherRecord,
    task_infos: Vec<PueueTaskInfo>,
) -> Result<Option<ClaimedDispatch>> {
    let first_failed = task_infos.iter().find(|t| {
        t.lifecycle
            .done_result()
            .is_some_and(DoneResult::is_failure)
    });
    let all_succeeded = task_infos.iter().all(|t| {
        t.lifecycle
            .done_result()
            .is_some_and(DoneResult::is_success)
    });

    let trigger = first_failed.map_or_else(
        || {
            all_succeeded.then(|| {
                let by_id = ctx
                    .trigger_task_id
                    .or_else(|| watcher.task_ids.last().copied());
                (
                    "job.watch.succeeded".to_string(),
                    "success".to_string(),
                    by_id,
                )
            })
        },
        |failed_task| {
            let by_id = ctx
                .trigger_task_id
                .filter(|id| {
                    task_infos.iter().any(|t| {
                        t.id == *id
                            && t.lifecycle
                                .done_result()
                                .is_some_and(DoneResult::is_failure)
                    })
                })
                .or(Some(failed_task.id));
            Some(("job.watch.failed".to_string(), "failed".to_string(), by_id))
        },
    );

    let Some((event, outcome, by_id)) = trigger else {
        return Ok(None);
    };
    let updated = tx.execute(
        "UPDATE watchers SET state = 'dispatching', lease_expires_at = ?1, delivery_status = 'pending', updated_at = ?2, fired_at = ?2, last_outcome = ?3 WHERE id = ?4 AND state = 'active'",
        params![ctx.lease_str, ctx.now_str, &outcome, &watcher.id],
    )?;
    if updated != 1 {
        return Ok(None);
    }
    Ok(Some(create_dispatch_claim(
        tx,
        ctx,
        DispatchClaimRequest {
            watcher: watcher.clone(),
            event,
            outcome,
            triggered_by_task_id: by_id,
            tasks: task_infos,
        },
    )?))
}

fn evaluate_all(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ClaimContext<'_>,
    watcher: &WatcherRecord,
    task_infos: Vec<PueueTaskInfo>,
) -> Result<Option<ClaimedDispatch>> {
    let all_done = task_infos
        .iter()
        .all(|t| t.lifecycle.done_result().is_some());
    if !all_done {
        return Ok(None);
    }
    let any_failed = task_infos.iter().any(|t| {
        t.lifecycle
            .done_result()
            .is_some_and(DoneResult::is_failure)
    });
    let outcome = if any_failed { "failed" } else { "success" }.to_string();
    let event = "job.watch.completed".to_string();
    let by_id = ctx
        .trigger_task_id
        .or_else(|| watcher.task_ids.last().copied());
    let updated = tx.execute(
        "UPDATE watchers SET state = 'dispatching', lease_expires_at = ?1, delivery_status = 'pending', updated_at = ?2, fired_at = ?2, last_outcome = ?3 WHERE id = ?4 AND state = 'active'",
        params![ctx.lease_str, ctx.now_str, &outcome, &watcher.id],
    )?;
    if updated != 1 {
        return Ok(None);
    }
    Ok(Some(create_dispatch_claim(
        tx,
        ctx,
        DispatchClaimRequest {
            watcher: watcher.clone(),
            event,
            outcome,
            triggered_by_task_id: by_id,
            tasks: task_infos,
        },
    )?))
}

fn evaluate_each(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ClaimContext<'_>,
    watcher: &WatcherRecord,
    task_infos: &[PueueTaskInfo],
) -> Result<Vec<ClaimedDispatch>> {
    let mut claimed = Vec::new();
    let mut last_outcome_seen: Option<String> = None;
    for info in task_infos {
        let Some(done) = info.lifecycle.done_result() else {
            continue;
        };
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO watcher_task_fires (watch_id, task_id, fired_at) VALUES (?1, ?2, ?3)",
            params![&watcher.id, u64_to_i64(info.id)?, ctx.now_str],
        )?;
        if inserted == 1 {
            let (event, outcome) = if done.is_success() {
                ("job.task.succeeded".to_string(), "success".to_string())
            } else {
                ("job.task.failed".to_string(), "failed".to_string())
            };
            last_outcome_seen = Some(outcome.clone());
            claimed.push(create_dispatch_claim(
                tx,
                ctx,
                DispatchClaimRequest {
                    watcher: watcher.clone(),
                    event,
                    outcome,
                    triggered_by_task_id: Some(info.id),
                    tasks: vec![info.clone()],
                },
            )?);
        }
    }
    let fired_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM watcher_task_fires WHERE watch_id = ?1",
        params![&watcher.id],
        |row| row.get(0),
    )?;
    if i64_to_usize(fired_count) >= watcher.task_ids.len() {
        tx.execute(
            "UPDATE watchers SET state = 'dispatching', lease_expires_at = ?1, delivery_status = 'pending', updated_at = ?2, fired_at = ?2, last_outcome = COALESCE(?3, last_outcome) WHERE id = ?4 AND state = 'active'",
            params![ctx.lease_str, ctx.now_str, last_outcome_seen.as_deref(), &watcher.id],
        )?;
    } else if let Some(lo) = last_outcome_seen.as_deref() {
        // [R2-P1-2] Keep watcher `active` until ALL watched tasks have fired.
        tx.execute(
            "UPDATE watchers SET updated_at = ?1, last_outcome = ?2, delivery_status = 'pending' WHERE id = ?3",
            params![ctx.now_str, lo, &watcher.id],
        )?;
    }
    Ok(claimed)
}

fn update_watcher_state_after_dispatch(
    tx: &rusqlite::Transaction<'_>,
    watch_id: &str,
    http_status: Option<u16>,
    error: Option<&str>,
    now_str: &str,
) -> Result<()> {
    let watcher_meta: Option<(String, String, String)> = tx
        .query_row(
            "SELECT state, mode, task_ids_json FROM watchers WHERE id = ?1",
            params![watch_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let Some((st, mode_str, task_ids_json)) = watcher_meta else {
        return Ok(());
    };
    if st == "cancelled" {
        return Ok(());
    }

    let pending_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM dispatches WHERE watch_id = ?1 AND status = 'pending'",
        params![watch_id],
        |row| row.get(0),
    )?;
    let failed_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM dispatches WHERE watch_id = ?1 AND status = 'failed'",
        params![watch_id],
        |row| row.get(0),
    )?;

    // [R2-P1-2] In `each` mode, keep watcher `active` until ALL watched tasks have fired.
    let each_has_unfired = if mode_str == "each" {
        let task_ids: Vec<u64> = serde_json::from_str(&task_ids_json).unwrap_or_default();
        let fired_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM watcher_task_fires WHERE watch_id = ?1",
            params![watch_id],
            |row| row.get(0),
        )?;
        i64_to_usize(fired_count) < task_ids.len()
    } else {
        false
    };

    if each_has_unfired {
        let eff_delivery = if pending_count > 0 {
            "pending"
        } else if failed_count > 0 {
            "failed"
        } else {
            "delivered"
        };
        tx.execute(
            "UPDATE watchers SET state = 'active', delivery_status = ?1, last_http_status = ?2, last_error = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                eff_delivery,
                http_status.map(i64::from),
                if eff_delivery == "delivered" { None } else { error },
                now_str,
                watch_id
            ],
        )?;
    } else if pending_count > 0 {
        tx.execute(
            "UPDATE watchers SET state = 'dispatching', delivery_status = 'pending', last_http_status = ?1, last_error = ?2, updated_at = ?3 WHERE id = ?4",
            params![http_status.map(i64::from), error, now_str, watch_id],
        )?;
    } else if failed_count > 0 {
        tx.execute(
            "UPDATE watchers SET state = 'delivery_failed', lease_expires_at = NULL, delivery_status = 'failed', last_http_status = ?1, last_error = ?2, updated_at = ?3 WHERE id = ?4",
            params![http_status.map(i64::from), error, now_str, watch_id],
        )?;
    } else {
        tx.execute(
            "UPDATE watchers SET state = 'delivered', lease_expires_at = NULL, delivery_status = 'delivered', last_http_status = ?1, last_error = NULL, updated_at = ?2 WHERE id = ?3",
            params![http_status.map(i64::from), now_str, watch_id],
        )?;
    }
    Ok(())
}

type RetryCandidate = (i64, String, String, String, String, String);

fn load_retryable_candidates(
    tx: &rusqlite::Transaction<'_>,
    watch_id: Option<&str>,
    now_str: &str,
) -> Result<Vec<RetryCandidate>> {
    let sql = if watch_id.is_some() {
        r"
        SELECT d.id, d.watch_id, d.hook_alias, d.event, d.outcome, d.payload_json
        FROM dispatches d
        JOIN watchers w ON w.id = d.watch_id
        WHERE d.watch_id = ?1
          AND w.state != 'cancelled'
          AND (
            d.status = 'failed'
            OR (d.status = 'pending' AND d.lease_expires_at IS NOT NULL AND d.lease_expires_at <= ?2)
          )
        ORDER BY d.id ASC
        "
    } else {
        r"
        SELECT d.id, d.watch_id, d.hook_alias, d.event, d.outcome, d.payload_json
        FROM dispatches d
        JOIN watchers w ON w.id = d.watch_id
        WHERE w.state != 'cancelled'
          AND (
            d.status = 'failed'
            OR (d.status = 'pending' AND d.lease_expires_at IS NOT NULL AND d.lease_expires_at <= ?1)
          )
        ORDER BY d.id ASC
        "
    };

    let mut stmt = tx.prepare(sql)?;
    let mut v = Vec::new();
    let mapper = |row: &rusqlite::Row<'_>| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        ))
    };
    if let Some(wid) = watch_id {
        for r in stmt.query_map(params![wid, now_str], mapper)? {
            v.push(r?);
        }
    } else {
        for r in stmt.query_map(params![now_str], mapper)? {
            v.push(r?);
        }
    }
    Ok(v)
}

fn create_dispatch_claim(
    tx: &rusqlite::Transaction<'_>,
    ctx: &ClaimContext<'_>,
    req: DispatchClaimRequest,
) -> Result<ClaimedDispatch> {
    let hook_state = match load_hook_in_tx(tx, &req.watcher.hook_alias)? {
        None => ClaimHookState::Missing,
        Some(hook) if hook.is_expired_at(ctx.now) => ClaimHookState::Expired,
        Some(hook) => ClaimHookState::Ready(hook),
    };

    let triggered_sql = req.triggered_by_task_id.map(u64_to_i64).transpose()?;
    tx.execute(
        r"
        INSERT INTO dispatches (
            watch_id, hook_alias, triggered_by_task_id, event, outcome, payload_json,
            status, attempts, created_at, lease_expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, '{}', 'pending', 0, ?6, ?7)
        ",
        params![
            &req.watcher.id,
            &req.watcher.hook_alias,
            triggered_sql,
            &req.event,
            &req.outcome,
            ctx.now_str,
            ctx.lease_str,
        ],
    )?;
    let dispatch_id = tx.last_insert_rowid();

    Ok(ClaimedDispatch {
        dispatch_id,
        watcher: req.watcher,
        hook_state,
        event: req.event,
        outcome: req.outcome,
        triggered_by_task_id: req.triggered_by_task_id,
        fired_at: ctx.now_str.to_string(),
        tasks: req.tasks,
    })
}

fn load_hook_in_tx(tx: &rusqlite::Transaction<'_>, alias: &str) -> Result<Option<HookRecord>> {
    let row = tx
        .query_row(
            r"
            SELECT alias, url, secret, signature_header, signature_prefix, signature_encoding, expires_at
            FROM hooks
            WHERE alias = ?1
            ",
            params![alias],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((alias, url, secret, header, prefix, enc_str, expires_at)) = row else {
        return Ok(None);
    };
    Ok(Some(HookRecord {
        alias,
        url: SecretString::new(url),
        secret: secret.filter(|s| !s.is_empty()).map(SecretString::new),
        header,
        prefix,
        encoding: SignatureEncoding::parse(&enc_str).unwrap_or_default(),
        expires_at,
    }))
}

/// Only returns history entries recorded STRICTLY AFTER the watcher was created
/// (`seq > baseline_history_seq` AND `recorded_at >= watcher_created_at`),
/// preventing `pueue reset` task-ID reuse from falsely firing a new watcher.
fn load_post_watch_history_as_task(
    tx: &rusqlite::Transaction<'_>,
    task_id: u64,
    baseline_history_seq: i64,
    watcher_created_at: &str,
) -> Result<Option<PueueTaskInfo>> {
    let row = tx
        .query_row(
            r"
            SELECT group_name, label, path, result, exit_code, spawn_error,
                   enqueued_at, start_time, end_time, command
            FROM history
            WHERE task_id = ?1
              AND seq > ?2
              AND recorded_at >= ?3
            ORDER BY seq DESC
            LIMIT 1
            ",
            params![
                u64_to_i64(task_id)?,
                baseline_history_seq,
                watcher_created_at
            ],
            |row| {
                Ok(PostWatchHistoryRow {
                    group: row.get(0)?,
                    label: row.get(1)?,
                    path: row.get(2)?,
                    result_str: row.get(3)?,
                    exit_code: row.get(4)?,
                    spawn_error: row.get(5)?,
                    enqueued_at: row.get(6)?,
                    start: row.get(7)?,
                    end: row.get(8)?,
                    command: row.get(9)?,
                })
            },
        )
        .optional()?;

    Ok(row.map(|hist| history_row_to_task_info(task_id, hist)))
}

fn history_row_to_task_info(task_id: u64, hist: PostWatchHistoryRow) -> PueueTaskInfo {
    let done = match hist.result_str.as_str() {
        "Success" => DoneResult::Success,
        "Failed" => DoneResult::Failed(hist.exit_code.unwrap_or(1)),
        "FailedToSpawn" => DoneResult::FailedToSpawn(hist.spawn_error.unwrap_or_default()),
        "Killed" => DoneResult::Killed,
        "DependencyFailed" => DoneResult::DependencyFailed,
        other => DoneResult::Other(other.to_string()),
    };

    let duration_secs =
        crate::pueue::compute_duration_secs(hist.start.as_deref(), hist.end.as_deref());

    PueueTaskInfo {
        id: task_id,
        group: hist.group,
        label: hist.label,
        path: hist.path,
        command: hist.command,
        lifecycle: TaskLifecycle::Done(done),
        enqueued_at: hist.enqueued_at,
        start: hist.start,
        end: hist.end,
        duration_secs,
    }
}

fn table_columns(conn: &Connection, table: &str) -> Result<BTreeSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = BTreeSet::new();
    for r in rows {
        cols.insert(r?);
    }
    Ok(cols)
}

fn map_watcher_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatcherRecord> {
    let mode_str: String = row.get(2)?;
    let task_ids_json: String = row.get(4)?;
    let task_ids: Vec<u64> = serde_json::from_str(&task_ids_json).unwrap_or_default();
    let mode = WatchMode::parse(&mode_str).unwrap_or(WatchMode::AllOrFail);
    Ok(WatcherRecord {
        id: row.get(0)?,
        hook_alias: row.get(1)?,
        mode,
        label: row.get(3)?,
        thread_id: row.get(16)?,
        task_ids,
        log_tail_lines: i64_to_u32_sql(row.get(5)?, 5)?,
        state: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        fired_at: row.get(9)?,
        last_outcome: row.get(10)?,
        delivery_status: row.get(11)?,
        last_http_status: row
            .get::<_, Option<i64>>(12)?
            .map(|v| i64_to_u16_sql(v, 12))
            .transpose()?,
        last_error: row.get(13)?,
        baseline_history_seq: row.get(14)?,
        lease_expires_at: row.get(15)?,
    })
}

fn map_dispatch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchRecord> {
    Ok(DispatchRecord {
        id: row.get(0)?,
        watch_id: row.get(1)?,
        hook_alias: row.get(2)?,
        triggered_by_task_id: row
            .get::<_, Option<i64>>(3)?
            .map(|v| i64_to_u64_sql(v, 3))
            .transpose()?,
        outcome: row.get(4)?,
        status: row.get(5)?,
        http_status: row
            .get::<_, Option<i64>>(6)?
            .map(|v| i64_to_u16_sql(v, 6))
            .transpose()?,
        attempts: i64_to_u32_sql(row.get(7)?, 7)?,
        error: row.get(8)?,
        created_at: row.get(9)?,
        completed_at: row.get(10)?,
    })
}

fn u64_to_i64(val: u64) -> Result<i64> {
    i64::try_from(val).with_context(|| format!("integer {val} exceeds SQLite i64 range"))
}

fn usize_to_i64(val: usize) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

fn i64_to_usize(val: i64) -> usize {
    usize::try_from(val).unwrap_or(0)
}

fn i64_to_u64_sql(val: i64, col: usize) -> rusqlite::Result<u64> {
    u64::try_from(val).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn i64_to_u32_sql(val: i64, col: usize) -> rusqlite::Result<u32> {
    u32::try_from(val).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn i64_to_u16_sql(val: i64, col: usize) -> rusqlite::Result<u16> {
    u16::try_from(val).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

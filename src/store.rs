use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::config::RuntimePaths;
use crate::fs_sec::{
    append_secure_file, ensure_regular_file_0600, ensure_secure_dir, verify_optional_regular_0600,
};
use crate::pueue::{DoneResult, PueueTaskInfo, TaskLifecycle};
use crate::security::{
    SecretString, SignatureEncoding, random_id, redact_url, validate_alias, validate_header_name,
    validate_signature_prefix, validate_webhook_url,
};

pub const DEFAULT_SIGNATURE_HEADER: &str = "X-T3-Job-Signature";
pub const DEFAULT_SIGNATURE_PREFIX: &str = "sha256=";
pub const DEFAULT_HOOK_TTL_DAYS: u32 = 30;
pub const DEFAULT_LOG_TAIL_LINES: u32 = 30;
pub const MAX_LOG_TAIL_LINES: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WatchMode {
    #[default]
    AllOrFail,
    All,
    Each,
}

impl WatchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AllOrFail => "all-or-fail",
            Self::All => "all",
            Self::Each => "each",
        }
    }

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherRecord {
    pub id: String,
    pub hook_alias: String,
    pub mode: WatchMode,
    pub label: Option<String>,
    pub task_ids: Vec<u64>,
    pub log_tail_lines: u32,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    pub fired_at: Option<String>,
    pub last_outcome: Option<String>,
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
pub struct ClaimedDispatch {
    pub dispatch_id: i64,
    pub watcher: WatcherRecord,
    pub hook: HookRecord,
    pub event: String,
    pub outcome: String,
    pub triggered_by_task_id: Option<u64>,
    pub fired_at: String,
    pub tasks: Vec<PueueTaskInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneSummary {
    pub expired_hooks_removed: usize,
    pub active_watchers_cancelled: usize,
    pub inactive_watchers_removed: usize,
}

pub struct StateStore {
    conn: Connection,
    db_path: PathBuf,
    history_path: PathBuf,
}

impl StateStore {
    pub fn open(paths: &RuntimePaths) -> Result<Self> {
        ensure_secure_dir(&paths.state_dir)?;
        ensure_regular_file_0600(&paths.db_path, true)?;

        let wal_path = sidecar_path(&paths.db_path, "-wal");
        let shm_path = sidecar_path(&paths.db_path, "-shm");
        verify_optional_regular_0600(&wal_path)?;
        verify_optional_regular_0600(&shm_path)?;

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

        let store = Self {
            conn,
            db_path: paths.db_path.clone(),
            history_path: paths.history_path.clone(),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn history_path(&self) -> &Path {
        &self.history_path
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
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
                task_ids_json TEXT NOT NULL,
                log_tail_lines INTEGER NOT NULL DEFAULT 30,
                state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                fired_at TEXT,
                last_outcome TEXT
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
                outcome TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                http_status INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_dispatches_watch ON dispatches(watch_id);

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
            "#,
        )?;
        Ok(())
    }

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

        let secret_val = params
            .secret
            .and_then(|s| (!s.is_empty()).then(|| s.expose().to_string()));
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
        let existing_created: Option<String> = tx
            .query_row(
                "SELECT created_at FROM hooks WHERE alias = ?1",
                params![&params.alias],
                |row| row.get(0),
            )
            .optional()?;
        let created_at = existing_created.unwrap_or_else(|| now_str.clone());

        tx.execute(
            r#"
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
            "#,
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

    pub fn list_hooks(&self) -> Result<Vec<HookPublicInfo>> {
        let now = Utc::now();
        let mut stmt = self.conn.prepare(
            r#"
            SELECT alias, url, secret, signature_header, signature_prefix, signature_encoding,
                   created_at, updated_at, expires_at
            FROM hooks
            ORDER BY alias ASC
            "#,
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

    pub fn remove_hook(&mut self, alias: &str) -> Result<(bool, usize)> {
        validate_alias(alias)?;
        let now_str = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = tx.execute("DELETE FROM hooks WHERE alias = ?1", params![alias])?;
        let cancelled = tx.execute(
            "UPDATE watchers SET state = 'cancelled', updated_at = ?1 WHERE hook_alias = ?2 AND state = 'active'",
            params![&now_str, alias],
        )?;
        tx.commit()?;
        Ok((deleted > 0, cancelled))
    }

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
                    .ok()
                    .is_some_and(|dt| dt.with_timezone(&Utc) <= now)
                {
                    expired_aliases.push(alias);
                }
            }
        }

        let mut active_watchers_cancelled = 0usize;
        for alias in &expired_aliases {
            tx.execute("DELETE FROM hooks WHERE alias = ?1", params![alias])?;
            active_watchers_cancelled += tx.execute(
                "UPDATE watchers SET state = 'cancelled', updated_at = ?1 WHERE hook_alias = ?2 AND state = 'active'",
                params![&now_str, alias],
            )?;
        }

        let mut stale_watch_ids = Vec::new();
        {
            let mut stmt =
                tx.prepare("SELECT id, updated_at FROM watchers WHERE state != 'active'")?;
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

    pub fn create_watcher(
        &mut self,
        hook_alias: &str,
        task_ids: &[u64],
        mode: WatchMode,
        label: Option<String>,
        log_tail_lines: u32,
    ) -> Result<WatcherRecord> {
        validate_alias(hook_alias)?;
        if task_ids.is_empty() {
            bail!("watch requires at least one task id");
        }
        let mut uniq: BTreeSet<u64> = BTreeSet::new();
        for &id in task_ids {
            uniq.insert(id);
        }
        let sorted_ids: Vec<u64> = uniq.into_iter().collect();
        let clamped_lines = log_tail_lines.min(MAX_LOG_TAIL_LINES);

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let watch_id = random_id("w_")?;
        let task_ids_json = serde_json::to_string(&sorted_ids)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hook = load_hook_in_tx(&tx, hook_alias)?;
        let Some(hook) = hook else {
            bail!(
                "unknown hook alias '{hook_alias}' (register it with `t3-job hook set` or `job_bind_hook`)"
            );
        };
        if hook.is_expired_at(now) {
            bail!("hook alias '{hook_alias}' has expired; re-register it before creating a watch");
        }

        tx.execute(
            r#"
            INSERT INTO watchers (
                id, hook_alias, mode, label, task_ids_json, log_tail_lines, state,
                created_at, updated_at, fired_at, last_outcome
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, NULL, NULL)
            "#,
            params![
                &watch_id,
                hook_alias,
                mode.as_str(),
                label.as_deref(),
                &task_ids_json,
                i64::from(clamped_lines),
                &now_str,
                &now_str,
            ],
        )?;
        tx.commit()?;

        Ok(WatcherRecord {
            id: watch_id,
            hook_alias: hook_alias.to_string(),
            mode,
            label,
            task_ids: sorted_ids,
            log_tail_lines: clamped_lines,
            state: "active".to_string(),
            created_at: now_str.clone(),
            updated_at: now_str,
            fired_at: None,
            last_outcome: None,
        })
    }

    pub fn list_watchers(&self, include_inactive: bool) -> Result<Vec<WatcherRecord>> {
        let sql = if include_inactive {
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome FROM watchers ORDER BY created_at DESC"
        } else {
            "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome FROM watchers WHERE state = 'active' ORDER BY created_at DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], map_watcher_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_watcher(&self, watch_id: &str) -> Result<Option<WatcherRecord>> {
        self.conn
            .query_row(
                "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome FROM watchers WHERE id = ?1",
                params![watch_id],
                map_watcher_row,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn cancel_watcher(&mut self, watch_id: &str) -> Result<bool> {
        let now_str = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE watchers SET state = 'cancelled', updated_at = ?1 WHERE id = ?2 AND state = 'active'",
            params![&now_str, watch_id],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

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

    /// Records task completion in SQLite `history` AND appends to `history.jsonl` (0600, O_NOFOLLOW).
    pub fn record_history(&mut self, rec: &HistoryRecord) -> Result<()> {
        // Append to history.jsonl first with O_NOFOLLOW so symlink attacks fail loudly.
        let mut line = serde_json::to_string(rec)?;
        line.push('\n');
        append_secure_file(&self.history_path, line.as_bytes())?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            r#"
            INSERT INTO history (
                recorded_at, task_id, group_name, label, path, result, exit_code,
                spawn_error, enqueued_at, start_time, end_time, command, status_lookup
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                &rec.recorded_at,
                rec.id as i64,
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

    pub fn read_history(&self, limit: usize) -> Result<Vec<HistoryRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            r#"
            SELECT recorded_at, task_id, group_name, label, path, result, exit_code,
                   enqueued_at, start_time, end_time, command, spawn_error, status_lookup
            FROM history
            ORDER BY seq DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(HistoryRecord {
                recorded_at: row.get(0)?,
                id: row.get::<_, i64>(1)? as u64,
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

    /// Atomically evaluates active watchers inside a `BEGIN IMMEDIATE` SQLite transaction
    /// and claims dispatches so concurrent callbacks/watch-adds can NEVER double-fire.
    pub fn claim_triggered_dispatches(
        &mut self,
        live_tasks: &BTreeMap<u64, PueueTaskInfo>,
        filter_watch_id: Option<&str>,
        trigger_task_id: Option<u64>,
    ) -> Result<Vec<ClaimedDispatch>> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let watchers: Vec<WatcherRecord> = if let Some(wid) = filter_watch_id {
            let mut stmt = tx.prepare(
                "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome FROM watchers WHERE id = ?1 AND state = 'active'",
            )?;
            let rows = stmt.query_map(params![wid], map_watcher_row)?;
            let mut v = Vec::new();
            for r in rows {
                v.push(r?);
            }
            v
        } else {
            let mut stmt = tx.prepare(
                "SELECT id, hook_alias, mode, label, task_ids_json, log_tail_lines, state, created_at, updated_at, fired_at, last_outcome FROM watchers WHERE state = 'active'",
            )?;
            let rows = stmt.query_map([], map_watcher_row)?;
            let mut v = Vec::new();
            for r in rows {
                v.push(r?);
            }
            v
        };

        let mut claimed = Vec::new();

        for watcher in watchers {
            if let Some(tid) = trigger_task_id
                && !watcher.task_ids.contains(&tid)
            {
                continue;
            }

            // Build complete task snapshot for all watched IDs (live status + history fallback).
            let mut task_infos = Vec::with_capacity(watcher.task_ids.len());
            for &tid in &watcher.task_ids {
                if let Some(info) = live_tasks.get(&tid) {
                    task_infos.push(info.clone());
                } else if let Some(hist) = load_latest_history_as_task(&tx, tid)? {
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

            match watcher.mode {
                WatchMode::AllOrFail => {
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

                    let trigger = if let Some(failed_task) = first_failed {
                        let by_id = trigger_task_id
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
                    } else if all_succeeded {
                        let by_id = trigger_task_id.or_else(|| watcher.task_ids.last().copied());
                        Some((
                            "job.watch.succeeded".to_string(),
                            "success".to_string(),
                            by_id,
                        ))
                    } else {
                        None
                    };

                    if let Some((event, outcome, by_id)) = trigger {
                        let updated = tx.execute(
                            "UPDATE watchers SET state = 'fired', updated_at = ?1, fired_at = ?1, last_outcome = ?2 WHERE id = ?3 AND state = 'active'",
                            params![&now_str, &outcome, &watcher.id],
                        )?;
                        if updated == 1
                            && let Some(c) = create_dispatch_claim(
                                &tx,
                                now,
                                &now_str,
                                watcher.clone(),
                                event,
                                outcome,
                                by_id,
                                task_infos,
                            )?
                        {
                            claimed.push(c);
                        }
                    }
                }
                WatchMode::All => {
                    let all_done = task_infos
                        .iter()
                        .all(|t| t.lifecycle.done_result().is_some());
                    if all_done {
                        let any_failed = task_infos.iter().any(|t| {
                            t.lifecycle
                                .done_result()
                                .is_some_and(DoneResult::is_failure)
                        });
                        let outcome = if any_failed { "failed" } else { "success" }.to_string();
                        let event = "job.watch.completed".to_string();
                        let by_id = trigger_task_id.or_else(|| watcher.task_ids.last().copied());
                        let updated = tx.execute(
                            "UPDATE watchers SET state = 'fired', updated_at = ?1, fired_at = ?1, last_outcome = ?2 WHERE id = ?3 AND state = 'active'",
                            params![&now_str, &outcome, &watcher.id],
                        )?;
                        if updated == 1
                            && let Some(c) = create_dispatch_claim(
                                &tx,
                                now,
                                &now_str,
                                watcher.clone(),
                                event,
                                outcome,
                                by_id,
                                task_infos,
                            )?
                        {
                            claimed.push(c);
                        }
                    }
                }
                WatchMode::Each => {
                    let mut last_outcome_seen: Option<String> = None;
                    for info in &task_infos {
                        let Some(done) = info.lifecycle.done_result() else {
                            continue;
                        };
                        let inserted = tx.execute(
                            "INSERT OR IGNORE INTO watcher_task_fires (watch_id, task_id, fired_at) VALUES (?1, ?2, ?3)",
                            params![&watcher.id, info.id as i64, &now_str],
                        )?;
                        if inserted == 1 {
                            let (event, outcome) = if done.is_success() {
                                ("job.task.succeeded".to_string(), "success".to_string())
                            } else {
                                ("job.task.failed".to_string(), "failed".to_string())
                            };
                            last_outcome_seen = Some(outcome.clone());
                            if let Some(c) = create_dispatch_claim(
                                &tx,
                                now,
                                &now_str,
                                watcher.clone(),
                                event,
                                outcome,
                                Some(info.id),
                                vec![info.clone()],
                            )? {
                                claimed.push(c);
                            }
                        }
                    }
                    let fired_count: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM watcher_task_fires WHERE watch_id = ?1",
                        params![&watcher.id],
                        |row| row.get(0),
                    )?;
                    if fired_count as usize >= watcher.task_ids.len() {
                        tx.execute(
                            "UPDATE watchers SET state = 'fired', updated_at = ?1, fired_at = ?1, last_outcome = COALESCE(?2, last_outcome) WHERE id = ?3 AND state = 'active'",
                            params![&now_str, last_outcome_seen.as_deref(), &watcher.id],
                        )?;
                    } else if let Some(lo) = last_outcome_seen.as_deref() {
                        tx.execute(
                            "UPDATE watchers SET updated_at = ?1, last_outcome = ?2 WHERE id = ?3",
                            params![&now_str, lo, &watcher.id],
                        )?;
                    }
                }
            }
        }

        tx.commit()?;
        Ok(claimed)
    }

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
            r#"
            UPDATE dispatches
            SET payload_json = ?1,
                status = ?2,
                http_status = ?3,
                attempts = ?4,
                error = ?5,
                completed_at = ?6
            WHERE id = ?7
            "#,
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
        tx.commit()?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn create_dispatch_claim(
    tx: &rusqlite::Transaction<'_>,
    now: DateTime<Utc>,
    now_str: &str,
    watcher: WatcherRecord,
    event: String,
    outcome: String,
    triggered_by_task_id: Option<u64>,
    tasks: Vec<PueueTaskInfo>,
) -> Result<Option<ClaimedDispatch>> {
    let hook = load_hook_in_tx(tx, &watcher.hook_alias)?;
    let Some(hook) = hook else {
        tx.execute(
            r#"
            INSERT INTO dispatches (
                watch_id, hook_alias, triggered_by_task_id, outcome, payload_json,
                status, attempts, error, created_at, completed_at
            ) VALUES (?1, ?2, ?3, ?4, '{}', 'failed', 0, 'hook not found', ?5, ?5)
            "#,
            params![
                &watcher.id,
                &watcher.hook_alias,
                triggered_by_task_id.map(|v| v as i64),
                &outcome,
                now_str,
            ],
        )?;
        return Ok(None);
    };

    if hook.is_expired_at(now) {
        tx.execute(
            r#"
            INSERT INTO dispatches (
                watch_id, hook_alias, triggered_by_task_id, outcome, payload_json,
                status, attempts, error, created_at, completed_at
            ) VALUES (?1, ?2, ?3, ?4, '{}', 'failed', 0, 'hook expired', ?5, ?5)
            "#,
            params![
                &watcher.id,
                &watcher.hook_alias,
                triggered_by_task_id.map(|v| v as i64),
                &outcome,
                now_str,
            ],
        )?;
        return Ok(None);
    }

    tx.execute(
        r#"
        INSERT INTO dispatches (
            watch_id, hook_alias, triggered_by_task_id, outcome, payload_json,
            status, attempts, created_at
        ) VALUES (?1, ?2, ?3, ?4, '{}', 'pending', 0, ?5)
        "#,
        params![
            &watcher.id,
            &watcher.hook_alias,
            triggered_by_task_id.map(|v| v as i64),
            &outcome,
            now_str,
        ],
    )?;
    let dispatch_id = tx.last_insert_rowid();

    Ok(Some(ClaimedDispatch {
        dispatch_id,
        watcher,
        hook,
        event,
        outcome,
        triggered_by_task_id,
        fired_at: now_str.to_string(),
        tasks,
    }))
}

fn load_hook_in_tx(tx: &rusqlite::Transaction<'_>, alias: &str) -> Result<Option<HookRecord>> {
    let row = tx
        .query_row(
            r#"
            SELECT alias, url, secret, signature_header, signature_prefix, signature_encoding, expires_at
            FROM hooks
            WHERE alias = ?1
            "#,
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

fn load_latest_history_as_task(
    tx: &rusqlite::Transaction<'_>,
    task_id: u64,
) -> Result<Option<PueueTaskInfo>> {
    let row = tx
        .query_row(
            r#"
            SELECT group_name, label, path, result, exit_code, spawn_error,
                   enqueued_at, start_time, end_time, command
            FROM history
            WHERE task_id = ?1
            ORDER BY seq DESC
            LIMIT 1
            "#,
            params![task_id as i64],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i32>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()?;

    let Some((
        group,
        label,
        path,
        result_str,
        exit_code,
        spawn_error,
        enqueued_at,
        start,
        end,
        command,
    )) = row
    else {
        return Ok(None);
    };

    let done = match result_str.as_str() {
        "Success" => DoneResult::Success,
        "Failed" => DoneResult::Failed(exit_code.unwrap_or(1)),
        "FailedToSpawn" => DoneResult::FailedToSpawn(spawn_error.unwrap_or_default()),
        "Killed" => DoneResult::Killed,
        "DependencyFailed" => DoneResult::DependencyFailed,
        other => DoneResult::Other(other.to_string()),
    };

    let duration_secs = crate::pueue::compute_duration_secs(start.as_deref(), end.as_deref());

    Ok(Some(PueueTaskInfo {
        id: task_id,
        group,
        label,
        path,
        command,
        lifecycle: TaskLifecycle::Done(done),
        enqueued_at,
        start,
        end,
        duration_secs,
    }))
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
        task_ids,
        log_tail_lines: row.get::<_, i64>(5)? as u32,
        state: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        fired_at: row.get(9)?,
        last_outcome: row.get(10)?,
    })
}

fn map_dispatch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchRecord> {
    Ok(DispatchRecord {
        id: row.get(0)?,
        watch_id: row.get(1)?,
        hook_alias: row.get(2)?,
        triggered_by_task_id: row.get::<_, Option<i64>>(3)?.map(|v| v as u64),
        outcome: row.get(4)?,
        status: row.get(5)?,
        http_status: row.get::<_, Option<i64>>(6)?.map(|v| v as u16),
        attempts: row.get::<_, i64>(7)? as u32,
        error: row.get(8)?,
        created_at: row.get(9)?,
        completed_at: row.get(10)?,
    })
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

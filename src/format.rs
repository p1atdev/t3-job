use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;

use crate::pueue::{
    DoneResult, FLOCK_WRAPPER_MARKER, PLAIN_WRAPPER_SUFFIX, PueueStatus, PueueTaskInfo,
    TaskLifecycle, sh_quote,
};

pub const DEFAULT_COMMAND_DISPLAY_CHARS: usize = 160;
pub const DEFAULT_HISTORY_COMMAND_CHARS: usize = 200;
pub const DEFAULT_STATUS_LIMIT: usize = 30;
pub const MAX_STATUS_LIMIT: usize = 200;
pub const DEFAULT_RECENT_DONE: usize = 10;
pub const MAX_RECENT_DONE: usize = 50;
pub const DEFAULT_WATCH_LIST_LIMIT: usize = 50;
pub const MAX_WATCH_LIST_LIMIT: usize = 200;

/// Filter applied to tasks returned by `job_status` / `t3-job status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusFilter {
    /// Active tasks (non-Done) plus the most recent `recent_done` completed tasks.
    #[default]
    Default,
    /// Only active (non-Done) tasks: Running, Queued, Paused, Stashed, Locked.
    Active,
    Running,
    Queued,
    Done,
    Succeeded,
    Failed,
    All,
}

impl StatusFilter {
    /// Parses a user-supplied status filter string.
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` is not one of the supported filter names.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "active" => Ok(Self::Active),
            "running" => Ok(Self::Running),
            "queued" => Ok(Self::Queued),
            "done" => Ok(Self::Done),
            "succeeded" | "success" => Ok(Self::Succeeded),
            "failed" | "fail" => Ok(Self::Failed),
            "all" => Ok(Self::All),
            other => bail!(
                "invalid status filter '{other}' (expected: default, active, running, queued, done, succeeded, failed, or all)"
            ),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Active => "active",
            Self::Running => "running",
            Self::Queued => "queued",
            Self::Done => "done",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::All => "all",
        }
    }

    #[must_use]
    const fn matches_non_default(self, lifecycle: &TaskLifecycle) -> bool {
        match self {
            Self::Default | Self::All => true,
            Self::Active => lifecycle.is_active(),
            Self::Running => matches!(lifecycle, TaskLifecycle::Running),
            Self::Queued => matches!(lifecycle, TaskLifecycle::Queued),
            Self::Done => matches!(lifecycle, TaskLifecycle::Done(_)),
            Self::Succeeded => matches!(lifecycle, TaskLifecycle::Done(DoneResult::Success)),
            Self::Failed => match lifecycle {
                TaskLifecycle::Done(res) => res.is_failure(),
                TaskLifecycle::Queued
                | TaskLifecycle::Stashed
                | TaskLifecycle::Paused
                | TaskLifecycle::Running
                | TaskLifecycle::Locked
                | TaskLifecycle::Unknown(_) => false,
            },
        }
    }
}

/// Parameters controlling queue status filtering, capping, and command formatting.
#[derive(Debug, Clone)]
pub struct StatusQuery {
    pub group: Option<String>,
    pub task_ids: Option<Vec<u64>>,
    pub filter: StatusFilter,
    pub limit: Option<usize>,
    pub recent_done: usize,
    pub full_command: bool,
    pub command_max_chars: usize,
}

impl Default for StatusQuery {
    fn default() -> Self {
        Self {
            group: None,
            task_ids: None,
            filter: StatusFilter::Default,
            limit: Some(DEFAULT_STATUS_LIMIT),
            recent_done: DEFAULT_RECENT_DONE,
            full_command: false,
            command_max_chars: DEFAULT_COMMAND_DISPLAY_CHARS,
        }
    }
}

/// Aggregate counts computed across the full matching population before limit/truncation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StatusSummary {
    pub total: usize,
    pub active: usize,
    pub running: usize,
    pub queued: usize,
    pub paused: usize,
    pub stashed: usize,
    pub locked: usize,
    pub done: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub returned: usize,
    pub omitted: usize,
}

impl StatusSummary {
    pub const fn record(&mut self, lifecycle: &TaskLifecycle) {
        self.total += 1;
        match lifecycle {
            TaskLifecycle::Running => {
                self.active += 1;
                self.running += 1;
            }
            TaskLifecycle::Queued => {
                self.active += 1;
                self.queued += 1;
            }
            TaskLifecycle::Paused => {
                self.active += 1;
                self.paused += 1;
            }
            TaskLifecycle::Stashed => {
                self.active += 1;
                self.stashed += 1;
            }
            TaskLifecycle::Locked => {
                self.active += 1;
                self.locked += 1;
            }
            TaskLifecycle::Unknown(_) => {
                self.active += 1;
            }
            TaskLifecycle::Done(res) => {
                self.done += 1;
                if res.is_success() {
                    self.succeeded += 1;
                } else {
                    self.failed += 1;
                }
            }
        }
    }
}

/// Compact serialized task representation (omits null fields and optionally unwraps/caps command).
#[derive(Debug, Clone, Serialize)]
pub struct CompactTask {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enqueued_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
}

/// Filtered, bounded queue status view shared by CLI `t3-job status` and MCP `job_status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusView {
    pub groups: BTreeMap<String, Value>,
    pub summary: StatusSummary,
    pub tasks: Vec<CompactTask>,
}

/// Filters, summarizes, and formats a `PueueStatus` according to `query`.
#[must_use]
pub fn build_status_view(status: PueueStatus, query: &StatusQuery) -> StatusView {
    let groups: BTreeMap<String, Value> = match &query.group {
        Some(g) => status.groups.into_iter().filter(|(k, _)| k == g).collect(),
        None => status.groups,
    };

    let task_id_set: Option<BTreeSet<u64>> = query
        .task_ids
        .as_ref()
        .map(|ids| ids.iter().copied().collect());

    let mut population: Vec<PueueTaskInfo> = status
        .tasks
        .into_values()
        .filter(|t| {
            if let Some(g) = &query.group
                && t.group.as_deref() != Some(g.as_str())
            {
                return false;
            }
            if let Some(id_set) = &task_id_set
                && !id_set.contains(&t.id)
            {
                return false;
            }
            true
        })
        .collect();
    population.sort_by_key(|t| t.id);

    let mut summary = StatusSummary::default();
    for task in &population {
        summary.record(&task.lifecycle);
    }

    let selected = select_tasks(population, query, task_id_set.is_some());
    summary.returned = selected.len();
    summary.omitted = summary.total.saturating_sub(summary.returned);

    let tasks = selected
        .into_iter()
        .map(|t| compact_task(t, query.full_command, query.command_max_chars))
        .collect();

    StatusView {
        groups,
        summary,
        tasks,
    }
}

fn select_tasks(
    population: Vec<PueueTaskInfo>,
    query: &StatusQuery,
    explicit_task_ids: bool,
) -> Vec<PueueTaskInfo> {
    if explicit_task_ids && query.filter == StatusFilter::Default {
        return take_latest_sorted(population, query.limit);
    }

    if query.filter == StatusFilter::Default {
        let mut active = Vec::new();
        let mut done = Vec::new();
        for task in population {
            if task.lifecycle.is_active() {
                active.push(task);
            } else {
                done.push(task);
            }
        }
        let max_total = query.limit.unwrap_or(usize::MAX);
        let mut selected = take_latest_sorted(active, Some(max_total));
        let remaining_slots = max_total.saturating_sub(selected.len());
        let done_slots = remaining_slots.min(query.recent_done);
        if done_slots > 0 {
            let recent_done = take_latest_sorted(done, Some(done_slots));
            selected.extend(recent_done);
            selected.sort_by_key(|t| t.id);
        }
        return selected;
    }

    let matched: Vec<PueueTaskInfo> = population
        .into_iter()
        .filter(|t| query.filter.matches_non_default(&t.lifecycle))
        .collect();
    take_latest_sorted(matched, query.limit)
}

fn take_latest_sorted(mut items: Vec<PueueTaskInfo>, limit: Option<usize>) -> Vec<PueueTaskInfo> {
    if let Some(max) = limit
        && items.len() > max
    {
        let drop_count = items.len().saturating_sub(max);
        items.drain(..drop_count);
    }
    items
}

fn compact_task(task: PueueTaskInfo, full_command: bool, max_chars: usize) -> CompactTask {
    let done = task.lifecycle.done_result();
    let command = task.command.map(|raw| {
        if full_command {
            raw
        } else {
            format_command_for_display(&raw, Some(max_chars))
        }
    });
    let duration_secs = task.duration_secs.map(|d| (d * 100.0).round() / 100.0);

    CompactTask {
        id: task.id,
        group: task.group,
        label: task.label,
        status: task.lifecycle.status_label().to_string(),
        exit_code: done.and_then(DoneResult::exit_code),
        duration_secs,
        path: task.path,
        command,
        enqueued_at: task.enqueued_at,
        start: task.start,
        end: task.end,
    }
}

/// Formats a pueue command for concise display: unwraps `t3-job`'s internal shell wrapper
/// when present and optionally truncates to `max_chars` Unicode scalar values.
#[must_use]
pub fn format_command_for_display(raw: &str, max_chars: Option<usize>) -> String {
    let base = unwrap_t3_job_command(raw).unwrap_or_else(|| raw.to_string());
    match max_chars {
        Some(limit) => truncate_chars(&base, limit),
        None => base,
    }
}

/// Strips `t3-job`'s `export ...; set -- ...` or `exec flock -o -- ...` wrapper back to
/// the original user command if and only if the exact generated wrapper structure matches.
#[must_use]
pub fn unwrap_t3_job_command(raw: &str) -> Option<String> {
    let body = strip_export_prefix(raw);

    if let Some(after_set) = body.strip_prefix("set -- ")
        && let Some(quoted_args) = after_set.strip_suffix(PLAIN_WRAPPER_SUFFIX)
    {
        let tokens = parse_sh_quoted_tokens(quoted_args)?;
        return Some(format_tokens_readable(&tokens));
    }

    if let Some(after_flock) = body.strip_prefix("exec flock -o -- ") {
        let (_, rest) = parse_single_quoted_token(after_flock)?;
        if let Some(quoted_args) = rest.strip_prefix(FLOCK_WRAPPER_MARKER) {
            let tokens = parse_sh_quoted_tokens(quoted_args)?;
            return Some(format_tokens_readable(&tokens));
        }
    }

    None
}

fn strip_export_prefix(raw: &str) -> &str {
    let Some(mut rest) = raw.strip_prefix("export ") else {
        return raw;
    };
    while !rest.is_empty() {
        let Some(eq_idx) = rest.find('=') else {
            return raw;
        };
        let key = rest.get(..eq_idx).unwrap_or_default();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return raw;
        }
        let after_eq = rest.get(eq_idx + 1..).unwrap_or_default();
        let Some((_, after_val)) = parse_single_quoted_token(after_eq) else {
            return raw;
        };
        if let Some(after_semi) = after_val.strip_prefix("; ") {
            return after_semi;
        }
        if let Some(next_pair) = after_val.strip_prefix(' ') {
            rest = next_pair;
        } else {
            return raw;
        }
    }
    raw
}

fn parse_sh_quoted_tokens(input: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut rest = input;
    loop {
        let (tok, remaining) = parse_single_quoted_token(rest)?;
        tokens.push(tok);
        if remaining.is_empty() {
            return Some(tokens);
        }
        rest = remaining.strip_prefix(' ')?;
    }
}

fn parse_single_quoted_token(input: &str) -> Option<(String, &str)> {
    let mut rest = input.strip_prefix('\'')?;
    let mut out = String::new();
    loop {
        let close_idx = rest.find('\'')?;
        out.push_str(rest.get(..close_idx)?);
        let after_quote = rest.get(close_idx + 1..)?;
        if let Some(escaped_cont) = after_quote.strip_prefix("\\''") {
            out.push('\'');
            rest = escaped_cont;
        } else {
            return Some((out, after_quote));
        }
    }
}

fn format_tokens_readable(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|tok| {
            if is_plain_readable_token(tok) {
                tok.clone()
            } else {
                sh_quote(tok)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_plain_readable_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+' | b',' | b'@' | b'%'
                )
        })
}

/// Truncates `s` to at most `max_chars` Unicode scalar values, appending `...` when truncated.
#[must_use]
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let keep = max_chars - 3;
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes, appending a notice if truncated.
#[must_use]
pub fn truncate_bytes_utf8(s: &str, max_bytes: usize, suffix: &str) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return (s.get(..end).unwrap_or_default().to_string(), true);
    }
    let mut end = max_bytes - suffix.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(s.get(..end).unwrap_or_default());
    out.push_str(suffix);
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::pueue::{SubmitRequest, prepare_pueue_add};

    fn mk_task(id: u64, group: &str, lifecycle: TaskLifecycle, cmd: &str) -> PueueTaskInfo {
        PueueTaskInfo {
            id,
            group: Some(group.to_string()),
            label: Some(format!("job-{id}")),
            path: Some("/tmp".to_string()),
            command: Some(cmd.to_string()),
            lifecycle,
            enqueued_at: None,
            start: None,
            end: None,
            duration_secs: Some(1.2345),
        }
    }

    #[test]
    fn unwrap_round_trips_plain_and_flock_wrappers() {
        let cfg = Config::default();

        // Plain CPU group wrapper (with CUDA_VISIBLE_DEVICES='' export)
        let plain_req = SubmitRequest {
            group: Some("cpu-light".to_string()),
            profile: None,
            label: None,
            after: vec![],
            cwd: Some("/tmp".into()),
            priority: None,
            delay: None,
            stashed: false,
            allow_gpu: false,
            no_gpu_lock: false,
            env: vec![("FOO".to_string(), "a; b'c".to_string())],
            command: vec![
                "uv".to_string(),
                "run".to_string(),
                "python".to_string(),
                "-c".to_string(),
                "print('hi')".to_string(),
            ],
            dry_run: true,
        };
        let plain_prep = prepare_pueue_add(&cfg, &plain_req).unwrap();
        let plain_unwrapped = unwrap_t3_job_command(&plain_prep.wrapped_command).unwrap();
        assert_eq!(plain_unwrapped, "uv run python -c 'print('\\''hi'\\'')'");

        // GPU flock wrapper
        let flock_req = SubmitRequest {
            group: Some("gpu".to_string()),
            profile: None,
            label: None,
            after: vec![],
            cwd: Some("/tmp".into()),
            priority: None,
            delay: None,
            stashed: false,
            allow_gpu: false,
            no_gpu_lock: false,
            env: vec![],
            command: vec![
                "python3".to_string(),
                "train.py".to_string(),
                "--fold".to_string(),
                "0".to_string(),
            ],
            dry_run: true,
        };
        let flock_prep = prepare_pueue_add(&cfg, &flock_req).unwrap();
        let flock_unwrapped = unwrap_t3_job_command(&flock_prep.wrapped_command).unwrap();
        assert_eq!(flock_unwrapped, "python3 train.py --fold 0");

        // Unwrapped arbitrary command returns None and displays unchanged
        assert_eq!(unwrap_t3_job_command("echo hello world"), None);
        assert_eq!(
            unwrap_t3_job_command("export FOO='1'; echo hi"),
            None,
            "non-wrapper export command must not strip export"
        );
        assert_eq!(
            format_command_for_display("echo hello world", Some(160)),
            "echo hello world"
        );

        // Wrapper without any `export` prefix, plus empty arg, consecutive quotes, and newline
        let mut bare_cfg = Config::default();
        bare_cfg.default_env.clear();
        let bare_req = SubmitRequest {
            group: Some("cpu-light".to_string()),
            profile: None,
            label: None,
            after: vec![],
            cwd: Some("/tmp".into()),
            priority: None,
            delay: None,
            stashed: false,
            allow_gpu: true,
            no_gpu_lock: false,
            env: vec![],
            command: vec![
                "python3".to_string(),
                String::new(),
                "a''b".to_string(),
                "line1\nline2".to_string(),
            ],
            dry_run: true,
        };
        let bare_prep = prepare_pueue_add(&bare_cfg, &bare_req).unwrap();
        assert!(!bare_prep.wrapped_command.starts_with("export "));
        let bare_unwrapped = unwrap_t3_job_command(&bare_prep.wrapped_command).unwrap();
        assert_eq!(bare_unwrapped, "python3 '' 'a'\\'''\\''b' 'line1\nline2'");
    }

    #[test]
    fn truncate_chars_and_bytes_are_utf8_safe() {
        assert_eq!(truncate_chars("abcdef", 10), "abcdef");
        assert_eq!(truncate_chars("あいうえおかき", 6), "あいう...");
        assert_eq!(truncate_chars("abcdef", 3), "...");

        let (b, trunc) = truncate_bytes_utf8("日本語テスト", 12, "...");
        assert!(trunc);
        assert!(b.len() <= 12);
        assert!(b.ends_with("..."));
    }

    #[test]
    fn status_view_default_keeps_active_and_recent_done_with_accurate_summary() {
        let mut tasks = BTreeMap::new();
        for id in 1..=25 {
            let lc = if id % 5 == 0 {
                TaskLifecycle::Done(DoneResult::Failed(1))
            } else {
                TaskLifecycle::Done(DoneResult::Success)
            };
            tasks.insert(id, mk_task(id, "gpu", lc, "python train.py"));
        }
        tasks.insert(
            26,
            mk_task(26, "gpu", TaskLifecycle::Running, "python run.py"),
        );
        tasks.insert(
            27,
            mk_task(27, "gpu", TaskLifecycle::Queued, "python next.py"),
        );

        let status = PueueStatus {
            groups: BTreeMap::new(),
            tasks,
        };
        let query = StatusQuery {
            recent_done: 5,
            limit: Some(30),
            ..StatusQuery::default()
        };
        let view = build_status_view(status, &query);

        assert_eq!(view.summary.total, 27);
        assert_eq!(view.summary.active, 2);
        assert_eq!(view.summary.running, 1);
        assert_eq!(view.summary.queued, 1);
        assert_eq!(view.summary.done, 25);
        assert_eq!(view.summary.succeeded, 20);
        assert_eq!(view.summary.failed, 5);
        assert_eq!(view.summary.returned, 7); // 2 active + 5 recent done (21..=25)
        assert_eq!(view.summary.omitted, 20);
        let ids: Vec<u64> = view.tasks.iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![21, 22, 23, 24, 25, 26, 27]);
    }
}

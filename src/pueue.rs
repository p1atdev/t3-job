use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Config, reject_control_chars, validate_env_key};

pub const DEFAULT_PUEUE_TIMEOUT: Duration = Duration::from_secs(10);

/// POSIX single-quote escaping: wraps in `'...'`, turning `'` into `'\''`.
#[must_use]
pub fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Strictly parses a comma-separated list of unsigned integer task IDs.
/// Rejects empty strings, newlines, trailing/leading/duplicate commas, and non-digits.
///
/// # Errors
///
/// Returns an error if `raw` is empty, contains control whitespace, or has any non-numeric segment.
pub fn parse_task_id_list(raw: &str) -> Result<Vec<u64>> {
    if raw.is_empty() || raw.contains('\n') || raw.contains('\r') {
        bail!("invalid task id list: {raw:?}");
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid task id list: {raw:?}");
        }
        let id: u64 = part
            .parse()
            .with_context(|| format!("invalid task id in list: {raw:?}"))?;
        out.push(id);
    }
    Ok(out)
}

/// Strictly parses a signed integer priority (rejects whitespace/newlines/non-digits).
///
/// # Errors
///
/// Returns an error if `raw` is not a strict base-10 signed integer.
pub fn parse_priority(raw: &str) -> Result<i64> {
    if raw.is_empty() || raw.contains('\n') || raw.contains('\r') {
        bail!("invalid --priority integer: {raw:?}");
    }
    let rest = raw.strip_prefix('-').unwrap_or(raw);
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid --priority integer: {raw:?}");
    }
    raw.parse::<i64>()
        .with_context(|| format!("invalid --priority integer: {raw:?}"))
}

#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat job submission flags mirroring CLI/MCP options"
)]
pub struct SubmitRequest {
    pub group: Option<String>,
    pub profile: Option<String>,
    pub label: Option<String>,
    pub after: Vec<u64>,
    pub cwd: Option<PathBuf>,
    pub priority: Option<i64>,
    pub delay: Option<String>,
    pub stashed: bool,
    pub allow_gpu: bool,
    pub no_gpu_lock: bool,
    pub env: Vec<(String, String)>,
    pub command: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct PreparedPueueAdd {
    pub group: String,
    pub cwd: PathBuf,
    pub pueue_args: Vec<String>,
    pub wrapped_command: String,
}

impl PreparedPueueAdd {
    #[must_use]
    pub fn format_dry_run(&self, pueue_bin: &str) -> String {
        let mut line = pueue_bin.to_string();
        for arg in &self.pueue_args {
            line.push(' ');
            line.push_str(&sh_quote(arg));
        }
        line
    }
}

/// Validates a submit request and constructs the wrapped `pueue add` invocation.
///
/// # Errors
///
/// Returns an error if the command, label, delay, profile, group, working directory,
/// environment overrides, or GPU lock path are invalid.
pub fn prepare_pueue_add(config: &Config, req: &SubmitRequest) -> Result<PreparedPueueAdd> {
    let Some(exe) = req.command.first() else {
        bail!("missing command to run (use: t3-job submit [options] -- <cmd...>)");
    };

    for tok in &req.command {
        if tok.contains('\0') {
            bail!("command arguments must not contain NUL bytes");
        }
    }

    // [P1-2] Reject empty or leading-hyphen executable names (e.g. `-c`, `-a`, `-l`)
    // to prevent `bash` `/bin/sh` `exec -c` environment clearing or `flock -c` injection.
    if exe.is_empty() || exe.starts_with('-') {
        bail!(
            "command executable cannot be empty or start with '-' (pass './{exe}' if running an executable starting with '-')"
        );
    }

    if let Some(label) = &req.label {
        reject_control_chars("label", label)?;
    }
    if let Some(delay) = &req.delay {
        if delay.starts_with('-') {
            bail!("invalid --delay value (must not start with '-')");
        }
        reject_control_chars("--delay", delay)?;
    }

    let profile = match &req.profile {
        Some(pname) => Some(
            config
                .profiles
                .get(pname)
                .ok_or_else(|| anyhow::anyhow!("unknown profile '{pname}'"))?,
        ),
        None => None,
    };

    let group_name = req
        .group
        .clone()
        .or_else(|| profile.and_then(|p| p.group.clone()))
        .unwrap_or_else(|| config.default_group.clone());
    let group_cfg = config.group(&group_name)?;

    let (cwd, cwd_str) = resolve_submit_cwd(req, profile)?;
    let env_map = build_submit_env(config, req, profile, &group_name, group_cfg)?;
    let wrapped_command = build_wrapped_command(config, req, group_cfg, &env_map)?;
    let pueue_args = build_pueue_add_args(req, &group_name, cwd_str, &wrapped_command);

    Ok(PreparedPueueAdd {
        group: group_name,
        cwd,
        pueue_args,
        wrapped_command,
    })
}

fn resolve_submit_cwd(
    req: &SubmitRequest,
    profile: Option<&crate::config::ProfileConfig>,
) -> Result<(PathBuf, String)> {
    let raw_cwd = if let Some(dir) = &req.cwd {
        dir.clone()
    } else if let Some(dir) = profile.and_then(|p| p.cwd.clone()) {
        dir
    } else {
        std::env::current_dir().context("failed to determine current working directory")?
    };

    // [P2-2] Normalize relative `--cwd` to an absolute path and reject non-UTF-8 / NUL.
    let cwd = std::path::absolute(&raw_cwd)
        .with_context(|| format!("failed to resolve working directory {}", raw_cwd.display()))?;
    let cwd_str = cwd
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("working directory path is not valid UTF-8"))?
        .to_string();
    if cwd_str.contains('\0') {
        bail!("working directory path must not contain NUL bytes");
    }
    if !req.dry_run && !cwd.is_dir() {
        bail!("working directory does not exist: {}", cwd.display());
    }
    Ok((cwd, cwd_str))
}

fn build_submit_env(
    config: &Config,
    req: &SubmitRequest,
    profile: Option<&crate::config::ProfileConfig>,
    group_name: &str,
    group_cfg: &crate::config::GroupConfig,
) -> Result<BTreeMap<String, String>> {
    // [P1-7] Merge env: config.default_env always exports caller's value if set else config default,
    // followed by profile.env, then explicit --env flags.
    let mut env_map = BTreeMap::new();
    for (k, v) in &config.default_env {
        validate_env_key(k)?;
        let effective = std::env::var(k).unwrap_or_else(|_| v.clone());
        reject_control_chars(&format!("default_env.{k}"), &effective)?;
        env_map.insert(k.clone(), effective);
    }
    if let Some(prof) = profile {
        for (k, v) in &prof.env {
            validate_env_key(k)?;
            reject_control_chars(&format!("profile env '{k}'"), v)?;
            env_map.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &req.env {
        validate_env_key(k)?;
        reject_control_chars(&format!("env '{k}'"), v)?;
        if k == "CUDA_VISIBLE_DEVICES" && group_cfg.hide_cuda && !req.allow_gpu {
            bail!(
                "refusing to set CUDA_VISIBLE_DEVICES on CPU group '{group_name}' without --allow-gpu"
            );
        }
        env_map.insert(k.clone(), v.clone());
    }
    if group_cfg.hide_cuda && !req.allow_gpu {
        env_map.insert("CUDA_VISIBLE_DEVICES".to_string(), String::new());
    }
    Ok(env_map)
}

pub(crate) const PLAIN_WRAPPER_SUFFIX: &str = "; case \"$1\" in ''|-*) printf '%s\\n' 't3-job: refusing executable starting with -' >&2; exit 127 ;; *) exec \"$@\" ;; esac";
pub(crate) const FLOCK_WRAPPER_MARKER: &str = " /bin/sh -c 'case \"$1\" in \"\"|-*) printf \"%s\\n\" \"t3-job: refusing executable starting with -\" >&2; exit 127 ;; *) exec \"$@\" ;; esac' sh ";

fn build_wrapped_command(
    config: &Config,
    req: &SubmitRequest,
    group_cfg: &crate::config::GroupConfig,
    env_map: &BTreeMap<String, String>,
) -> Result<String> {
    let mut export_prefix = String::new();
    if !env_map.is_empty() {
        export_prefix.push_str("export");
        for (k, v) in env_map {
            export_prefix.push(' ');
            export_prefix.push_str(k);
            export_prefix.push('=');
            export_prefix.push_str(&sh_quote(v));
        }
        export_prefix.push_str("; ");
    }

    let quoted_args: String = req
        .command
        .iter()
        .map(|tok| sh_quote(tok))
        .collect::<Vec<_>>()
        .join(" ");

    // POSIX-portable guard (works identically on dash & bash) preventing `exec -c` / `exec -l` / `exec -a`.
    if group_cfg.gpu_lock && !req.no_gpu_lock {
        let gpu_lock = config.effective_gpu_lock_path();
        let gpu_lock_str = gpu_lock
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("gpu lock path is not valid UTF-8"))?;
        if gpu_lock_str.contains('\0') {
            bail!("gpu lock path must not contain NUL bytes");
        }
        Ok(format!(
            "{export_prefix}exec flock -o -- {}{FLOCK_WRAPPER_MARKER}{quoted_args}",
            sh_quote(gpu_lock_str)
        ))
    } else {
        Ok(format!(
            "{export_prefix}set -- {quoted_args}{PLAIN_WRAPPER_SUFFIX}"
        ))
    }
}

fn build_pueue_add_args(
    req: &SubmitRequest,
    group_name: &str,
    cwd_str: String,
    wrapped_command: &str,
) -> Vec<String> {
    let mut pueue_args = vec![
        "add".to_string(),
        "--print-task-id".to_string(),
        "-g".to_string(),
        group_name.to_string(),
        "-w".to_string(),
        cwd_str,
    ];
    if let Some(label) = &req.label
        && !label.is_empty()
    {
        pueue_args.push("-l".to_string());
        pueue_args.push(label.clone());
    }
    for aid in &req.after {
        pueue_args.push("-a".to_string());
        pueue_args.push(aid.to_string());
    }
    if let Some(prio) = req.priority {
        pueue_args.push("-o".to_string());
        pueue_args.push(prio.to_string());
    }
    if let Some(delay) = &req.delay
        && !delay.is_empty()
    {
        pueue_args.push("-d".to_string());
        pueue_args.push(delay.clone());
    }
    if req.stashed {
        pueue_args.push("-s".to_string());
    }
    pueue_args.push("--".to_string());
    pueue_args.push(wrapped_command.to_string());
    pueue_args
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskLifecycle {
    Queued,
    Stashed,
    Paused,
    Running,
    Locked,
    Done(DoneResult),
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DoneResult {
    Success,
    Failed(i32),
    FailedToSpawn(String),
    Killed,
    DependencyFailed,
    Other(String),
}

impl DoneResult {
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    #[must_use]
    pub const fn is_failure(&self) -> bool {
        !self.is_success()
    }

    /// Returns `true` when the task actually ran (or may have produced process logs) and failed.
    /// Excludes `DependencyFailed` and `FailedToSpawn` where no task output log is produced.
    #[must_use]
    pub const fn may_have_failure_log(&self) -> bool {
        match self {
            Self::Failed(_) | Self::Killed | Self::Other(_) => true,
            Self::Success | Self::FailedToSpawn(_) | Self::DependencyFailed => false,
        }
    }

    #[must_use]
    pub const fn result_label(&self) -> &str {
        match self {
            Self::Success => "Success",
            Self::Failed(_) => "Failed",
            Self::FailedToSpawn(_) => "FailedToSpawn",
            Self::Killed => "Killed",
            Self::DependencyFailed => "DependencyFailed",
            Self::Other(s) => s.as_str(),
        }
    }

    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Success => Some(0),
            Self::Failed(code) => Some(*code),
            Self::FailedToSpawn(_) | Self::Killed | Self::DependencyFailed | Self::Other(_) => None,
        }
    }

    #[must_use]
    pub const fn spawn_error(&self) -> Option<&str> {
        match self {
            Self::FailedToSpawn(msg) => Some(msg.as_str()),
            Self::Success
            | Self::Failed(_)
            | Self::Killed
            | Self::DependencyFailed
            | Self::Other(_) => None,
        }
    }
}

impl TaskLifecycle {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self, Self::Done(_))
    }

    #[must_use]
    pub const fn done_result(&self) -> Option<&DoneResult> {
        match self {
            Self::Done(r) => Some(r),
            Self::Queued
            | Self::Stashed
            | Self::Paused
            | Self::Running
            | Self::Locked
            | Self::Unknown(_) => None,
        }
    }

    #[must_use]
    pub const fn status_label(&self) -> &str {
        match self {
            Self::Queued => "Queued",
            Self::Stashed => "Stashed",
            Self::Paused => "Paused",
            Self::Running => "Running",
            Self::Locked => "Locked",
            Self::Done(r) => r.result_label(),
            Self::Unknown(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PueueTaskInfo {
    pub id: u64,
    pub group: Option<String>,
    pub label: Option<String>,
    pub path: Option<String>,
    pub command: Option<String>,
    pub lifecycle: TaskLifecycle,
    pub enqueued_at: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub duration_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PueueStatus {
    pub groups: BTreeMap<String, Value>,
    pub tasks: BTreeMap<u64, PueueTaskInfo>,
}

#[derive(Debug, Clone)]
pub struct TaskLogResult {
    pub found: bool,
    pub log: String,
    pub truncated: bool,
}

/// Parses the JSON emitted by `pueue status --json`.
///
/// # Errors
///
/// Returns an error if `raw` is not valid JSON or does not have an object root.
pub fn parse_pueue_status_json(raw: &str) -> Result<PueueStatus> {
    let val: Value =
        serde_json::from_str(raw).context("failed to parse JSON from `pueue status --json`")?;
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("unexpected non-object JSON from `pueue status --json`"))?;

    let mut groups = BTreeMap::new();
    if let Some(g_obj) = obj.get("groups").and_then(Value::as_object) {
        for (k, v) in g_obj {
            groups.insert(k.clone(), v.clone());
        }
    }

    let mut tasks = BTreeMap::new();
    if let Some(t_obj) = obj.get("tasks").and_then(Value::as_object) {
        for (id_str, task_val) in t_obj {
            let Ok(id) = id_str.parse::<u64>() else {
                continue;
            };
            if let Some(info) = parse_task_value(id, task_val) {
                tasks.insert(id, info);
            }
        }
    }

    Ok(PueueStatus { groups, tasks })
}

fn parse_task_value(id: u64, val: &Value) -> Option<PueueTaskInfo> {
    let obj = val.as_object()?;
    let group = obj.get("group").and_then(Value::as_str).map(String::from);
    let label = obj.get("label").and_then(Value::as_str).map(String::from);
    let path = obj.get("path").and_then(Value::as_str).map(String::from);
    let command = obj
        .get("original_command")
        .or_else(|| obj.get("command"))
        .and_then(Value::as_str)
        .map(String::from);

    let status_val = obj.get("status")?;
    let (lifecycle, status_enqueued, start, end) = parse_status_field(status_val);

    let enqueued_at = status_enqueued.or_else(|| {
        obj.get("enqueued_at")
            .and_then(Value::as_str)
            .map(String::from)
    });
    let duration_secs = compute_duration_secs(start.as_deref(), end.as_deref());

    Some(PueueTaskInfo {
        id,
        group,
        label,
        path,
        command,
        lifecycle,
        enqueued_at,
        start,
        end,
        duration_secs,
    })
}

fn parse_status_field(
    val: &Value,
) -> (
    TaskLifecycle,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    if let Some(s) = val.as_str() {
        let lc = match s {
            "Queued" => TaskLifecycle::Queued,
            "Stashed" => TaskLifecycle::Stashed,
            "Paused" => TaskLifecycle::Paused,
            "Running" => TaskLifecycle::Running,
            "Locked" => TaskLifecycle::Locked,
            other => TaskLifecycle::Unknown(other.to_string()),
        };
        return (lc, None, None, None);
    }

    let Some(map) = val.as_object() else {
        return (TaskLifecycle::Unknown(val.to_string()), None, None, None);
    };

    if let Some(done_obj) = map.get("Done").and_then(Value::as_object) {
        let enqueued = done_obj
            .get("enqueued_at")
            .and_then(Value::as_str)
            .map(String::from);
        let start = done_obj
            .get("start")
            .and_then(Value::as_str)
            .map(String::from);
        let end = done_obj
            .get("end")
            .and_then(Value::as_str)
            .map(String::from);
        let result = parse_done_result(done_obj.get("result"));
        return (TaskLifecycle::Done(result), enqueued, start, end);
    }

    if let Some((variant, inner)) = map.iter().next() {
        let inner_obj = inner.as_object();
        let enqueued = inner_obj
            .and_then(|o| o.get("enqueued_at"))
            .and_then(Value::as_str)
            .map(String::from);
        let start = inner_obj
            .and_then(|o| o.get("start"))
            .and_then(Value::as_str)
            .map(String::from);
        let lc = match variant.as_str() {
            "Queued" => TaskLifecycle::Queued,
            "Stashed" => TaskLifecycle::Stashed,
            "Paused" => TaskLifecycle::Paused,
            "Running" => TaskLifecycle::Running,
            "Locked" => TaskLifecycle::Locked,
            other => TaskLifecycle::Unknown(other.to_string()),
        };
        return (lc, enqueued, start, None);
    }

    (
        TaskLifecycle::Unknown("Empty".to_string()),
        None,
        None,
        None,
    )
}

fn parse_done_result(val: Option<&Value>) -> DoneResult {
    let Some(v) = val else {
        return DoneResult::Other("Unknown".to_string());
    };
    if let Some(s) = v.as_str() {
        return match s {
            "Success" => DoneResult::Success,
            "Killed" => DoneResult::Killed,
            "DependencyFailed" => DoneResult::DependencyFailed,
            other => DoneResult::Other(other.to_string()),
        };
    }
    if let Some(map) = v.as_object() {
        if let Some(code) = map.get("Failed").and_then(Value::as_i64) {
            return DoneResult::Failed(i32::try_from(code).unwrap_or(1));
        }
        if let Some(err) = map.get("FailedToSpawn") {
            let msg = err.as_str().map_or_else(|| err.to_string(), String::from);
            return DoneResult::FailedToSpawn(msg);
        }
    }
    DoneResult::Other(v.to_string())
}

#[must_use]
pub fn compute_duration_secs(start: Option<&str>, end: Option<&str>) -> Option<f64> {
    let s = DateTime::parse_from_rfc3339(start?).ok()?;
    let e = DateTime::parse_from_rfc3339(end?).ok()?;
    let diff = e.signed_duration_since(s);
    Some(diff.to_std().map_or(0.0, |d| d.as_secs_f64()))
}

#[derive(Debug, Clone)]
pub struct PueueClient {
    bin: String,
    timeout: Duration,
}

impl PueueClient {
    #[must_use]
    pub const fn new(bin: String) -> Self {
        Self {
            bin,
            timeout: DEFAULT_PUEUE_TIMEOUT,
        }
    }

    #[must_use]
    pub fn bin(&self) -> &str {
        &self.bin
    }

    /// Enqueues a prepared task and returns the assigned task ID.
    ///
    /// # Errors
    ///
    /// Returns an error if invoking `pueue add` fails or its output cannot be parsed as a task ID.
    pub fn add(&self, prepared: &PreparedPueueAdd) -> Result<u64> {
        let out = self.run_captured(&prepared.pueue_args, self.timeout)?;
        if !out.success {
            bail!(
                "pueue add failed (status {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            );
        }
        let id_str = out.stdout.trim();
        let id: u64 = id_str
            .parse()
            .with_context(|| format!("failed to parse task ID from pueue output: {id_str:?}"))?;
        Ok(id)
    }

    /// Fetches structured queue status from `pueue status --json`.
    ///
    /// # Errors
    ///
    /// Returns an error if `pueue status --json` fails or returns invalid JSON.
    pub fn status_json(&self) -> Result<PueueStatus> {
        let args = vec!["status".to_string(), "--json".to_string()];
        let out = self.run_captured(&args, self.timeout)?;
        if !out.success {
            bail!(
                "pueue status --json failed (status {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            );
        }
        parse_pueue_status_json(&out.stdout)
    }

    /// Queries the sorted list of group names from `pueue group --json`.
    ///
    /// # Errors
    ///
    /// Returns an error if `pueue group --json` fails or returns an unexpected JSON shape.
    pub fn group_names(&self) -> Result<Vec<String>> {
        let args = vec!["group".to_string(), "--json".to_string()];
        let out = self.run_captured(&args, self.timeout)?;
        if !out.success {
            bail!(
                "failed to query pueue groups (is pueued running?): {}",
                out.stderr.trim()
            );
        }
        let data: Value = serde_json::from_str(&out.stdout)
            .context("unexpected JSON from `pueue group --json`")?;
        let groups_val = data
            .as_object()
            .and_then(|o| o.get("groups").or(Some(&data)))
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow::anyhow!("unexpected JSON shape from `pueue group --json`"))?;
        let mut names: Vec<String> = groups_val.keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    /// Idempotently creates configured groups and updates their parallelism.
    ///
    /// # Errors
    ///
    /// Returns an error if querying groups or applying any group/parallel change fails.
    pub fn setup_groups(&self, config: &Config) -> Result<String> {
        let existing = self.group_names()?;
        for (name, grp) in &config.groups {
            let par = grp.parallel.to_string();
            if name != "default" && !existing.iter().any(|e| e == name) {
                let args = vec![
                    "group".to_string(),
                    "add".to_string(),
                    "-p".to_string(),
                    par,
                    name.clone(),
                ];
                let out = self.run_captured(&args, self.timeout)?;
                if !out.success {
                    bail!("pueue group add '{name}' failed: {}", out.stderr.trim());
                }
            } else {
                let args = vec!["parallel".to_string(), "-g".to_string(), name.clone(), par];
                let out = self.run_captured(&args, self.timeout)?;
                if !out.success {
                    bail!("pueue parallel -g '{name}' failed: {}", out.stderr.trim());
                }
            }
        }
        let out = self.run_captured(&["group".to_string()], self.timeout)?;
        if !out.success {
            bail!("pueue group failed: {}", out.stderr.trim());
        }
        Ok(out.stdout)
    }

    /// Sends `pueue kill` for the given task IDs.
    ///
    /// # Errors
    ///
    /// Returns an error if `task_ids` is empty or `pueue kill` fails.
    pub fn kill_tasks(&self, task_ids: &[u64]) -> Result<String> {
        if task_ids.is_empty() {
            bail!("kill requires at least one task id");
        }
        let mut args = vec!["kill".to_string()];
        for id in task_ids {
            args.push(id.to_string());
        }
        let out = self.run_captured(&args, self.timeout)?;
        if !out.success {
            bail!("pueue kill failed: {}", out.stderr.trim());
        }
        Ok(out.stdout)
    }

    /// [P1-3] Fetches the last `max_lines` lines of a task's output, bounded to `max_bytes`.
    /// When `pueue log --json` parses as JSON, NEVER falls back to raw stdout (prevents `task.envs` leaks).
    ///
    /// # Errors
    ///
    /// Returns an error if `pueue log --json` fails or returns invalid JSON.
    pub fn task_log_tail(
        &self,
        task_id: u64,
        max_lines: usize,
        max_bytes: usize,
    ) -> Result<TaskLogResult> {
        if max_lines == 0 || max_bytes == 0 {
            return Ok(TaskLogResult {
                found: true,
                log: String::new(),
                truncated: false,
            });
        }
        let args = vec![
            "log".to_string(),
            "--json".to_string(),
            "--lines".to_string(),
            max_lines.to_string(),
            task_id.to_string(),
        ];
        let out = self.run_captured(&args, self.timeout)?;
        if !out.success {
            bail!("pueue log failed for task {task_id}: {}", out.stderr.trim());
        }

        let parsed: Value = serde_json::from_str(&out.stdout)
            .context("unexpected non-JSON output from `pueue log --json`")?;
        let Some(raw_log) = extract_task_log_from_json(&parsed, task_id)? else {
            return Ok(TaskLogResult {
                found: false,
                log: String::new(),
                truncated: false,
            });
        };
        let (log, truncated) = tail_lines_and_bytes(&raw_log, max_lines, max_bytes);
        Ok(TaskLogResult {
            found: true,
            log,
            truncated,
        })
    }

    /// [P1-3] Fetches the full output of a task via `pueue log --json --full` without leaking `task.envs`.
    ///
    /// # Errors
    ///
    /// Returns an error if `pueue log --json --full` fails or returns invalid JSON.
    pub fn task_log_full(&self, task_id: u64) -> Result<TaskLogResult> {
        let args = vec![
            "log".to_string(),
            "--json".to_string(),
            "--full".to_string(),
            task_id.to_string(),
        ];
        let out = self.run_captured(&args, self.timeout)?;
        if !out.success {
            bail!("pueue log failed for task {task_id}: {}", out.stderr.trim());
        }

        let parsed: Value = serde_json::from_str(&out.stdout)
            .context("unexpected non-JSON output from `pueue log --json --full`")?;
        let Some(raw_log) = extract_task_log_from_json(&parsed, task_id)? else {
            return Ok(TaskLogResult {
                found: false,
                log: String::new(),
                truncated: false,
            });
        };
        Ok(TaskLogResult {
            found: true,
            log: raw_log,
            truncated: false,
        })
    }

    /// Runs pueue with inherited stdio (for interactive CLI passthrough commands).
    ///
    /// # Errors
    ///
    /// Returns an error if spawning the `pueue` executable fails.
    pub fn passthrough(&self, args: &[String]) -> Result<i32> {
        let status = Command::new(&self.bin)
            .args(args)
            .status()
            .with_context(|| format!("failed to execute {}", self.bin))?;
        Ok(status.code().unwrap_or(1))
    }

    fn run_captured(&self, args: &[String], timeout: Duration) -> Result<CapturedOutput> {
        let mut child = Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("failed to spawn {}", self.bin))?;

        let mut stdout_pipe = child
            .stdout
            .take()
            .context("pueue child process missing piped stdout")?;
        let mut stderr_pipe = child
            .stderr
            .take()
            .context("pueue child process missing piped stderr")?;

        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf);
            buf
        });
        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf);
            buf
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(st) = child.try_wait().context("failed waiting for pueue")? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{} timed out after {}s", self.bin, timeout.as_secs());
            }
            thread::sleep(Duration::from_millis(15));
        };

        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();

        Ok(CapturedOutput {
            success: status.success(),
            exit_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }
}

struct CapturedOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Extracts task output strictly from parsed `pueue log --json`:
/// - Returns `Ok(None)` if `task_id` is absent (e.g. `{}`).
/// - Returns `Ok(Some(""))` if task exists and `output` is `null` or omitted.
/// - Never leaks `task.envs` or raw JSON strings.
fn extract_task_log_from_json(val: &Value, task_id: u64) -> Result<Option<String>> {
    let Some(map) = val.as_object() else {
        bail!("unexpected non-object JSON from `pueue log --json`");
    };
    let id_key = task_id.to_string();
    let Some(entry) = map.get(&id_key) else {
        return Ok(None);
    };
    if let Some(s) = entry.as_str() {
        return Ok(Some(s.to_string()));
    }
    if let Some(obj) = entry.as_object() {
        return match obj.get("output") {
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(Value::Null) | None => Ok(Some(String::new())),
            Some(_) => bail!("unexpected `output` field type in `pueue log --json`"),
        };
    }
    bail!("unexpected task entry type in `pueue log --json`")
}

/// Keeps at most `max_lines` trailing lines and at most `max_bytes` trailing bytes (UTF-8 safe).
/// Handles `max_lines == 1` cleanly without newlines or panics.
/// Returns `(result, was_truncated)`.
#[must_use]
pub fn tail_lines_and_bytes(raw: &str, max_lines: usize, max_bytes: usize) -> (String, bool) {
    if max_lines == 0 || max_bytes == 0 {
        return (String::new(), !raw.is_empty());
    }
    let lines: Vec<&str> = raw.lines().collect();
    let mut truncated = false;
    let slice = if lines.len() > max_lines {
        truncated = true;
        lines.get(lines.len() - max_lines..).unwrap_or(&[])
    } else {
        lines.as_slice()
    };
    let joined = slice.join("\n");
    if joined.len() <= max_bytes {
        return (joined, truncated);
    }

    // Truncate from the front to retain the most recent bytes on a valid UTF-8 boundary.
    truncated = true;
    let marker = if max_lines == 1 {
        "..[truncated] "
    } else {
        "...[truncated]\n"
    };

    if max_bytes <= marker.len() {
        let mut start = joined.len().saturating_sub(max_bytes);
        while start < joined.len() && !joined.is_char_boundary(start) {
            start += 1;
        }
        return (joined.get(start..).unwrap_or_default().to_string(), true);
    }

    let budget = max_bytes - marker.len();
    let mut start = joined.len().saturating_sub(budget);
    while start < joined.len() && !joined.is_char_boundary(start) {
        start += 1;
    }
    let mut tail_slice = joined.get(start..).unwrap_or_default();
    if max_lines > 1
        && tail_slice.lines().count() >= max_lines
        && let Some(nl) = tail_slice.find('\n')
    {
        tail_slice = tail_slice.get(nl + 1..).unwrap_or_default();
    }
    let mut out = String::with_capacity(marker.len() + tail_slice.len());
    out.push_str(marker);
    out.push_str(tail_slice);
    debug_assert!(out.len() <= max_bytes);
    debug_assert!(out.lines().count() <= max_lines);
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_id_list_validation() {
        assert_eq!(parse_task_id_list("12").unwrap(), vec![12]);
        assert_eq!(parse_task_id_list("3,4,100").unwrap(), vec![3, 4, 100]);
        for bad in ["", "12,", ",12", "12,,13", "12;rm", "12\n13", "12\n", "-1"] {
            let _err = parse_task_id_list(bad).expect_err(&format!("expected err for {bad:?}"));
        }
    }

    #[test]
    fn priority_validation() {
        assert_eq!(parse_priority("5").unwrap(), 5);
        assert_eq!(parse_priority("-10").unwrap(), -10);
        for bad in ["", "-", "5\n", "abc", "+5", "1 2"] {
            let _err = parse_priority(bad).expect_err(&format!("expected err for {bad:?}"));
        }
    }

    #[test]
    fn tail_lines_and_bytes_utf8_safe_and_single_line() {
        let text = (0..50)
            .map(|i| format!("line-{i:02}-日本語テキスト"))
            .collect::<Vec<_>>()
            .join("\n");
        let (out, trunc) = tail_lines_and_bytes(&text, 30, 200);
        assert!(trunc);
        assert!(out.len() <= 200);
        assert!(out.lines().count() <= 30);
        assert!(out.ends_with("line-49-日本語テキスト"));

        // [P2-1] max_lines == 1 must never panic and must stay <= 1 line & <= max_bytes
        let single_long = format!("prefix-{}-日本語END", "a".repeat(200));
        let (out1, trunc1) = tail_lines_and_bytes(&single_long, 1, 64);
        assert!(trunc1);
        assert!(out1.len() <= 64);
        assert_eq!(out1.lines().count(), 1);
        assert!(out1.ends_with("日本語END"));

        // Very tiny max_bytes <= marker.len()
        let (out_tiny, trunc_tiny) = tail_lines_and_bytes(&single_long, 1, 8);
        assert!(trunc_tiny);
        assert!(out_tiny.len() <= 8);
        assert!(out_tiny.lines().count() <= 1);
    }
}

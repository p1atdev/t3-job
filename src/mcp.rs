use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppContext;
use crate::config::current_thread_id_from_env;
use crate::format::{
    DEFAULT_COMMAND_DISPLAY_CHARS, DEFAULT_RECENT_DONE, DEFAULT_STATUS_LIMIT,
    DEFAULT_WATCH_LIST_LIMIT, MAX_RECENT_DONE, MAX_STATUS_LIMIT, MAX_WATCH_LIST_LIMIT,
    StatusFilter, StatusQuery, build_status_view,
};
use crate::pueue::{PreparedPueueAdd, SubmitRequest, prepare_pueue_add};
use crate::security::{SecretString, SignatureEncoding, validate_alias, validate_thread_id};
use crate::store::{DEFAULT_LOG_TAIL_LINES, HookUpsertParams, WatchMode};
use crate::watcher::{WatchSpec, add_watch_and_evaluate, retry_failed_dispatches};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024; // 1 MiB per JSON-RPC message
const MAX_MCP_LOG_LINES: usize = 500;
const DEFAULT_MCP_LOG_LINES: usize = 50;
const MIN_MCP_LOG_BYTES: usize = 64;
const MAX_MCP_LOG_BYTES: usize = 65_536;
const DEFAULT_MCP_LOG_BYTES: usize = 16_384;
const DEFAULT_MCP_STATUS_WATCHERS_LIMIT: usize = 20;
const MAX_MCP_STATUS_WATCHERS_LIMIT: usize = 100;

/// Runs the stdio JSON-RPC 2.0 MCP server until EOF.
///
/// # Errors
///
/// Returns an error if reading from stdin or writing responses to stdout fails.
pub fn run_stdio_server(ctx: &AppContext) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    serve_io(ctx, &mut reader, &mut writer)
}

enum LineRead {
    Eof,
    Line(String),
    TooLong,
}

/// Reads a single newline-delimited frame bounded to `max_bytes` to prevent OOM.
/// If a line exceeds `max_bytes`, drains the remainder of that line until `\n` or EOF.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if exceeded {
                return Ok(LineRead::TooLong);
            }
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            let s = String::from_utf8_lossy(&buf).into_owned();
            return Ok(LineRead::Line(s));
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = avail.get(..=pos).unwrap_or(avail);
            if !exceeded {
                if buf.len() + chunk.len() > max_bytes {
                    exceeded = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(pos + 1);
            if exceeded {
                return Ok(LineRead::TooLong);
            }
            let s = String::from_utf8_lossy(&buf).into_owned();
            return Ok(LineRead::Line(s));
        }
        let len = avail.len();
        if !exceeded {
            if buf.len() + len > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
}

/// Serves newline-delimited JSON-RPC 2.0 MCP requests over arbitrary buffered I/O.
///
/// # Errors
///
/// Returns an error if reading from `reader` or writing responses to `writer` fails.
pub fn serve_io<R: BufRead, W: Write>(
    ctx: &AppContext,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    loop {
        let line = match read_bounded_line(reader, MAX_MCP_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                let resp = jsonrpc_error(
                    &Value::Null,
                    -32600,
                    "invalid request: message exceeds 1 MiB line limit",
                );
                write_json_line(writer, &resp)?;
                continue;
            }
            LineRead::Line(l) => l,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(&Value::Null, -32700, &format!("parse error: {err}"));
                write_json_line(writer, &resp)?;
                continue;
            }
        };

        if let Some(resp) = handle_message(ctx, &msg) {
            write_json_line(writer, &resp)?;
        }
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, val: &Value) -> Result<()> {
    serde_json::to_writer(&mut *writer, val)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn handle_message(ctx: &AppContext, msg: &Value) -> Option<Value> {
    // [P2-3] Non-object JSON values must receive JSON-RPC -32600 Invalid Request.
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(
            &Value::Null,
            -32600,
            "invalid request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            &id.unwrap_or(Value::Null),
            -32600,
            "invalid request: missing method",
        ));
    };

    // Notifications (no id) must not receive a JSON-RPC response.
    let req_id = id?;

    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    let resp = match method {
        "initialize" => {
            let negotiated = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let instructions = if ctx.config.effective_default_hook().is_some()
                && current_thread_id_from_env().is_some()
            {
                "Project-agnostic Pueue job manager with automatic T3 thread resume via configured default_hook. Submit heavy jobs with job_submit and end your turn; completion or fail-fast failure automatically wakes this thread (no schedule_task or polling needed; pass watch_mode='none' to opt out)."
            } else {
                "Project-agnostic Pueue job manager. Register a thread-specific T3 webhook alias (e.g. 'thread-<short-id>') once via job_bind_hook, submit heavy jobs with job_submit (optionally binding hook_alias), then end your turn so the webhook automatically wakes the thread on completion or fail-fast failure."
            };
            jsonrpc_ok(
                &req_id,
                &json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "t3-job",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": instructions
                }),
            )
        }
        "ping" => jsonrpc_ok(&req_id, &json!({})),
        "tools/list" => jsonrpc_ok(&req_id, &json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tools_call(ctx, &req_id, &params),
        _ => jsonrpc_error(&req_id, -32601, &format!("method not found: {method}")),
    };
    Some(resp)
}

fn handle_tools_call(ctx: &AppContext, req_id: &Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(req_id, -32602, "missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let result = match name {
        "job_submit" => tool_job_submit(ctx, args),
        "job_bind_hook" => tool_job_bind_hook(ctx, args),
        "job_watch" => tool_job_watch(ctx, args),
        "job_status" => tool_job_status(ctx, args),
        "job_log" => tool_job_log(ctx, args),
        "job_cancel" => tool_job_cancel(ctx, args),
        _ => return jsonrpc_error(req_id, -32602, &format!("unknown tool: {name}")),
    };

    match result {
        Ok(payload) => {
            let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
            jsonrpc_ok(
                req_id,
                &json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
            )
        }
        Err(err) => jsonrpc_ok(
            req_id,
            &json!({
                "content": [{ "type": "text", "text": err.to_string() }],
                "isError": true
            }),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobSpecInput {
    command: Vec<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    after: Vec<u64>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    delay: Option<String>,
    #[serde(default)]
    stashed: bool,
    #[serde(default)]
    allow_gpu: bool,
    #[serde(default)]
    no_gpu_lock: bool,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat JSON input schema for MCP job_submit tool"
)]
struct JobSubmitInput {
    #[serde(default)]
    jobs: Option<Vec<JobSpecInput>>,
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    after: Vec<u64>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    delay: Option<String>,
    #[serde(default)]
    stashed: bool,
    #[serde(default)]
    allow_gpu: bool,
    #[serde(default)]
    no_gpu_lock: bool,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    hook_alias: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    watch_mode: Option<String>,
    #[serde(default)]
    watch_label: Option<String>,
    #[serde(default)]
    log_tail_lines: Option<u32>,
    #[serde(default)]
    dry_run: bool,
}

fn tool_job_submit(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobSubmitInput = serde_json::from_value(args)?;
    let explicit_hook_alias = input.hook_alias.clone();
    let effective_thread_id = input.thread_id.clone().or_else(current_thread_id_from_env);
    if let Some(tid) = &effective_thread_id {
        validate_thread_id(tid)?;
    }
    let watch_mode_raw = input.watch_mode.clone();
    let watch_label = input.watch_label.clone();
    let log_tail_lines = input.log_tail_lines;
    let dry_run = input.dry_run;
    let specs = resolve_submit_specs(input)?;

    let (hook_alias, watch_mode) = resolve_submit_watch(
        ctx,
        explicit_hook_alias,
        watch_mode_raw.as_deref(),
        effective_thread_id.is_some(),
    )?;

    // Validate hook alias and router self-routing guard before submitting any tasks.
    if let Some(alias) = &hook_alias {
        if let Some(tid) = &effective_thread_id
            && ctx.config.effective_router_thread_id().as_deref() == Some(tid.as_str())
        {
            bail!("refusing to target router_thread_id '{tid}' for completion notifications");
        }
        validate_alias(alias)?;
        let store = ctx.open_store()?;
        let hooks = store.list_hooks()?;
        match hooks.iter().find(|h| h.alias == *alias) {
            None => bail!("unknown hook_alias '{alias}'"),
            Some(h) if h.expired => bail!("hook_alias '{alias}' has expired"),
            Some(_) => {}
        }
    }

    let prepared_list = prepare_submit_batch(ctx, &specs, dry_run)?;
    if dry_run {
        let planned: Vec<Value> = prepared_list
            .iter()
            .map(|p| {
                json!({
                    "group": p.group,
                    "cwd": p.cwd,
                    "command": p.format_dry_run(ctx.pueue.bin()),
                })
            })
            .collect();
        return Ok(json!({
            "dry_run": true,
            "planned_jobs": planned,
            "hook_alias": hook_alias,
            "thread_id": effective_thread_id,
            "watch_mode": hook_alias.as_ref().map(|_| watch_mode.as_str()),
        }));
    }

    let (task_ids, submitted) = submit_prepared_batch(ctx, &specs, &prepared_list)?;
    let watch = if let Some(alias) = &hook_alias {
        let mut store = ctx.open_store()?;
        let label = watch_label.or_else(|| {
            if specs.len() == 1 {
                specs.first().and_then(|s| s.label.clone())
            } else {
                None
            }
        });
        let lines = log_tail_lines.unwrap_or(DEFAULT_LOG_TAIL_LINES);
        let res = add_watch_and_evaluate(
            &mut store,
            &ctx.pueue,
            &ctx.webhook,
            WatchSpec {
                hook_alias: alias,
                task_ids: &task_ids,
                mode: watch_mode,
                label,
                thread_id: effective_thread_id,
                log_tail_lines: lines,
            },
        )
        .map_err(|err| {
            anyhow::anyhow!(
                "watcher registration failed after enqueuing tasks: {err} (already submitted task_ids: {task_ids:?})"
            )
        })?;
        Some(res)
    } else {
        None
    };

    Ok(json!({
        "task_ids": task_ids,
        "jobs": submitted,
        "watch": watch,
    }))
}

fn resolve_submit_watch(
    ctx: &AppContext,
    explicit_hook_alias: Option<String>,
    watch_mode_raw: Option<&str>,
    has_thread_id: bool,
) -> Result<(Option<String>, WatchMode)> {
    if watch_mode_raw.is_some_and(|m| m.trim().eq_ignore_ascii_case("none")) {
        if explicit_hook_alias.is_some() {
            bail!("cannot set `hook_alias` when `watch_mode` is 'none'");
        }
        return Ok((None, WatchMode::AllOrFail));
    }
    let mode = match watch_mode_raw {
        Some(m) => WatchMode::parse(m)?,
        None => WatchMode::AllOrFail,
    };
    let hook_alias = explicit_hook_alias.or_else(|| {
        if has_thread_id {
            ctx.config.effective_default_hook()
        } else {
            None
        }
    });
    Ok((hook_alias, mode))
}

fn resolve_submit_specs(input: JobSubmitInput) -> Result<Vec<JobSpecInput>> {
    match (input.jobs, input.command) {
        (Some(jobs), None) => {
            if jobs.is_empty() {
                bail!("jobs array must contain at least one job");
            }
            Ok(jobs)
        }
        (None, Some(cmd)) => Ok(vec![JobSpecInput {
            command: cmd,
            group: input.group,
            profile: input.profile,
            label: input.label,
            after: input.after,
            cwd: input.cwd,
            priority: input.priority,
            delay: input.delay,
            stashed: input.stashed,
            allow_gpu: input.allow_gpu,
            no_gpu_lock: input.no_gpu_lock,
            env: input.env,
        }]),
        (Some(_), Some(_)) => bail!("provide either `jobs` or `command`, not both"),
        (None, None) => bail!("missing required `command` or `jobs`"),
    }
}

fn prepare_submit_batch(
    ctx: &AppContext,
    specs: &[JobSpecInput],
    dry_run: bool,
) -> Result<Vec<PreparedPueueAdd>> {
    let mut prepared_list = Vec::with_capacity(specs.len());
    for spec in specs {
        let req = SubmitRequest {
            group: spec.group.clone(),
            profile: spec.profile.clone(),
            label: spec.label.clone(),
            after: spec.after.clone(),
            cwd: spec.cwd.as_ref().map(PathBuf::from),
            priority: spec.priority,
            delay: spec.delay.clone(),
            stashed: spec.stashed,
            allow_gpu: spec.allow_gpu,
            no_gpu_lock: spec.no_gpu_lock,
            env: spec
                .env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            command: spec.command.clone(),
            dry_run,
        };
        prepared_list.push(prepare_pueue_add(&ctx.config, &req)?);
    }
    Ok(prepared_list)
}

fn submit_prepared_batch(
    ctx: &AppContext,
    specs: &[JobSpecInput],
    prepared_list: &[PreparedPueueAdd],
) -> Result<(Vec<u64>, Vec<Value>)> {
    let mut submitted = Vec::with_capacity(prepared_list.len());
    let mut task_ids = Vec::with_capacity(prepared_list.len());
    for (idx, (spec, prepared)) in specs.iter().zip(prepared_list.iter()).enumerate() {
        let id = match ctx.pueue.add(prepared) {
            Ok(id) => id,
            Err(err) => {
                if task_ids.is_empty() {
                    return Err(err);
                }
                bail!(
                    "batch submission failed at job index {idx}: {err} (already submitted task_ids: {task_ids:?})"
                );
            }
        };
        task_ids.push(id);
        submitted.push(json!({
            "task_id": id,
            "group": prepared.group,
            "label": spec.label,
            "cwd": prepared.cwd,
        }));
    }
    Ok((task_ids, submitted))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobBindHookInput {
    alias: String,
    #[serde(alias = "url")]
    webhook_url: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    ttl_days: Option<u32>,
    #[serde(default)]
    overwrite: bool,
}

fn tool_job_bind_hook(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobBindHookInput = serde_json::from_value(args)?;
    let encoding = match input.encoding.as_deref() {
        Some(e) => Some(SignatureEncoding::parse(e)?),
        None => None,
    };
    let mut store = ctx.open_store()?;
    let info = store.upsert_hook(HookUpsertParams {
        alias: input.alias,
        url: SecretString::new(input.webhook_url),
        secret: input.secret.map(SecretString::new),
        header: input.header,
        prefix: input.prefix,
        encoding,
        ttl_days: input.ttl_days,
        overwrite: input.overwrite,
    })?;
    Ok(serde_json::to_value(info)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobWatchInput {
    action: String,
    #[serde(default)]
    task_ids: Vec<u64>,
    #[serde(default)]
    hook_alias: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    log_tail_lines: Option<u32>,
    #[serde(default)]
    watch_id: Option<String>,
    #[serde(default)]
    include_inactive: bool,
    #[serde(default)]
    limit: Option<usize>,
}

fn tool_job_watch(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobWatchInput = serde_json::from_value(args)?;
    let mut store = ctx.open_store()?;

    match input.action.as_str() {
        "add" => {
            let thread_id = input.thread_id.or_else(current_thread_id_from_env);
            if let Some(tid) = &thread_id {
                validate_thread_id(tid)?;
                if ctx.config.effective_router_thread_id().as_deref() == Some(tid.as_str()) {
                    bail!(
                        "refusing to target router_thread_id '{tid}' for completion notifications"
                    );
                }
            }
            let alias = if let Some(explicit) = input.hook_alias {
                explicit
            } else if let Some(default_h) = ctx.config.effective_default_hook() {
                if thread_id.is_none() {
                    bail!(
                        "`thread_id` (or T3CODE_THREAD_ID) is required when using `default_hook` '{default_h}'; pass `hook_alias` explicitly for direct webhooks"
                    );
                }
                default_h
            } else {
                bail!(
                    "`hook_alias` is required for action='add' (or configure `default_hook` in config.toml)"
                );
            };
            validate_alias(&alias)?;
            let mode = match input.mode.as_deref() {
                Some(m) => WatchMode::parse(m)?,
                None => WatchMode::AllOrFail,
            };
            let lines = input.log_tail_lines.unwrap_or(DEFAULT_LOG_TAIL_LINES);
            let res = add_watch_and_evaluate(
                &mut store,
                &ctx.pueue,
                &ctx.webhook,
                WatchSpec {
                    hook_alias: &alias,
                    task_ids: &input.task_ids,
                    mode,
                    label: input.label,
                    thread_id,
                    log_tail_lines: lines,
                },
            )?;
            Ok(serde_json::to_value(res)?)
        }
        "list" => {
            let raw_limit = input.limit.unwrap_or(DEFAULT_WATCH_LIST_LIMIT);
            if raw_limit == 0 {
                bail!("`limit` must be >= 1");
            }
            let limit = raw_limit.min(MAX_WATCH_LIST_LIMIT);
            let mut watchers = store.list_watchers(input.include_inactive)?;
            let total = watchers.len();
            watchers.truncate(limit);
            let returned = watchers.len();
            let omitted = total.saturating_sub(returned);
            Ok(json!({
                "total": total,
                "returned": returned,
                "omitted": omitted,
                "watchers": watchers,
            }))
        }
        "cancel" => {
            let wid = input
                .watch_id
                .ok_or_else(|| anyhow::anyhow!("`watch_id` is required for action='cancel'"))?;
            let cancelled = store.cancel_watcher(&wid)?;
            Ok(json!({ "watch_id": wid, "cancelled": cancelled }))
        }
        "retry" => {
            let dispatches =
                retry_failed_dispatches(&mut store, &ctx.webhook, input.watch_id.as_deref())?;
            Ok(json!({
                "retried": dispatches.len(),
                "dispatches": dispatches,
            }))
        }
        other => {
            bail!("invalid job_watch action '{other}' (expected: add, list, cancel, or retry)")
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobStatusInput {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    task_ids: Option<Vec<u64>>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    recent_done: Option<usize>,
    #[serde(default)]
    full_command: bool,
    #[serde(default)]
    include_watchers: bool,
    #[serde(default)]
    watchers_limit: Option<usize>,
}

fn tool_job_status(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobStatusInput = serde_json::from_value(args)?;
    if input.task_ids.as_ref().is_some_and(Vec::is_empty) {
        bail!("`task_ids` cannot be empty; omit it to query all tasks");
    }
    let filter = match input.state.as_deref() {
        Some(raw) => StatusFilter::parse(raw)?,
        None => StatusFilter::Default,
    };
    let limit = match input.limit {
        Some(0) => bail!("`limit` must be >= 1"),
        Some(n) => Some(n.min(MAX_STATUS_LIMIT)),
        None if input.task_ids.is_some() => Some(MAX_STATUS_LIMIT),
        None => Some(DEFAULT_STATUS_LIMIT),
    };
    let recent_done = input
        .recent_done
        .unwrap_or(DEFAULT_RECENT_DONE)
        .min(MAX_RECENT_DONE);

    let status = ctx.pueue.status_json()?;
    let view = build_status_view(
        status,
        &StatusQuery {
            group: input.group,
            task_ids: input.task_ids,
            filter,
            limit,
            recent_done,
            full_command: input.full_command,
            command_max_chars: DEFAULT_COMMAND_DISPLAY_CHARS,
        },
    );

    let mut out = serde_json::Map::new();
    out.insert("groups".to_string(), serde_json::to_value(view.groups)?);
    out.insert("summary".to_string(), serde_json::to_value(view.summary)?);
    out.insert("tasks".to_string(), serde_json::to_value(view.tasks)?);
    if input.include_watchers {
        let raw_w_limit = input
            .watchers_limit
            .unwrap_or(DEFAULT_MCP_STATUS_WATCHERS_LIMIT);
        if raw_w_limit == 0 {
            bail!("`watchers_limit` must be >= 1");
        }
        let w_limit = raw_w_limit.min(MAX_MCP_STATUS_WATCHERS_LIMIT);
        let store = ctx.open_store()?;
        let mut watchers = store.list_watchers(false)?;
        let total_watchers = watchers.len();
        watchers.truncate(w_limit);
        let returned_watchers = watchers.len();
        out.insert(
            "active_watchers".to_string(),
            serde_json::to_value(watchers)?,
        );
        if total_watchers > returned_watchers {
            out.insert(
                "watchers_summary".to_string(),
                json!({
                    "total": total_watchers,
                    "returned": returned_watchers,
                    "omitted": total_watchers.saturating_sub(returned_watchers),
                }),
            );
        }
    }
    Ok(Value::Object(out))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobLogInput {
    task_id: u64,
    #[serde(default)]
    lines: Option<usize>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

fn tool_job_log(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobLogInput = serde_json::from_value(args)?;
    let raw_lines = input.lines.unwrap_or(DEFAULT_MCP_LOG_LINES);
    if raw_lines == 0 {
        bail!("`lines` must be >= 1");
    }
    let lines = raw_lines.min(MAX_MCP_LOG_LINES);

    let raw_max_bytes = input.max_bytes.unwrap_or(DEFAULT_MCP_LOG_BYTES);
    if raw_max_bytes < MIN_MCP_LOG_BYTES {
        bail!("`max_bytes` must be >= {MIN_MCP_LOG_BYTES}");
    }
    let max_bytes = raw_max_bytes.min(MAX_MCP_LOG_BYTES);

    let res = ctx.pueue.task_log_tail(input.task_id, lines, max_bytes)?;
    if !res.found {
        bail!("task {} not found in pueue logs", input.task_id);
    }
    Ok(json!({
        "task_id": input.task_id,
        "lines_limit": lines,
        "max_bytes": max_bytes,
        "truncated": res.truncated,
        "log": res.log,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobCancelInput {
    #[serde(default)]
    task_ids: Vec<u64>,
    #[serde(default)]
    watch_id: Option<String>,
    #[serde(default)]
    hook_alias: Option<String>,
}

fn tool_job_cancel(ctx: &AppContext, args: Value) -> Result<Value> {
    let input: JobCancelInput = serde_json::from_value(args)?;
    if input.task_ids.is_empty() && input.watch_id.is_none() && input.hook_alias.is_none() {
        bail!("provide at least one of `task_ids`, `watch_id`, or `hook_alias`");
    }

    let mut out = serde_json::Map::new();
    if !input.task_ids.is_empty() {
        let msg = ctx.pueue.kill_tasks(&input.task_ids)?;
        out.insert("killed_task_ids".to_string(), json!(input.task_ids));
        out.insert("kill_output".to_string(), json!(msg.trim()));
    }
    if input.watch_id.is_some() || input.hook_alias.is_some() {
        let mut store = ctx.open_store()?;
        if let Some(wid) = input.watch_id {
            let cancelled = store.cancel_watcher(&wid)?;
            out.insert(
                "watch".to_string(),
                json!({ "watch_id": wid, "cancelled": cancelled }),
            );
        }
        if let Some(alias) = input.hook_alias {
            let (deleted, cancelled_watchers) = store.remove_hook(&alias)?;
            out.insert(
                "hook".to_string(),
                json!({
                    "alias": alias,
                    "deleted": deleted,
                    "cancelled_watchers": cancelled_watchers,
                }),
            );
        }
    }
    Ok(Value::Object(out))
}

fn tool_definitions() -> Value {
    json!([
        tool_def_submit(),
        tool_def_bind_hook(),
        tool_def_watch(),
        tool_def_status(),
        tool_def_log(),
        tool_def_cancel(),
    ])
}

fn tool_def_submit() -> Value {
    json!({
        "name": "job_submit",
        "description": "Enqueue one or more commands into pueue with group/lock/GPU guards, optionally binding a completion watcher to a registered webhook hook alias.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "command": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Single command argv array (mutually exclusive with `jobs`)."
                },
                "jobs": {
                    "type": "array",
                    "description": "Batch of job specs to submit together (mutually exclusive with `command`).",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "command": { "type": "array", "items": { "type": "string" } },
                            "group": { "type": "string" },
                            "profile": { "type": "string" },
                            "label": { "type": "string" },
                            "after": { "type": "array", "items": { "type": "integer", "minimum": 0 } },
                            "cwd": { "type": "string" },
                            "priority": { "type": "integer" },
                            "delay": { "type": "string" },
                            "stashed": { "type": "boolean" },
                            "allow_gpu": { "type": "boolean" },
                            "no_gpu_lock": { "type": "boolean" },
                            "env": { "type": "object", "additionalProperties": { "type": "string" } }
                        },
                        "required": ["command"]
                    }
                },
                "group": { "type": "string", "description": "Queue group for single command (e.g. gpu, cpu-heavy, cpu-light, default)." },
                "profile": { "type": "string" },
                "label": { "type": "string" },
                "after": { "type": "array", "items": { "type": "integer", "minimum": 0 } },
                "cwd": { "type": "string" },
                "priority": { "type": "integer" },
                "delay": { "type": "string" },
                "stashed": { "type": "boolean" },
                "allow_gpu": { "type": "boolean" },
                "no_gpu_lock": { "type": "boolean" },
                "env": { "type": "object", "additionalProperties": { "type": "string" } },
                "hook_alias": { "type": "string", "description": "Optional webhook hook alias (defaults to config `default_hook` when inside a T3 thread or when `thread_id` is set)." },
                "thread_id": { "type": "string", "description": "Target T3 thread ID to wake on completion (auto-detected from T3CODE_THREAD_ID when omitted)." },
                "watch_mode": { "type": "string", "enum": ["all-or-fail", "all", "each", "none"], "description": "Completion watcher mode (default: all-or-fail; set 'none' to disable automatic default_hook watching)." },
                "watch_label": { "type": "string" },
                "log_tail_lines": { "type": "integer", "minimum": 0, "maximum": 30 },
                "dry_run": { "type": "boolean" }
            }
        }
    })
}

fn tool_def_bind_hook() -> Value {
    json!({
        "name": "job_bind_hook",
        "description": "Register or update a T3 Code webhook URL (returned on creation by schedule_task(type:'webhook', bindToCurrentThread:true) with T3 Connect enabled) under a thread-specific alias (e.g. 'thread-<short-id>') in local 0600 SQLite state. Refuses overwriting a different URL while active watchers use the alias unless overwrite=true.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "alias": { "type": "string", "description": "Thread-specific reusable alias name (e.g. 'thread-74c4c7')." },
                "webhook_url": { "type": "string", "description": "Webhook URL (must be https:// or loopback http://127.0.0.1|localhost|[::1])." },
                "secret": { "type": "string", "description": "Optional non-empty HMAC-SHA256 signing secret." },
                "header": { "type": "string", "description": "Signature header name (default: X-T3-Job-Signature)." },
                "prefix": { "type": "string", "description": "Signature prefix (default: sha256=)." },
                "encoding": { "type": "string", "enum": ["hex", "base64"] },
                "ttl_days": { "type": "integer", "minimum": 0, "description": "Expiration TTL in days (default: 30; 0 for no expiry)." },
                "overwrite": { "type": "boolean", "description": "Allow replacing a different URL even while active watchers use this alias." }
            },
            "required": ["alias", "webhook_url"]
        }
    })
}

fn tool_def_watch() -> Value {
    json!({
        "name": "job_watch",
        "description": "Manage completion join watchers: add a watch on existing task IDs, list watchers (with delivery_status), cancel a watch, or retry failed/stale deliveries.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "action": { "type": "string", "enum": ["add", "list", "cancel", "retry"] },
                "task_ids": { "type": "array", "items": { "type": "integer", "minimum": 0 } },
                "hook_alias": { "type": "string", "description": "Webhook hook alias (defaults to config `default_hook` if omitted)." },
                "thread_id": { "type": "string", "description": "Target T3 thread ID (auto-detected from T3CODE_THREAD_ID when omitted)." },
                "mode": { "type": "string", "enum": ["all-or-fail", "all", "each"] },
                "label": { "type": "string" },
                "log_tail_lines": { "type": "integer", "minimum": 0, "maximum": 30 },
                "watch_id": { "type": "string" },
                "include_inactive": { "type": "boolean" },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Max watchers returned for action='list' (default: 50, max: 200)."
                }
            },
            "required": ["action"]
        }
    })
}

fn tool_def_status() -> Value {
    json!({
        "name": "job_status",
        "description": "Query pueue queue groups, full task-count summary, and bounded tasks (defaults to active tasks plus up to 10 most recent done tasks, with unwrapped/truncated commands to keep output compact).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "group": { "type": "string" },
                "task_ids": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "integer", "minimum": 0 }
                },
                "state": {
                    "type": "string",
                    "enum": ["default", "active", "running", "queued", "done", "succeeded", "failed", "all"],
                    "description": "Filter by task state (default: active tasks + recent_done completed tasks)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Maximum number of tasks to return (default: 30, max: 200)."
                },
                "recent_done": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 50,
                    "description": "Number of most recent done tasks included when state='default' (default: 10, max: 50)."
                },
                "full_command": {
                    "type": "boolean",
                    "description": "Return raw wrapped pueue commands without unwrapping or truncation (default: false)."
                },
                "include_watchers": { "type": "boolean" },
                "watchers_limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Max active watchers returned when include_watchers=true (default: 20, max: 100)."
                }
            }
        }
    })
}

fn tool_def_log() -> Value {
    json!({
        "name": "job_log",
        "description": "Fetch the trailing log output of an existing pueue task with line (1..=500) and byte (64..=65536) caps.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "task_id": { "type": "integer", "minimum": 0 },
                "lines": { "type": "integer", "minimum": 1, "maximum": 500 },
                "max_bytes": { "type": "integer", "minimum": 64, "maximum": 65536 }
            },
            "required": ["task_id"]
        }
    })
}

fn tool_def_cancel() -> Value {
    json!({
        "name": "job_cancel",
        "description": "Kill pueue task(s) and/or cancel a watcher or remove a registered hook alias.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "task_ids": { "type": "array", "items": { "type": "integer", "minimum": 0 } },
                "watch_id": { "type": "string" },
                "hook_alias": { "type": "string" }
            }
        }
    })
}

fn jsonrpc_ok(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

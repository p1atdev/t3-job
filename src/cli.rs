use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;

use crate::AppContext;
use crate::config::{current_thread_id_from_env, parse_env_assignment};
use crate::format::{
    DEFAULT_COMMAND_DISPLAY_CHARS, DEFAULT_HISTORY_COMMAND_CHARS, DEFAULT_RECENT_DONE,
    DEFAULT_STATUS_LIMIT, DEFAULT_WATCH_LIST_LIMIT, StatusFilter, StatusQuery, StatusSummary,
    StatusView, build_status_view, format_command_for_display, truncate_chars,
};
use crate::fs_sec::{read_secret_file_utf8, read_secure_tail_lines};
use crate::pueue::{
    PueueTaskInfo, SubmitRequest, TaskLifecycle, parse_priority, parse_task_id_list,
    prepare_pueue_add,
};
use crate::router::{DEFAULT_ROUTER_BIND, DEFAULT_ROUTER_MODEL, RouterConfig, RouterServer};
use crate::security::{SecretString, SignatureEncoding, validate_alias, validate_thread_id};
use crate::store::{DEFAULT_LOG_TAIL_LINES, HookUpsertParams, WatchMode};
use crate::watcher::{
    WatchSpec, add_watch_and_evaluate, handle_pueue_callback, retry_failed_dispatches,
};

const MAX_STDIN_SECRET_BYTES: usize = 64 * 1024;
const MAX_STDIN_SECRET_BYTES_U64: u64 = 64 * 1024;
const DEFAULT_WATCH_RETENTION_DAYS: u32 = 14;
const DEFAULT_CLI_LOG_LINES: usize = 50;
const DEFAULT_CLI_LOG_BYTES: usize = 16_384;
const DEFAULT_CLI_LOG_MULTI_TOTAL_BYTES: usize = 32_768;
const DEFAULT_CLI_LOG_TASK_LIMIT: usize = 5;
const DEFAULT_HISTORY_MAX_LIMIT: usize = 200;
const CLI_STATUS_CMD_MAX_CHARS: usize = 120;
const CLI_STATUS_LABEL_MAX_CHARS: usize = 32;

#[derive(Debug, Parser)]
#[command(
    name = "t3-job",
    version,
    about = "Project-agnostic Pueue job manager with T3 Code webhook callbacks and MCP server"
)]
pub struct Cli {
    /// Override config file path (default: ~/.config/t3-job/config.toml)
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Override state directory path (default: ~/.local/state/t3-job)
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Enqueue a job into pueue with resource/lock guards and optional webhook watch
    Submit(SubmitArgs),
    /// Show bounded queue status summary and recent/active tasks (use --raw for raw `pueue status`)
    Status(StatusArgs),
    /// Show bounded task logs without wrapper/padding noise (use --raw for raw `pueue log`)
    Log(LogArgs),
    /// Follow running task output (forwards arguments to `pueue follow`)
    Follow {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Wait for task(s) to finish (forwards arguments to `pueue wait`)
    Wait {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Kill task(s) (forwards arguments to `pueue kill`)
    Kill {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pause a group (or all groups if omitted)
    Pause(PauseArgs),
    /// Resume a group (or all groups if omitted)
    Start(StartArgs),
    /// Remove finished tasks from pueue (forwards arguments to `pueue clean`)
    Clean {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show last N completed jobs as JSONL (default: 20, capped at 200 unless --all)
    History(HistoryArgs),
    /// Idempotently configure groups in pueued from config.toml
    SetupGroups,
    /// Manage registered T3 Code webhook hooks
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Manage completion join watchers
    Watch {
        #[command(subcommand)]
        action: WatchAction,
    },
    /// Pueued daemon completion callback (`t3-job callback {{ id }} {{ exit_code }}`)
    Callback {
        #[arg(allow_hyphen_values = true)]
        task_id: String,
        #[arg(allow_hyphen_values = true)]
        exit_code: Option<String>,
    },
    /// Run stdio JSON-RPC 2.0 MCP server
    Mcp,
    /// Run deterministic LLM-free OpenAI-compatible router server for T3 Code auto-resume
    Router(RouterArgs),
}

#[derive(Debug, Args)]
pub struct RouterArgs {
    /// Loopback bind address (only `127.0.0.1` or `[::1]` allowed)
    #[arg(long, default_value = DEFAULT_ROUTER_BIND)]
    pub bind: String,

    /// Advertised OpenAI-compatible model ID
    #[arg(long, default_value = DEFAULT_ROUTER_MODEL)]
    pub model_id: String,

    /// Path to 0600 regular file containing Bearer API key (or set `T3_JOB_ROUTER_API_KEY`)
    #[arg(long)]
    pub api_key_file: Option<PathBuf>,

    /// Explicit opt-in to run without Bearer API key authentication (not recommended)
    #[arg(long)]
    pub allow_unauthenticated: bool,

    /// Optional router thread ID deny-listed from self-routing (or set `router_thread_id` in config.toml)
    #[arg(long)]
    pub router_thread_id: Option<String>,
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat CLI flags required by clap Args"
)]
pub struct SubmitArgs {
    /// Queue group name (e.g. gpu, cpu-heavy, cpu-light, default)
    #[arg(short = 'g', long)]
    pub group: Option<String>,

    /// Optional profile name defined in config.toml
    #[arg(long)]
    pub profile: Option<String>,

    /// Human-readable label shown in pueue status
    #[arg(short = 'l', long)]
    pub label: Option<String>,

    /// Dependency task ID(s); repeatable or comma-separated (e.g. 12,13)
    #[arg(short = 'a', long = "after")]
    pub after: Vec<String>,

    /// Working directory (default: current directory)
    #[arg(short = 'w', long)]
    pub cwd: Option<PathBuf>,

    /// Task priority (signed integer; higher runs first)
    #[arg(short = 'o', long, allow_hyphen_values = true)]
    pub priority: Option<String>,

    /// Delay execution (passed to `pueue add -d`)
    #[arg(short = 'd', long)]
    pub delay: Option<String>,

    /// Enqueue in stashed state
    #[arg(short = 's', long)]
    pub stashed: bool,

    /// Do not set `CUDA_VISIBLE_DEVICES=""` on CPU groups
    #[arg(long)]
    pub allow_gpu: bool,

    /// Skip flock wrapping on GPU-locked groups
    #[arg(long)]
    pub no_gpu_lock: bool,

    /// Export additional environment variable(s) KEY=VAL
    #[arg(long = "env")]
    pub env: Vec<String>,

    /// Print the pueue command without enqueuing
    #[arg(long)]
    pub dry_run: bool,

    /// Register a completion watcher bound to this hook alias right after enqueue
    #[arg(long)]
    pub watch_hook: Option<String>,

    /// Target T3 thread ID to wake on completion (auto-detected from `T3CODE_THREAD_ID` if unset)
    #[arg(long)]
    pub thread_id: Option<String>,

    /// Watcher trigger mode: all-or-fail (default), all, each, or none (opt out of `default_hook`)
    #[arg(long, default_value = "all-or-fail")]
    pub watch_mode: String,

    /// Optional label for the registered watcher
    #[arg(long)]
    pub watch_label: Option<String>,

    /// Max log tail lines attached for failed tasks (0..=30)
    #[arg(long, default_value_t = DEFAULT_LOG_TAIL_LINES)]
    pub log_tail_lines: u32,

    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,

    /// Command to execute (recommended after `--`; also accepts trailing command directly)
    #[arg(trailing_var_arg = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat CLI flags required by clap Args"
)]
pub struct StatusArgs {
    /// Filter to a single queue group
    #[arg(short = 'g', long)]
    pub group: Option<String>,

    /// Filter by task state: default, active, running, queued, done, succeeded, failed, all
    #[arg(long)]
    pub state: Option<String>,

    /// Show only active (non-Done) tasks
    #[arg(long, conflicts_with_all = ["all", "failed", "state"])]
    pub active: bool,

    /// Show all tasks (bypasses default done truncation unless --limit is set)
    #[arg(short = 'a', long, conflicts_with_all = ["active", "failed", "state"])]
    pub all: bool,

    /// Show only failed tasks
    #[arg(long, conflicts_with_all = ["active", "all", "state"])]
    pub failed: bool,

    /// Max tasks to display (default: 30; 0 = unlimited)
    #[arg(short = 'n', long)]
    pub limit: Option<usize>,

    /// Number of most recent done tasks included in default view (default: 10)
    #[arg(long)]
    pub recent_done: Option<usize>,

    /// Show raw wrapped pueue commands without unwrapping or truncation
    #[arg(long)]
    pub full_command: bool,

    /// Emit structured JSON output
    #[arg(short = 'j', long)]
    pub json: bool,

    /// Forward directly to raw `pueue status`
    #[arg(
        long,
        conflicts_with_all = ["state", "active", "all", "failed", "limit", "recent_done", "full_command"]
    )]
    pub raw: bool,

    /// Optional task ID(s) (or raw `pueue status` query/flags when `--raw` is set)
    pub args: Vec<String>,
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat CLI flags required by clap Args"
)]
pub struct LogArgs {
    /// Max trailing log lines per task (default: 50)
    #[arg(short = 'l', short_alias = 'n', long)]
    pub lines: Option<usize>,

    /// Max log bytes per task (default: 16384; ignored with --full)
    #[arg(long)]
    pub max_bytes: Option<usize>,

    /// Show full log output without line/byte caps (requires explicit task ID(s))
    #[arg(short = 'f', long)]
    pub full: bool,

    /// Filter to a single queue group (inspects up to --limit most recent tasks)
    #[arg(short = 'g', long)]
    pub group: Option<String>,

    /// Max tasks to display when using --group or omitting task IDs (default: 5, or 1 for recent done)
    #[arg(long)]
    pub limit: Option<usize>,

    /// Show raw wrapped pueue command in header
    #[arg(long)]
    pub full_command: bool,

    /// Emit structured JSON output
    #[arg(short = 'j', long)]
    pub json: bool,

    /// Forward directly to raw `pueue log`
    #[arg(long, conflicts_with_all = ["max_bytes", "limit", "full_command"])]
    pub raw: bool,

    /// Task ID(s) to inspect (pass `--` before raw pueue flags with --raw)
    pub args: Vec<String>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Number of most recent entries to print (default: 20, capped at 200 unless --all)
    pub limit: Option<String>,

    /// Disable the 200-entry safety cap
    #[arg(long)]
    pub all: bool,

    /// Print raw wrapped pueue commands without unwrapping or truncation
    #[arg(long)]
    pub full_command: bool,
}

#[derive(Debug, Args)]
pub struct PauseArgs {
    /// Wait for running tasks to finish instead of sending SIGSTOP
    #[arg(short = 'w', long)]
    pub wait: bool,

    /// Target group name (pauses all groups if omitted)
    pub group: Option<String>,
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// Target group name (resumes all groups if omitted)
    pub group: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Register or update a webhook hook alias (URL/secret read from stdin/file, never CLI args)
    Set(HookSetArgs),
    /// List registered hooks (tokens and secrets are always masked)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a hook alias and cancel its active watchers
    Rm {
        alias: String,
        #[arg(long)]
        json: bool,
    },
    /// Prune expired hooks and old completed/cancelled watchers
    Prune {
        /// Retention days for completed/cancelled watchers (0 removes all inactive watchers)
        #[arg(long, default_value_t = DEFAULT_WATCH_RETENTION_DAYS)]
        watch_retention_days: u32,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat CLI flags required by clap Args"
)]
pub struct HookSetArgs {
    /// Hook alias (recommend thread-specific alias, e.g. `thread-<short-id>`)
    pub alias: String,

    /// Read JSON object `{url|webhook_url, secret?, header?, prefix?, encoding?, ttl_days?, overwrite?}` from stdin
    #[arg(long)]
    pub json_stdin: bool,

    /// Read webhook URL from stdin
    #[arg(long)]
    pub url_stdin: bool,

    /// Read optional HMAC secret from a 0600 regular file (`O_NOFOLLOW`)
    #[arg(long)]
    pub secret_file: Option<PathBuf>,

    /// HMAC signature HTTP header name (default: X-T3-Job-Signature)
    #[arg(long)]
    pub header: Option<String>,

    /// HMAC signature value prefix (default: sha256=)
    #[arg(long)]
    pub prefix: Option<String>,

    /// HMAC signature encoding: hex (default) or base64
    #[arg(long)]
    pub encoding: Option<String>,

    /// TTL in days (default: 30; 0 disables expiry)
    #[arg(long)]
    pub ttl_days: Option<u32>,

    /// Allow overwriting an existing hook URL even while active watchers reference this alias
    #[arg(long)]
    pub overwrite: bool,

    /// Emit JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum WatchAction {
    /// Register a completion join watcher on one or more task IDs
    Add(WatchAddArgs),
    /// List active/pending/failed (or --all) watchers
    List {
        #[arg(long)]
        all: bool,
        /// Max watchers to display (default: 50; 0 = unlimited)
        #[arg(short = 'n', long, default_value_t = DEFAULT_WATCH_LIST_LIMIT)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Cancel an active/pending watcher
    Cancel {
        watch_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Retry failed or stale-lease webhook deliveries
    Retry {
        /// Optional specific watch ID to retry (retries all eligible watches if omitted)
        watch_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct WatchAddArgs {
    /// Comma-separated task IDs (e.g. 12,13)
    #[arg(long)]
    pub tasks: String,

    /// Hook alias to notify (defaults to config `default_hook` if omitted)
    #[arg(long)]
    pub hook: Option<String>,

    /// Target T3 thread ID (auto-detected from `T3CODE_THREAD_ID` if unset)
    #[arg(long)]
    pub thread_id: Option<String>,

    /// Trigger mode: all-or-fail (default), all, each
    #[arg(long, default_value = "all-or-fail")]
    pub mode: String,

    /// Optional human-readable label included in webhook payload
    #[arg(long)]
    pub label: Option<String>,

    /// Max trailing log lines attached for failed tasks (0..=30)
    #[arg(long, default_value_t = DEFAULT_LOG_TAIL_LINES)]
    pub log_tail_lines: u32,

    /// Emit JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookStdinJson {
    #[serde(alias = "webhook_url")]
    url: String,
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

/// Dispatches a parsed `t3-job` CLI invocation and returns its exit code.
///
/// # Errors
///
/// Returns an error if loading configuration/state or executing the selected command fails.
pub fn run(cli: Cli) -> Result<i32> {
    let ctx = AppContext::load(cli.config.as_deref(), cli.state_dir.as_deref())?;

    match cli.command {
        Commands::Submit(args) => cmd_submit(&ctx, args),
        Commands::Status(args) => cmd_status(&ctx, args),
        Commands::Log(args) => cmd_log(&ctx, &args),
        Commands::Follow { args } => {
            let mut full = vec!["follow".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
        Commands::Wait { args } => {
            if args.is_empty() {
                bail!("usage: t3-job wait <task_id...|options>");
            }
            let mut full = vec!["wait".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
        Commands::Kill { args } => {
            if args.is_empty() {
                bail!("usage: t3-job kill <task_id...|options>");
            }
            let mut full = vec!["kill".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
        Commands::Pause(args) => cmd_pause(&ctx, args),
        Commands::Start(args) => cmd_start(&ctx, args),
        Commands::Clean { args } => {
            let mut full = vec!["clean".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
        Commands::History(args) => cmd_history(&ctx, &args),
        Commands::SetupGroups => {
            let out = ctx.pueue.setup_groups(&ctx.config)?;
            print!("{out}");
            Ok(0)
        }
        Commands::Hook { action } => cmd_hook(&ctx, action),
        Commands::Watch { action } => cmd_watch(&ctx, action),
        Commands::Callback { task_id, exit_code } => {
            let mut store = ctx.open_store()?;
            let dispatches = handle_pueue_callback(
                &mut store,
                &ctx.pueue,
                &ctx.webhook,
                &task_id,
                exit_code.as_deref(),
            )?;
            for d in dispatches {
                if !d.delivered {
                    eprintln!(
                        "t3-job callback: webhook delivery failed for watch={} hook={} status={:?} err={}",
                        d.watch_id,
                        d.hook_alias,
                        d.http_status,
                        d.error.as_deref().unwrap_or("unknown")
                    );
                }
            }
            Ok(0)
        }
        Commands::Mcp => {
            crate::mcp::run_stdio_server(&ctx)?;
            Ok(0)
        }
        Commands::Router(args) => cmd_router(&ctx, args),
    }
}

fn cmd_router(ctx: &AppContext, args: RouterArgs) -> Result<i32> {
    let bind: std::net::SocketAddr = args
        .bind
        .parse()
        .with_context(|| format!("invalid --bind socket address '{}'", args.bind))?;
    let api_key = match &args.api_key_file {
        Some(path) => {
            let raw = read_secret_file_utf8(path, MAX_STDIN_SECRET_BYTES)?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                bail!("router API key file {} is empty", path.display());
            }
            Some(SecretString::new(trimmed))
        }
        None => std::env::var("T3_JOB_ROUTER_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(SecretString::new),
    };
    if api_key.is_none() && !args.allow_unauthenticated {
        bail!(
            "refusing to start t3-job router without Bearer API key authentication (pass --api-key-file <0600-file>, set T3_JOB_ROUTER_API_KEY, or explicitly pass --allow-unauthenticated)"
        );
    }
    let router_thread_id = args
        .router_thread_id
        .or_else(|| ctx.config.effective_router_thread_id());
    if let Some(tid) = &router_thread_id {
        validate_thread_id(tid)?;
    }
    let server = RouterServer::bind(
        ctx.paths.clone(),
        RouterConfig {
            bind,
            model_id: args.model_id,
            api_key,
            router_thread_id,
        },
    )?;
    let addr = server.local_addr()?;
    eprintln!("t3-job router listening on http://{addr}/v1");
    server.serve_forever()?;
    Ok(0)
}

fn cmd_submit(ctx: &AppContext, args: SubmitArgs) -> Result<i32> {
    let mut after_ids = Vec::new();
    for raw in &args.after {
        let parsed = parse_task_id_list(raw)
            .map_err(|_| anyhow::anyhow!("invalid --after task id list: {raw}"))?;
        after_ids.extend(parsed);
    }

    let priority = match &args.priority {
        Some(raw) => Some(parse_priority(raw)?),
        None => None,
    };

    let mut env_pairs = Vec::new();
    for raw in &args.env {
        env_pairs.push(parse_env_assignment(raw)?);
    }

    let effective_thread_id = args.thread_id.or_else(current_thread_id_from_env);
    if let Some(tid) = &effective_thread_id {
        validate_thread_id(tid)?;
    }
    let (effective_watch_hook, watch_mode) = resolve_cli_submit_watch(
        ctx,
        args.watch_hook,
        &args.watch_mode,
        effective_thread_id.is_some(),
    )?;

    let req = SubmitRequest {
        group: args.group,
        profile: args.profile,
        label: args.label.clone(),
        after: after_ids,
        cwd: args.cwd,
        priority,
        delay: args.delay,
        stashed: args.stashed,
        allow_gpu: args.allow_gpu,
        no_gpu_lock: args.no_gpu_lock,
        env: env_pairs,
        command: args.command,
        dry_run: args.dry_run,
    };

    let prepared = prepare_pueue_add(&ctx.config, &req)?;

    // Validate hook alias and router self-routing guard before enqueuing so we never leave orphan tasks.
    if let Some(alias) = &effective_watch_hook {
        if let Some(tid) = &effective_thread_id
            && ctx.config.effective_router_thread_id().as_deref() == Some(tid.as_str())
        {
            bail!("refusing to target router_thread_id '{tid}' for completion notifications");
        }
        ensure_valid_active_hook(ctx, alias)?;
    }

    if args.dry_run {
        print_submit_dry_run(
            ctx,
            &prepared,
            effective_watch_hook.as_deref(),
            effective_thread_id.as_deref(),
            watch_mode,
            args.json,
        )?;
        return Ok(0);
    }

    let task_id = ctx.pueue.add(&prepared)?;

    let watch_res = if let Some(alias) = &effective_watch_hook {
        let mut store = ctx.open_store()?;
        let watch_label = args.watch_label.or(args.label);
        Some(add_watch_and_evaluate(
            &mut store,
            &ctx.pueue,
            &ctx.webhook,
            WatchSpec {
                hook_alias: alias,
                task_ids: &[task_id],
                mode: watch_mode,
                label: watch_label,
                thread_id: effective_thread_id,
                log_tail_lines: args.log_tail_lines,
            },
        )?)
    } else {
        None
    };

    if args.json {
        let out = serde_json::json!({
            "task_id": task_id,
            "group": prepared.group,
            "cwd": prepared.cwd,
            "watch": watch_res,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{task_id}");
        if let Some(wr) = watch_res {
            eprintln!(
                "t3-job: registered watch {} (mode={}, state={})",
                wr.watcher.id,
                wr.watcher.mode.as_str(),
                wr.watcher.state
            );
        }
    }
    Ok(0)
}

fn resolve_cli_submit_watch(
    ctx: &AppContext,
    watch_hook: Option<String>,
    watch_mode_raw: &str,
    has_thread_id: bool,
) -> Result<(Option<String>, WatchMode)> {
    if watch_mode_raw.trim().eq_ignore_ascii_case("none") {
        if watch_hook.is_some() {
            bail!("cannot combine --watch-hook with --watch-mode none");
        }
        return Ok((None, WatchMode::AllOrFail));
    }
    let mode = WatchMode::parse(watch_mode_raw)?;
    let alias = watch_hook.or_else(|| {
        if has_thread_id {
            ctx.config.effective_default_hook()
        } else {
            None
        }
    });
    Ok((alias, mode))
}

fn print_submit_dry_run(
    ctx: &AppContext,
    prepared: &crate::pueue::PreparedPueueAdd,
    watch_hook: Option<&str>,
    thread_id: Option<&str>,
    watch_mode: WatchMode,
    json_out: bool,
) -> Result<()> {
    let line = prepared.format_dry_run(ctx.pueue.bin());
    if json_out {
        let out = serde_json::json!({
            "dry_run": true,
            "group": prepared.group,
            "cwd": prepared.cwd,
            "command": line,
            "pueue_args": prepared.pueue_args,
            "watch_hook": watch_hook,
            "thread_id": thread_id,
            "watch_mode": watch_hook.map(|_| watch_mode.as_str()),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{line}");
    }
    Ok(())
}

fn ensure_valid_active_hook(ctx: &AppContext, alias: &str) -> Result<()> {
    validate_alias(alias)?;
    let store = ctx.open_store()?;
    let hooks = store.list_hooks()?;
    match hooks.iter().find(|h| h.alias == alias) {
        None => bail!("unknown --watch-hook alias '{alias}'"),
        Some(h) if h.expired => bail!("--watch-hook alias '{alias}' has expired"),
        Some(_) => Ok(()),
    }
}

fn cmd_pause(ctx: &AppContext, args: PauseArgs) -> Result<i32> {
    let mut pueue_args = vec!["pause".to_string()];
    if args.wait {
        pueue_args.push("--wait".to_string());
    }
    if let Some(group) = args.group {
        ctx.config.group(&group)?;
        pueue_args.push("-g".to_string());
        pueue_args.push(group);
    } else {
        pueue_args.push("--all".to_string());
    }
    ctx.pueue.passthrough(&pueue_args)
}

fn cmd_start(ctx: &AppContext, args: StartArgs) -> Result<i32> {
    let mut pueue_args = vec!["start".to_string()];
    if let Some(group) = args.group {
        ctx.config.group(&group)?;
        pueue_args.push("-g".to_string());
        pueue_args.push(group);
    } else {
        pueue_args.push("--all".to_string());
    }
    ctx.pueue.passthrough(&pueue_args)
}

fn cmd_history(ctx: &AppContext, args: &HistoryArgs) -> Result<i32> {
    let parsed_limit: usize = match args.limit.as_deref() {
        None if args.all => usize::MAX,
        None => 20,
        Some(raw) => {
            if raw.is_empty() || raw.contains('\n') || !raw.bytes().all(|b| b.is_ascii_digit()) {
                bail!("history count must be a non-negative integer: {raw}");
            }
            raw.parse()
                .with_context(|| format!("invalid history count: {raw}"))?
        }
    };

    // [P1-7] Match `tail -n 0`: exit immediately with empty output.
    if parsed_limit == 0 {
        return Ok(0);
    }

    let limit = if !args.all && parsed_limit > DEFAULT_HISTORY_MAX_LIMIT {
        eprintln!(
            "t3-job history: capped at {DEFAULT_HISTORY_MAX_LIMIT} entries (pass --all to print all {parsed_limit})"
        );
        DEFAULT_HISTORY_MAX_LIMIT
    } else {
        parsed_limit
    };

    // [P1-7 & R2-P2-1] When T3_JOB_HISTORY_FILE / RACING_JOB_HISTORY_FILE is explicitly overridden,
    // inspect via symlink_metadata so dangling symlinks are fail-closed rejected.
    if ctx.paths.history_path_overridden {
        return print_history_file(&ctx.paths.history_path, limit, args.full_command);
    }

    match std::fs::symlink_metadata(&ctx.paths.db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to open symlinked database: {}",
                    ctx.paths.db_path.display()
                );
            }
            let store = ctx.open_store()?;
            let rows = store.read_history(limit)?;
            if !rows.is_empty() {
                for mut r in rows {
                    if !args.full_command {
                        r.command = r.command.map(|raw| {
                            format_command_for_display(&raw, Some(DEFAULT_HISTORY_COMMAND_CHARS))
                        });
                    }
                    if !write_stdout_line(&serde_json::to_string(&r)?)? {
                        return Ok(0);
                    }
                }
                return Ok(0);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to inspect {}", ctx.paths.db_path.display()));
        }
    }

    print_history_file(&ctx.paths.history_path, limit, args.full_command)
}

fn print_history_file(path: &std::path::Path, limit: usize, full_command: bool) -> Result<i32> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let _ = write_stdout_line(&format!("No job history yet ({})", path.display()))?;
            return Ok(0);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to inspect history file {}", path.display()));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to read symlinked history file: {}",
                    path.display()
                );
            }
        }
    }
    for line in read_secure_tail_lines(path, limit)? {
        let formatted = if full_command {
            line
        } else {
            compact_history_jsonl_line(&line)
        };
        if !write_stdout_line(&formatted)? {
            return Ok(0);
        }
    }
    Ok(0)
}

fn compact_history_jsonl_line(line: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line) else {
        return line.to_string();
    };
    let Some(obj) = val.as_object_mut() else {
        return line.to_string();
    };
    if let Some(raw_cmd) = obj.get("command").and_then(serde_json::Value::as_str) {
        let compact = format_command_for_display(raw_cmd, Some(DEFAULT_HISTORY_COMMAND_CHARS));
        obj.insert("command".to_string(), serde_json::Value::String(compact));
        return serde_json::to_string(&val).unwrap_or_else(|_| line.to_string());
    }
    line.to_string()
}

fn write_stdout_line(line: &str) -> Result<bool> {
    let mut out = io::stdout().lock();
    match writeln!(out, "{line}") {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn cmd_status(ctx: &AppContext, args: StatusArgs) -> Result<i32> {
    if args.raw {
        return passthrough_pueue_status(ctx, &args);
    }

    let task_ids = if args.args.is_empty() {
        None
    } else if let Some(ids) = try_parse_cli_task_ids(&args.args) {
        Some(ids)
    } else {
        bail!(
            "expected numeric task ID(s) (pass --raw to forward pueue status query/flags to `pueue status`)"
        );
    };

    let filter = if args.active {
        StatusFilter::Active
    } else if args.all {
        StatusFilter::All
    } else if args.failed {
        StatusFilter::Failed
    } else if let Some(raw) = &args.state {
        StatusFilter::parse(raw)?
    } else {
        StatusFilter::Default
    };

    let limit = match args.limit {
        Some(0) => None,
        Some(n) => Some(n),
        None if filter == StatusFilter::All || task_ids.is_some() => None,
        None => Some(DEFAULT_STATUS_LIMIT),
    };

    let status = ctx.pueue.status_json()?;
    let group_summaries = compute_group_summaries(&status.tasks);
    let view = build_status_view(
        status,
        &StatusQuery {
            group: args.group,
            task_ids,
            filter,
            limit,
            recent_done: args.recent_done.unwrap_or(DEFAULT_RECENT_DONE),
            full_command: args.full_command,
            command_max_chars: if args.json {
                DEFAULT_COMMAND_DISPLAY_CHARS
            } else {
                CLI_STATUS_CMD_MAX_CHARS
            },
        },
    );

    if args.json {
        let _ = write_stdout_line(&serde_json::to_string_pretty(&view)?)?;
        return Ok(0);
    }

    print_compact_status(&view, &group_summaries)?;
    Ok(0)
}

fn passthrough_pueue_status(ctx: &AppContext, args: &StatusArgs) -> Result<i32> {
    let mut full = vec!["status".to_string()];
    if let Some(g) = &args.group {
        full.push("-g".to_string());
        full.push(g.clone());
    }
    if args.json {
        full.push("--json".to_string());
    }
    full.extend(args.args.clone());
    ctx.pueue.passthrough(&full)
}

fn try_parse_cli_task_ids(raw_args: &[String]) -> Option<Vec<u64>> {
    let mut ids = Vec::new();
    for raw in raw_args {
        let parsed = parse_task_id_list(raw).ok()?;
        ids.extend(parsed);
    }
    if ids.is_empty() { None } else { Some(ids) }
}

fn compute_group_summaries(
    tasks: &BTreeMap<u64, PueueTaskInfo>,
) -> BTreeMap<String, StatusSummary> {
    let mut map: BTreeMap<String, StatusSummary> = BTreeMap::new();
    for task in tasks.values() {
        let g = task.group.as_deref().unwrap_or("default").to_string();
        map.entry(g).or_default().record(&task.lifecycle);
    }
    map
}

fn print_compact_status(
    view: &StatusView,
    group_summaries: &BTreeMap<String, StatusSummary>,
) -> Result<()> {
    for (name, gval) in &view.groups {
        let parallel = gval
            .get("parallel_tasks")
            .and_then(serde_json::Value::as_u64)
            .map_or_else(|| "?".to_string(), |p| p.to_string());
        let gstate = gval
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Unknown");
        let gs = group_summaries.get(name).cloned().unwrap_or_default();
        let line = format!(
            "Group \"{name}\" (parallel={parallel}, {gstate}): running={} queued={} done={} (ok={} fail={})",
            gs.running, gs.queued, gs.done, gs.succeeded, gs.failed
        );
        if !write_stdout_line(&line)? {
            return Ok(());
        }
    }

    if view.tasks.is_empty() {
        let _ = write_stdout_line("No matching tasks.")?;
        return Ok(());
    }

    let id_w = view
        .tasks
        .iter()
        .map(|t| t.id.to_string().len())
        .max()
        .unwrap_or(2)
        .max(2);
    let grp_w = view
        .tasks
        .iter()
        .map(|t| t.group.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(5)
        .clamp(5, 16);
    let st_w = view
        .tasks
        .iter()
        .map(|t| format_task_status_cell(t).len())
        .max()
        .unwrap_or(6)
        .clamp(6, 18);
    let lbl_w = view
        .tasks
        .iter()
        .map(|t| {
            t.label
                .as_deref()
                .map_or(1, |s| s.chars().count().min(CLI_STATUS_LABEL_MAX_CHARS))
        })
        .max()
        .unwrap_or(5)
        .clamp(5, CLI_STATUS_LABEL_MAX_CHARS);

    let header = format!(
        "{:<id_w$}  {:<grp_w$}  {:<st_w$}  {:>7}  {:<lbl_w$}  COMMAND",
        "ID", "GROUP", "STATUS", "DUR", "LABEL"
    );
    if !write_stdout_line(&header)? {
        return Ok(());
    }

    for task in &view.tasks {
        let group = sanitize_single_line(task.group.as_deref().unwrap_or("-"));
        let status = sanitize_single_line(&format_task_status_cell(task));
        let dur = format_duration_short(task.duration_secs);
        let label = task.label.as_deref().map_or_else(
            || "-".to_string(),
            |s| truncate_chars(&sanitize_single_line(s), CLI_STATUS_LABEL_MAX_CHARS),
        );
        let cmd = task
            .command
            .as_deref()
            .map_or_else(|| "-".to_string(), sanitize_single_line);
        let row = format!(
            "{:<id_w$}  {:<grp_w$}  {:<st_w$}  {:>7}  {:<lbl_w$}  {cmd}",
            task.id, group, status, dur, label
        );
        if !write_stdout_line(&row)? {
            return Ok(());
        }
    }

    if view.summary.omitted > 0 {
        let footer = format!(
            "Showing {} of {} tasks ({} omitted; active={}, done={} [ok={}, fail={}] — use --all, --failed, --limit N, or --raw).",
            view.summary.returned,
            view.summary.total,
            view.summary.omitted,
            view.summary.active,
            view.summary.done,
            view.summary.succeeded,
            view.summary.failed,
        );
        let _ = write_stdout_line(&footer)?;
    }
    Ok(())
}

fn format_task_status_cell(task: &crate::format::CompactTask) -> String {
    match (task.status.as_str(), task.exit_code) {
        ("Failed", Some(code)) => format!("Failed({code})"),
        (other, _) => other.to_string(),
    }
}

fn format_duration_short(secs: Option<f64>) -> String {
    let Some(s) = secs else {
        return "-".to_string();
    };
    if !s.is_finite() || s < 0.0 {
        return "-".to_string();
    }
    if s < 60.0 {
        return format!("{s:.1}s");
    }
    let total_secs = s.round().to_string().parse::<u64>().unwrap_or(0);
    let mins = total_secs / 60;
    let rem_secs = total_secs % 60;
    if mins < 60 {
        format!("{mins}m{rem_secs:02}s")
    } else {
        let hours = mins / 60;
        let rem_mins = mins % 60;
        format!("{hours}h{rem_mins:02}m")
    }
}

fn sanitize_single_line(s: &str) -> String {
    s.chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else if c.is_control() {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

fn cmd_log(ctx: &AppContext, args: &LogArgs) -> Result<i32> {
    if args.raw {
        return passthrough_pueue_log(ctx, args);
    }

    let lines = args.lines.unwrap_or(DEFAULT_CLI_LOG_LINES);
    let max_bytes = args.max_bytes.unwrap_or(DEFAULT_CLI_LOG_BYTES);
    if !args.full && (lines == 0 || max_bytes == 0) {
        bail!("--lines and --max-bytes must be >= 1");
    }
    if args.limit == Some(0) {
        bail!("--limit must be >= 1");
    }

    let explicit_ids = if args.args.is_empty() {
        None
    } else if let Some(ids) = try_parse_cli_task_ids(&args.args) {
        Some(ids)
    } else {
        bail!("expected numeric task ID(s) (pass --raw to forward arbitrary flags to `pueue log`)");
    };

    if args.full && explicit_ids.is_none() {
        bail!("--full requires explicit task ID(s), e.g. `t3-job log --full <task_id>`");
    }
    if explicit_ids.is_some() && (args.group.is_some() || args.limit.is_some()) {
        bail!("cannot combine explicit task ID(s) with --group or --limit");
    }

    let status = ctx.pueue.status_json()?;
    let (target_ids, omitted_tasks) = resolve_log_target_ids(
        &status.tasks,
        explicit_ids.as_deref(),
        args.group.as_deref(),
        args.limit,
    );

    if target_ids.is_empty() {
        if args.json {
            let _ = write_stdout_line(&serde_json::to_string_pretty(&serde_json::json!({
                "tasks": [],
                "omitted_tasks": 0,
            }))?)?;
        } else {
            let _ = write_stdout_line("No matching tasks found for log inspection.")?;
        }
        return Ok(0);
    }

    let per_task_bytes = compute_cli_log_per_task_bytes(args.full, max_bytes, target_ids.len());
    render_log_targets(
        ctx,
        args,
        &status.tasks,
        &target_ids,
        omitted_tasks,
        lines,
        per_task_bytes,
    )?;
    Ok(0)
}

fn passthrough_pueue_log(ctx: &AppContext, args: &LogArgs) -> Result<i32> {
    let mut full = vec!["log".to_string()];
    if let Some(g) = &args.group {
        full.push("-g".to_string());
        full.push(g.clone());
    }
    if let Some(lines) = args.lines {
        full.push("--lines".to_string());
        full.push(lines.to_string());
    }
    if args.full {
        full.push("--full".to_string());
    }
    if args.json {
        full.push("--json".to_string());
    }
    full.extend(args.args.clone());
    ctx.pueue.passthrough(&full)
}

fn compute_cli_log_per_task_bytes(full: bool, max_bytes: usize, task_count: usize) -> usize {
    if full {
        usize::MAX
    } else if task_count > 1 {
        DEFAULT_CLI_LOG_MULTI_TOTAL_BYTES
            .checked_div(task_count)
            .map_or(max_bytes, |share| share.max(512).min(max_bytes))
    } else {
        max_bytes
    }
}

fn render_log_targets(
    ctx: &AppContext,
    args: &LogArgs,
    tasks: &BTreeMap<u64, PueueTaskInfo>,
    target_ids: &[u64],
    omitted_tasks: usize,
    lines: usize,
    per_task_bytes: usize,
) -> Result<()> {
    let mut json_entries = Vec::with_capacity(target_ids.len());
    for (idx, tid) in target_ids.iter().copied().enumerate() {
        let log_res = if args.full {
            ctx.pueue.task_log_full(tid)?
        } else {
            ctx.pueue.task_log_tail(tid, lines, per_task_bytes)?
        };
        if !log_res.found {
            bail!("task {tid} not found in pueue logs");
        }
        let meta = tasks.get(&tid);
        let cmd = meta.and_then(|t| t.command.as_deref()).map(|raw| {
            if args.full_command {
                raw.to_string()
            } else {
                format_command_for_display(raw, Some(DEFAULT_COMMAND_DISPLAY_CHARS))
            }
        });

        if args.json {
            json_entries.push(serde_json::json!({
                "task_id": tid,
                "group": meta.and_then(|t| t.group.as_deref()),
                "label": meta.and_then(|t| t.label.as_deref()),
                "status": meta.map(|t| t.lifecycle.status_label()),
                "command": cmd,
                "truncated": log_res.truncated,
                "log": log_res.log,
            }));
        } else {
            if idx > 0 && !write_stdout_line("")? {
                return Ok(());
            }
            if !print_task_log_block(tid, meta, cmd.as_deref(), &log_res)? {
                return Ok(());
            }
        }
    }

    if args.json {
        let out = serde_json::json!({
            "tasks": json_entries,
            "omitted_tasks": omitted_tasks,
        });
        let _ = write_stdout_line(&serde_json::to_string_pretty(&out)?)?;
    } else if omitted_tasks > 0 {
        let _ = write_stdout_line(&format!(
            "... ({omitted_tasks} other task(s) omitted; specify task ID(s) or --limit N)"
        ))?;
    }
    Ok(())
}

fn resolve_log_target_ids(
    tasks: &BTreeMap<u64, PueueTaskInfo>,
    explicit_ids: Option<&[u64]>,
    group: Option<&str>,
    explicit_limit: Option<usize>,
) -> (Vec<u64>, usize) {
    if let Some(ids) = explicit_ids {
        return (ids.to_vec(), 0);
    }

    let mut matching: Vec<&PueueTaskInfo> = tasks
        .values()
        .filter(|t| group.is_none_or(|g| t.group.as_deref() == Some(g)))
        .collect();
    matching.sort_by_key(|t| t.id);

    if matching.is_empty() {
        return (Vec::new(), 0);
    }

    let selected: Vec<u64> = if group.is_none() {
        // Prefer started active tasks (Running/Paused); otherwise most recent Done tasks
        // so unstarted Queued/Stashed tasks never hide a freshly failed job's log.
        let started_active: Vec<u64> = matching
            .iter()
            .filter(|t| matches!(t.lifecycle, TaskLifecycle::Running | TaskLifecycle::Paused))
            .map(|t| t.id)
            .collect();
        if started_active.is_empty() {
            let done_ids: Vec<u64> = matching
                .iter()
                .filter(|t| matches!(t.lifecycle, TaskLifecycle::Done(_)))
                .map(|t| t.id)
                .collect();
            let cap = explicit_limit.unwrap_or(1);
            if done_ids.is_empty() {
                let all_ids: Vec<u64> = matching.iter().map(|t| t.id).collect();
                take_tail_ids(&all_ids, cap)
            } else {
                take_tail_ids(&done_ids, cap)
            }
        } else {
            let cap = explicit_limit.unwrap_or(DEFAULT_CLI_LOG_TASK_LIMIT);
            take_tail_ids(&started_active, cap)
        }
    } else {
        let cap = explicit_limit.unwrap_or(DEFAULT_CLI_LOG_TASK_LIMIT);
        let started_or_done: Vec<u64> = matching
            .iter()
            .filter(|t| {
                matches!(
                    t.lifecycle,
                    TaskLifecycle::Running | TaskLifecycle::Paused | TaskLifecycle::Done(_)
                )
            })
            .map(|t| t.id)
            .collect();
        if started_or_done.is_empty() {
            let all_ids: Vec<u64> = matching.iter().map(|t| t.id).collect();
            take_tail_ids(&all_ids, cap)
        } else {
            take_tail_ids(&started_or_done, cap)
        }
    };

    let omitted = matching.len().saturating_sub(selected.len());
    (selected, omitted)
}

fn take_tail_ids(ids: &[u64], cap: usize) -> Vec<u64> {
    let start = ids.len().saturating_sub(cap);
    ids.get(start..).unwrap_or(&[]).to_vec()
}

fn print_task_log_block(
    tid: u64,
    meta: Option<&PueueTaskInfo>,
    cmd: Option<&str>,
    log_res: &crate::pueue::TaskLogResult,
) -> Result<bool> {
    let group = sanitize_single_line(meta.and_then(|t| t.group.as_deref()).unwrap_or("-"));
    let status = sanitize_single_line(meta.map_or("Unknown", |t| t.lifecycle.status_label()));
    let label = sanitize_single_line(meta.and_then(|t| t.label.as_deref()).unwrap_or("-"));
    let dur = format_duration_short(meta.and_then(|t| t.duration_secs));
    let header = format!("=== Task #{tid} [{group}] {status} (label={label}, dur={dur}) ===");
    if !write_stdout_line(&header)? {
        return Ok(false);
    }
    if let Some(c) = cmd
        && !write_stdout_line(&format!("cmd: {}", sanitize_single_line(c)))?
    {
        return Ok(false);
    }
    if log_res.log.is_empty() {
        return write_stdout_line("(no output)");
    }
    if log_res.truncated && !write_stdout_line("(truncated to trailing output)")? {
        return Ok(false);
    }
    write_stdout_line(&log_res.log)
}

fn cmd_hook(ctx: &AppContext, action: HookAction) -> Result<i32> {
    let mut store = ctx.open_store()?;
    match action {
        HookAction::Set(args) => cmd_hook_set(&mut store, args)?,
        HookAction::List { json } => cmd_hook_list(&store, json)?,
        HookAction::Rm { alias, json } => cmd_hook_rm(&mut store, &alias, json)?,
        HookAction::Prune {
            watch_retention_days,
            json,
        } => cmd_hook_prune(&mut store, watch_retention_days, json)?,
    }
    Ok(0)
}

fn cmd_hook_set(store: &mut crate::store::StateStore, args: HookSetArgs) -> Result<()> {
    if args.json_stdin == args.url_stdin {
        bail!(
            "specify exactly one of --url-stdin or --json-stdin (webhook URLs and secrets are never accepted as CLI arguments to avoid `ps` exposure)"
        );
    }

    let mut stdin_buf = String::new();
    io::stdin()
        .take(MAX_STDIN_SECRET_BYTES_U64.saturating_add(1))
        .read_to_string(&mut stdin_buf)
        .context("failed to read hook configuration from stdin")?;
    if stdin_buf.len() > MAX_STDIN_SECRET_BYTES {
        bail!("stdin input exceeds maximum allowed size");
    }

    let secret_from_file = match &args.secret_file {
        Some(path) => {
            let s = read_secret_file_utf8(path, MAX_STDIN_SECRET_BYTES)?;
            let trimmed = s.trim_end_matches(['\r', '\n']).to_string();
            if trimmed.is_empty() {
                bail!("secret file {} is empty", path.display());
            }
            Some(SecretString::new(trimmed))
        }
        None => None,
    };

    let (url, secret, header, prefix, encoding, ttl_days, overwrite) = if args.json_stdin {
        let parsed: HookStdinJson = serde_json::from_str(&stdin_buf)
            .map_err(|_| anyhow::anyhow!("failed to parse JSON object from stdin"))?;
        let enc = match args.encoding.as_deref().or(parsed.encoding.as_deref()) {
            Some(e) => Some(SignatureEncoding::parse(e)?),
            None => None,
        };
        (
            SecretString::new(parsed.url),
            secret_from_file.or_else(|| parsed.secret.map(SecretString::new)),
            args.header.or(parsed.header),
            args.prefix.or(parsed.prefix),
            enc,
            args.ttl_days.or(parsed.ttl_days),
            args.overwrite || parsed.overwrite,
        )
    } else {
        let enc = match args.encoding.as_deref() {
            Some(e) => Some(SignatureEncoding::parse(e)?),
            None => None,
        };
        (
            SecretString::new(stdin_buf.trim().to_string()),
            secret_from_file,
            args.header,
            args.prefix,
            enc,
            args.ttl_days,
            args.overwrite,
        )
    };

    let info = store.upsert_hook(HookUpsertParams {
        alias: args.alias,
        url,
        secret,
        header,
        prefix,
        encoding,
        ttl_days,
        overwrite,
    })?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        println!(
            "hook '{}' saved (url={}, secret={}, header={}, prefix={}, expires_at={})",
            info.alias,
            info.url_masked,
            if info.has_secret { "set" } else { "none" },
            info.header,
            info.prefix,
            info.expires_at.as_deref().unwrap_or("never"),
        );
    }
    Ok(())
}

fn cmd_hook_list(store: &crate::store::StateStore, json: bool) -> Result<()> {
    let hooks = store.list_hooks()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&hooks)?);
    } else if hooks.is_empty() {
        println!("No hooks registered.");
    } else {
        for h in hooks {
            println!(
                "{}\t{}\tsecret={}\theader={}\texpires={}{}",
                h.alias,
                h.url_masked,
                if h.has_secret { "yes" } else { "no" },
                h.header,
                h.expires_at.as_deref().unwrap_or("never"),
                if h.expired { " [EXPIRED]" } else { "" },
            );
        }
    }
    Ok(())
}

fn cmd_hook_rm(store: &mut crate::store::StateStore, alias: &str, json: bool) -> Result<()> {
    let (deleted, cancelled) = store.remove_hook(alias)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "alias": alias,
                "deleted": deleted,
                "cancelled_watchers": cancelled,
            }))?
        );
    } else if deleted {
        println!("hook '{alias}' removed (cancelled {cancelled} active watcher(s))");
    } else {
        println!("hook '{alias}' not found");
    }
    Ok(())
}

fn cmd_hook_prune(
    store: &mut crate::store::StateStore,
    watch_retention_days: u32,
    json: bool,
) -> Result<()> {
    let summary = store.prune(watch_retention_days)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "pruned {} expired hook(s), cancelled {} active watcher(s), removed {} inactive watcher(s)",
            summary.expired_hooks_removed,
            summary.active_watchers_cancelled,
            summary.inactive_watchers_removed,
        );
    }
    Ok(())
}

fn cmd_watch(ctx: &AppContext, action: WatchAction) -> Result<i32> {
    let mut store = ctx.open_store()?;
    match action {
        WatchAction::Add(args) => cmd_watch_add(ctx, &mut store, args)?,
        WatchAction::List { all, limit, json } => cmd_watch_list(&store, all, limit, json)?,
        WatchAction::Cancel { watch_id, json } => cmd_watch_cancel(&mut store, &watch_id, json)?,
        WatchAction::Retry { watch_id, json } => {
            cmd_watch_retry(ctx, &mut store, watch_id.as_deref(), json)?;
        }
    }
    Ok(0)
}

fn cmd_watch_add(
    ctx: &AppContext,
    store: &mut crate::store::StateStore,
    args: WatchAddArgs,
) -> Result<()> {
    let task_ids = parse_task_id_list(&args.tasks)
        .map_err(|_| anyhow::anyhow!("invalid --tasks id list: {}", args.tasks))?;
    let thread_id = args.thread_id.or_else(current_thread_id_from_env);
    if let Some(tid) = &thread_id {
        validate_thread_id(tid)?;
        if ctx.config.effective_router_thread_id().as_deref() == Some(tid.as_str()) {
            bail!("refusing to target router_thread_id '{tid}' for completion notifications");
        }
    }
    let hook = if let Some(explicit) = args.hook {
        explicit
    } else if let Some(default_h) = ctx.config.effective_default_hook() {
        if thread_id.is_none() {
            bail!(
                "--thread-id (or T3CODE_THREAD_ID) is required when using `default_hook` '{default_h}'; pass --hook explicitly for direct webhooks"
            );
        }
        default_h
    } else {
        bail!("--hook is required (or configure `default_hook` in config.toml)");
    };
    validate_alias(&hook)?;
    let mode = WatchMode::parse(&args.mode)?;
    let res = add_watch_and_evaluate(
        store,
        &ctx.pueue,
        &ctx.webhook,
        WatchSpec {
            hook_alias: &hook,
            task_ids: &task_ids,
            mode,
            label: args.label,
            thread_id,
            log_tail_lines: args.log_tail_lines,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "watch {} created (hook={}, mode={}, tasks={:?}, state={})",
            res.watcher.id,
            res.watcher.hook_alias,
            res.watcher.mode.as_str(),
            res.watcher.task_ids,
            res.watcher.state,
        );
        for d in &res.immediate_dispatches {
            println!(
                "  immediate dispatch {}: event={} outcome={} delivered={} status={:?}",
                d.dispatch_id, d.event, d.outcome, d.delivered, d.http_status
            );
        }
    }
    Ok(())
}

fn cmd_watch_list(
    store: &crate::store::StateStore,
    all: bool,
    limit: usize,
    json: bool,
) -> Result<()> {
    let mut watchers = store.list_watchers(all)?;
    let total = watchers.len();
    if limit > 0 && watchers.len() > limit {
        watchers.truncate(limit);
    }
    let omitted = total.saturating_sub(watchers.len());
    if json {
        let _ = write_stdout_line(&serde_json::to_string_pretty(&watchers)?)?;
    } else if watchers.is_empty() {
        let _ = write_stdout_line("No watchers found.")?;
    } else {
        for w in watchers {
            let delivery = w.delivery_status.as_deref().unwrap_or("-");
            let http = w
                .last_http_status
                .map_or_else(|| "-".to_string(), |s| s.to_string());
            let line = format!(
                "{}\tstate={}\tdelivery={}\thttp={}\tmode={}\thook={}\ttasks={:?}\tlabel={}",
                w.id,
                w.state,
                delivery,
                http,
                w.mode.as_str(),
                w.hook_alias,
                w.task_ids,
                w.label.as_deref().unwrap_or("-"),
            );
            if !write_stdout_line(&line)? {
                return Ok(());
            }
        }
        if omitted > 0 {
            let _ = write_stdout_line(&format!(
                "Showing {} of {total} watchers ({omitted} omitted; use --limit 0 for all).",
                total.saturating_sub(omitted)
            ))?;
        }
    }
    Ok(())
}

fn cmd_watch_cancel(
    store: &mut crate::store::StateStore,
    watch_id: &str,
    json: bool,
) -> Result<()> {
    let cancelled = store.cancel_watcher(watch_id)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "watch_id": watch_id,
                "cancelled": cancelled,
            }))?
        );
    } else if cancelled {
        println!("watch '{watch_id}' cancelled");
    } else {
        println!("watch '{watch_id}' not active or not found");
    }
    Ok(())
}

fn cmd_watch_retry(
    ctx: &AppContext,
    store: &mut crate::store::StateStore,
    watch_id: Option<&str>,
    json: bool,
) -> Result<()> {
    let dispatches = retry_failed_dispatches(store, &ctx.webhook, watch_id)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "retried": dispatches.len(),
                "dispatches": dispatches,
            }))?
        );
    } else if dispatches.is_empty() {
        println!("No failed or expired dispatches to retry.");
    } else {
        for d in dispatches {
            println!(
                "retry dispatch {}: watch={} hook={} delivered={} status={:?} attempts={} err={}",
                d.dispatch_id,
                d.watch_id,
                d.hook_alias,
                d.delivered,
                d.http_status,
                d.attempts,
                d.error.as_deref().unwrap_or("-"),
            );
        }
    }
    Ok(())
}

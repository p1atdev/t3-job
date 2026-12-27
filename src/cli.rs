use std::io::{self, Read};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;

use crate::AppContext;
use crate::config::{current_thread_id_from_env, parse_env_assignment};
use crate::fs_sec::{read_secret_file_utf8, read_secure_tail_lines};
use crate::pueue::{SubmitRequest, parse_priority, parse_task_id_list, prepare_pueue_add};
use crate::router::{DEFAULT_ROUTER_BIND, DEFAULT_ROUTER_MODEL, RouterConfig, RouterServer};
use crate::security::{SecretString, SignatureEncoding, validate_alias, validate_thread_id};
use crate::store::{DEFAULT_LOG_TAIL_LINES, HookUpsertParams, WatchMode};
use crate::watcher::{
    WatchSpec, add_watch_and_evaluate, handle_pueue_callback, retry_failed_dispatches,
};

const MAX_STDIN_SECRET_BYTES: usize = 64 * 1024;
const MAX_STDIN_SECRET_BYTES_U64: u64 = 64 * 1024;
const DEFAULT_WATCH_RETENTION_DAYS: u32 = 14;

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
    /// Show queue status (forwards arguments to `pueue status`)
    Status {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show task logs (forwards arguments to `pueue log`)
    Log {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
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
    /// Show last N completed jobs as JSONL (default: 20)
    History {
        /// Number of most recent entries to print
        limit: Option<String>,
    },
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
        Commands::Status { args } => {
            let mut full = vec!["status".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
        Commands::Log { args } => {
            let mut full = vec!["log".to_string()];
            full.extend(args);
            ctx.pueue.passthrough(&full)
        }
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
        Commands::History { limit } => cmd_history(&ctx, limit.as_deref()),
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

fn cmd_history(ctx: &AppContext, limit_raw: Option<&str>) -> Result<i32> {
    let limit: usize = match limit_raw {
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
    if limit == 0 {
        return Ok(0);
    }

    // [P1-7 & R2-P2-1] When T3_JOB_HISTORY_FILE / RACING_JOB_HISTORY_FILE is explicitly overridden,
    // inspect via symlink_metadata so dangling symlinks are fail-closed rejected.
    if ctx.paths.history_path_overridden {
        return print_history_file(&ctx.paths.history_path, limit);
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
                for r in rows {
                    println!("{}", serde_json::to_string(&r)?);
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

    print_history_file(&ctx.paths.history_path, limit)
}

fn print_history_file(path: &std::path::Path, limit: usize) -> Result<i32> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("No job history yet ({})", path.display());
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
        println!("{line}");
    }
    Ok(0)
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
        WatchAction::List { all, json } => cmd_watch_list(&store, all, json)?,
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

fn cmd_watch_list(store: &crate::store::StateStore, all: bool, json: bool) -> Result<()> {
    let watchers = store.list_watchers(all)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&watchers)?);
    } else if watchers.is_empty() {
        println!("No watchers found.");
    } else {
        for w in watchers {
            let delivery = w.delivery_status.as_deref().unwrap_or("-");
            let http = w
                .last_http_status
                .map_or_else(|| "-".to_string(), |s| s.to_string());
            println!(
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

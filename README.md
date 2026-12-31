# `t3-job`

Project-agnostic Rust (`edition = "2024"`, MSRV `1.88`) job manager wrapping [`pueue`](https://github.com/Nukesor/pueue) with **T3 Code auto-resume**, an **MCP stdio server** (`t3-job mcp`), and a built-in **deterministic LLM-free router** (`t3-job router`).

Designed so AI agents in T3 Code can enqueue heavy workloads (GPU training, large evaluations, backtests, batch builds), **end their turn cleanly with zero polling**, and be **automatically woken up in the exact same thread** the moment all jobs succeed or any job fails fast.

### Highlights
- **Zero-polling auto-resume**: End the agent turn immediately after `job_submit`; `t3-job` wakes the originating thread on completion or fail-fast with structured task status and failure `log_tail`.
- **Two auto-resume modes**: One-time shared **Deterministic Router** (`default_hook = "router"`, works without T3 Connect, zero per-thread setup, zero LLM tokens) or **Direct Per-Thread Webhooks**.
- **Shared resource isolation**: Exclusive `flock` GPU locking on GPU groups and automatic `CUDA_VISIBLE_DEVICES=""` hiding on CPU groups.
- **CLI + MCP parity**: 6 MCP tools (`job_submit`, `job_bind_hook`, `job_watch`, `job_status`, `job_log`, `job_cancel`) share the exact same core, validation, and SQLite state as the CLI.
- **Hardened by default**: `0700`/`0600` `O_NOFOLLOW` state files, secret redaction everywhere, fail-closed URL/proxy policy, and Bearer-authenticated loopback-only router with atomic at-most-once dispatch.

### Auto-Resume Modes at a Glance

| Mode | Requires T3 Connect? | Per-thread setup | LLM tokens / cost | Best for |
|---|---|---|---|---|
| **Deterministic Router (`default_hook = "router"`)** *(Recommended)* | No (uses T3 loopback webhook) | **None** (auto-uses `T3CODE_THREAD_ID`) | **0** (deterministic Rust server) | Daily multi-thread workflows |
| **Direct Per-Thread Webhook** | Yes (to return `webhookUrl` from `schedule_task`) | Once per thread (`schedule_task` + `job_bind_hook`) | **0** | Environments using T3 Connect directly without a router thread |

---

## Architecture

### Recommended Flow: Zero-Setup Deterministic Router (`default_hook = "router"`)

```text
Originating T3 Code Thread (Agent)
  │  1. MCP `job_submit` (or `t3-job submit`) -> enqueues via `pueue add`
  │     Auto-records `T3CODE_THREAD_ID` & registers `router` watcher in SQLite (0600, WAL)
  │  2. Agent ends turn immediately (zero polling / zero `sleep`!)
  ▼
pueued (systemd --user)
  │  Runs job with group guards:
  │   - GPU groups: exclusive `flock -o` lock + POSIX `-` argv guard
  │   - CPU groups: `CUDA_VISIBLE_DEVICES=""` + POSIX `-` argv guard
  │  On task exit -> invokes `t3-job callback {{ id }} {{ exit_code }}`
  ▼
t3-job callback
  │  1. Reads structured task metadata from `pueue status --json`
  │  2. Appends `Done` record to SQLite + `history.jsonl` (0600, O_NOFOLLOW)
  │  3. Evaluates active watchers atomically (`BEGIN IMMEDIATE`: `active -> dispatching -> delivered | delivery_failed`)
  │  4. Persists `dispatch_id`, capped failure `log_tail` (<=30 lines, <=8 KiB), & POSTs loopback webhook to T3 Code
  ▼
Pinned Router Thread in T3 Code (OpenCode -> `t3-job router` on 127.0.0.1:18789)
  │  1. T3 triggers webhook prompt `dispatch_id={{body.dispatch_id}}`
  │  2. `t3-job router` validates Bearer token + `dispatch_id` in SQLite (atomic at-most-once claim)
  │  3. Deterministically emits allowlisted `t3_thread_send(threadId=<originating>, mode="auto")` (no LLM inference)
  ▼
Originating T3 Code Thread automatically wakes up with structured `[t3-job]` results!
```

> **Direct Per-Thread Webhook mode** skips the pinned router thread: `t3-job callback` POSTs directly (with optional HMAC-SHA256 signature) to a thread-bound webhook registered via `job_bind_hook` / `t3-job hook set`.

---

## Prerequisites & Installation

### Prerequisites
- **Rust toolchain**: `rustc` / `cargo` `>= 1.88` (`edition = "2024"`)
- **`pueue` & `pueued`**: Local task queue daemon
- **`flock`** (`util-linux`): Required for GPU-locked groups (`gpu_lock = true`)
- **Linux (`systemd --user`)**: Recommended for running `pueued` and `t3-job router` as user services

### Build & Install

```bash
# Build and install single binary to ~/.local/bin/t3-job
cargo install --path . --root ~/.local --force
# or: cargo build --release --locked && install -m 0755 target/release/t3-job ~/.local/bin/t3-job
```

### Configure `t3-job` (Optional)

```bash
install -d -m 0700 ~/.config/t3-job ~/.local/state/t3-job
install -m 0600 ops/config.toml.example ~/.config/t3-job/config.toml
```

If `~/.config/t3-job/config.toml` is absent, safe defaults (`gpu:1`, `cpu-heavy:1`, `cpu-light:2`, `default:1`, `default_group = "cpu-light"`) are used automatically.

> **GPU lock precedence**: `T3_JOB_GPU_LOCK` > `config.gpu_lock_path` > `${XDG_RUNTIME_DIR:-/run/user/<uid>}/t3-job-gpu.lock`.

### Configure `pueued`

Set `daemon.callback` in `~/.config/pueue/pueue.yml` (see [`ops/pueue.yml.example`](ops/pueue.yml.example) and [`ops/pueued.service.example`](ops/pueued.service.example)):

```yaml
daemon:
  callback: "t3-job callback {{ id }} {{ exit_code }}"
```

> **Note on running queues**: Reloading or restarting `pueued.service` kills currently running tasks. Only update `pueue.yml` and restart `pueued` when the queue is idle (`t3-job status`). Keep `UnsetEnvironment=T3CODE_THREAD_ID T3_JOB_DEFAULT_HOOK` in `pueued.service` so background jobs never inherit a stale thread ID.

Initialize queue groups idempotently:

```bash
t3-job setup-groups
```

---

## T3 Code Integration

### Step 1: Register `t3-job` as a T3 Code MCP Server

Register the stdio MCP server in T3 Code (via `t3_mcp_server_update` in a T3 thread, or T3 Settings):

- **Command**: `/home/<user>/.local/bin/t3-job` (or `t3-job` if `~/.local/bin` is on `PATH`)
- **Args**: `["mcp"]`

| MCP Tool | Purpose |
|---|---|
| `job_submit` | Enqueue 1 or more commands (`command` or `jobs[]`); auto-attaches `default_hook` watcher unless `watch_mode: "none"` |
| `job_watch` | `add` / `list` (bounded by `limit`, default 50) / `cancel` / `retry` completion join watchers (including `delivery_status` visibility) |
| `job_status` | Bounded queue groups, full `summary` counts, active tasks + recent done tasks (unwrapped/truncated commands, filterable by `state` / `group` / `task_ids` / `limit`), and optional `active_watchers` |
| `job_log` | Trailing task log with line (`1..=500`) and byte (`64..=65536`) caps |
| `job_cancel` | Kill task(s), cancel a watcher, or remove a hook alias |
| `job_bind_hook` | Register/update a webhook URL (+ optional HMAC secret/header/prefix/encoding/TTL/overwrite) under an alias |

### Step 2A (Recommended): Zero-Setup Auto-Resume via `t3-job router`

Wire **one** shared loopback webhook to `t3-job`'s built-in deterministic OpenAI-compatible router so every T3 thread gets automatic resume without per-thread webhook setup or T3 Connect:

1. **Generate a `0600` Bearer key and start `t3-job-router.service` (`systemd --user`)**:
   ```bash
   install -d -m 0700 ~/.config/t3-job
   umask 077 && openssl rand -hex 32 > ~/.config/t3-job/router.key
   cp ops/t3-job-router.service.example ~/.config/systemd/user/t3-job-router.service
   systemctl --user daemon-reload
   systemctl --user enable --now t3-job-router.service
   curl -sS http://127.0.0.1:18789/health
   ```
   (`t3-job router` requires `--api-key-file` or `T3_JOB_ROUTER_API_KEY` by default; pass `--allow-unauthenticated` only if you explicitly want unauthenticated loopback access. Keep `UnsetEnvironment=T3CODE_THREAD_ID` in the service unit.)

2. **Add an OpenCode custom OpenAI-compatible provider** in `~/.config/opencode/opencode.jsonc` (`chmod 600 ~/.config/opencode/opencode.jsonc` since it stores `apiKey`):
   ```jsonc
   {
     "$schema": "https://opencode.ai/config.json",
     "providers": {
       "t3-job-router": {
         "name": "t3-job Router",
         "package": "@opencode/ai/providers/openai-compatible",
         "settings": {
           "baseURL": "http://127.0.0.1:18789/v1",
           "apiKey": "<contents of ~/.config/t3-job/router.key>"
         },
         "models": {
           "t3-job-router": {}
         }
       }
     }
   }
   ```

3. **Create one pinned router thread in T3 Code**:
   - Provider/model: OpenCode → `t3-job-router`, runtime mode: `full-access`.
   - Attach one **Webhook Scheduled Task** to that thread:
     - `bindToCurrentThread: true`, `freshSession: true`
     - `dedupe.replayKey: "{{body.dispatch_id}}"`
     - `prompt: "dispatch_id={{body.dispatch_id}}"` (T3 Code's `<webhook-data-...>` wrapping is parsed automatically)
   - Copy the loopback webhook URL from T3 Settings and register it once under the `router` alias:
     ```bash
     printf '%s\n' 'http://127.0.0.1:<port>/...' | t3-job hook set router --url-stdin --ttl-days 0
     ```

4. **Enable `default_hook` and self-routing protection in `~/.config/t3-job/config.toml`**:
   ```toml
   default_hook = "router"
   router_thread_id = "<pinned-router-thread-id>"
   ```
   (`router_thread_id` prevents accidental self-routing if anything ever runs inside the router thread; you can also pass `--router-thread-id` to `t3-job router`.)

`t3-job router` works across all T3 Code / OpenCode tool schemas: direct `t3_thread_send`, deferred `tool_call` / `tool_search`, and OpenCode Code Mode `execute` (both JSON and SSE streaming responses).

### Step 2B (Alternative): Direct Per-Thread Webhook (Requires T3 Connect)

If you use T3 Connect and prefer direct thread-local webhooks without a router thread:

1. **Once per thread**, call T3 Code's `schedule_task` (`webhookUrl` is returned at creation time only when T3 Connect and run permission are enabled):
   ```json
   {
     "title": "t3-job completion callback",
     "bindToCurrentThread": true,
     "schedule": {
       "type": "webhook",
       "dedupe": { "replayKey": "{{body.dispatch_id}}" },
       "signature": {
         "header": "X-T3-Job-Signature",
         "encoding": "hex",
         "prefix": "sha256=",
         "secret": "<generated-random-secret>"
       }
     },
     "prompt": "t3-job webhook received: inspect the payload, review failed log_tail or continue the next stage."
   }
   ```
2. **Bind the returned `webhookUrl`** under a thread-specific alias via MCP `job_bind_hook` (so parallel threads never overwrite each other; rebinding an alias with active watchers fails closed unless `overwrite: true`):
   ```json
   {
     "alias": "thread-74c4c7",
     "webhook_url": "<webhookUrl from schedule_task>",
     "secret": "<same secret>",
     "header": "X-T3-Job-Signature",
     "prefix": "sha256=",
     "ttl_days": 14
   }
   ```
3. **Pass `hook_alias: "thread-74c4c7"`** to `job_submit` (or `--watch-hook thread-74c4c7` on CLI) and end the turn.

---

## Agent Day-to-Day Usage (Zero-Polling Workflow)

Once `default_hook = "router"` is enabled, an agent in any T3 thread needs **zero setup**:

### 1. Submit one or more jobs and end the turn

```json
{
  "jobs": [
    { "group": "gpu", "label": "fold-0", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "0"] },
    { "group": "gpu", "label": "fold-1", "cwd": "/path/to/project", "command": ["uv", "run", "python", "train.py", "--fold", "1"] }
  ],
  "watch_mode": "all-or-fail",
  "watch_label": "cv-run-01"
}
```

`t3-job` records `T3CODE_THREAD_ID`, attaches the `router` watcher, and immediately returns task IDs + `watch_id`. The agent simply ends its turn — **no `schedule` timer, no `sleep`, no polling**.

### 2. Multi-stage dependent pipelines (single combined wake-up)

When chaining jobs via `after` / `--after` across separate calls, opt out of per-job watchers on intermediate submits and attach **one** combined barrier at the end:

```bash
id1=$(t3-job submit -g gpu -l train-1 --watch-mode none -- uv run python train.py)
id2=$(t3-job submit -g cpu-heavy -l eval-1 --after "$id1" --watch-mode none -- uv run python eval.py)
t3-job watch add --tasks "$id1,$id2" --mode all-or-fail --label "train+eval" --json
```

### Watcher Modes & Semantics

| Mode | Behavior |
|---|---|
| `all-or-fail` *(default)* | Fires once with `job.watch.succeeded` when **all** tasks succeed, or immediately with `job.watch.failed` (plus failing `log_tail` `<=30` lines / `<=8 KiB`) on the **first** failure (`Failed` / `FailedToSpawn` / `Killed` / `DependencyFailed`) |
| `all` | Waits until every task reaches a terminal state, then fires once |
| `each` | Fires on every individual task completion (each dispatch gets a unique `dispatch_id`) |
| `none` | Submit only; opts out of `default_hook` (can also disable globally per shell via `T3_JOB_DEFAULT_HOOK=none`) |

- **Race-free**: If tasks already finished before `watch add` completes, `add_watch_and_evaluate` dispatches immediately.
- **State transitions**: `active` → `dispatching` → `delivered` (or `delivery_failed` if unreachable after retries; recoverable via `t3-job watch retry` or MCP `job_watch(action: "retry")`).
- **Headers & deduplication**: Every webhook POST carries `body.dispatch_id` and header `X-T3-Job-Dispatch-Id`.

---

## CLI Quick Reference

```bash
# Submit a single job (with `default_hook = "router"` in a T3 thread, watcher is auto-attached)
t3-job submit -g gpu -l quick-train --json -- uv run python train.py

# Submit without watcher (opt out of `default_hook`)
t3-job submit -g cpu-light -l one-off --watch-mode none -- echo hello

# Submit with explicit hook & mode
t3-job submit -g gpu -l quick-train --watch-hook thread-74c4c7 --watch-mode all-or-fail -- python train.py

# Manage hooks safely via stdin/file (never pass URL or secret as CLI args)
printf '%s\n' '{"webhook_url":"https://...","secret":"...","ttl_days":14}' \
  | t3-job hook set thread-74c4c7 --json-stdin
printf '%s\n' 'http://127.0.0.1:8787/hook' \
  | t3-job hook set local --url-stdin --secret-file ~/.config/t3-job/local.secret
t3-job hook list
t3-job hook prune
t3-job hook rm thread-74c4c7

# Manage watchers
t3-job watch add --tasks 12,13 --mode all-or-fail --label "train+eval" --json
t3-job watch list
t3-job watch list --all
t3-job watch retry
t3-job watch cancel w_...

# Queue operations (bounded, agent-friendly output by default; pass --raw for raw pueue passthrough)
t3-job status                 # group summaries + active tasks + 10 most recent done tasks
t3-job status --active        # active (Running/Queued/Paused/Stashed/Locked) tasks only
t3-job status --failed -n 20  # 20 most recent failed tasks
t3-job status --all           # all tasks (use --full-command to keep internal wrapper)
t3-job status --json          # structured JSON (same compact shape as MCP job_status)
t3-job status --raw           # raw `pueue status` table passthrough
t3-job log 12                 # bounded trailing log (50 lines / 16 KiB, unwrapped command header)
t3-job log 12 --full          # full log output for explicit task ID(s)
t3-job log -g gpu --limit 3   # bounded logs for the 3 most recent tasks in group `gpu`
t3-job follow 12
t3-job wait 12
t3-job kill 12
t3-job pause --wait gpu
t3-job start gpu
t3-job clean
t3-job history 20             # JSONL with unwrapped commands (capped at 200 unless --all; --full-command for raw)
```

---

## Configuration, Environment Variables & Files

### Environment Variables

| Variable | Effect |
|---|---|
| `T3CODE_THREAD_ID` | Set automatically by T3 Code; recorded on watchers for router auto-resume |
| `T3_JOB_CONFIG` | Override config path (default: `~/.config/t3-job/config.toml`) |
| `T3_JOB_STATE_DIR` | Override state directory (default: `~/.local/state/t3-job`) |
| `T3_JOB_DEFAULT_HOOK` | Override `default_hook` in `config.toml`; set to `none`, `off`, or empty to disable auto-watch |
| `T3_JOB_ROUTER_THREAD_ID` | Override `router_thread_id` deny-list in `config.toml` |
| `T3_JOB_ROUTER_API_KEY` | Bearer key for `t3-job router` (alternative to `--api-key-file`) |
| `T3_JOB_GPU_LOCK` | Override shared GPU flock path (highest precedence over `config.gpu_lock_path`) |
| `T3_JOB_HISTORY_FILE` | Override `history.jsonl` path (parent dir is never `chmod`ed) |
| `T3_JOB_WEBHOOK_RETRY_MS` | Base retry backoff in ms for webhook POSTs (single integer, capped at `2000`; schedule `[b, 4b, 10b]`, default `500` -> 500ms / 2s / 5s) |
| `PUEUE_BIN` | Override `pueue` binary path (takes precedence over `config.pueue_bin`) |

### Files & Permissions

| Path | Mode | Purpose |
|---|---|---|
| `~/.config/t3-job/config.toml` | `0600` | Queue groups, `default_hook`, `router_thread_id`, `default_env`, `profiles` |
| `~/.config/t3-job/router.key` | `0600` | Bearer token for `t3-job router` (`O_NOFOLLOW`, regular file) |
| `~/.local/state/t3-job/` | `0700` | State directory |
| `~/.local/state/t3-job/state.sqlite3` | `0600` | Hooks, watchers, dispatches, and job history (WAL mode) |
| `~/.local/state/t3-job/history.jsonl` | `0600` | Append-only JSONL completion log (`O_NOFOLLOW`) |
| `${XDG_RUNTIME_DIR}/t3-job-gpu.lock` | — | Default exclusive `flock` file for GPU-locked groups |

---

## Security Model

- **State & secret hygiene**: `~/.local/state/t3-job/` is `0700`; `state.sqlite3` (including `-wal`/`-shm`/`-journal` sidecars) and `history.jsonl` are `0600` opened with `O_NOFOLLOW` and regular-file checks (symlinks and FIFOs are rejected). CLI `hook set` rejects URL/secret positional arguments and only reads from `--url-stdin`, `--json-stdin`, or `--secret-file` (`0600`, `O_NOFOLLOW`, non-empty).
- **Fail-closed webhook transport**: Only `https://...` and loopback `http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...` are permitted. Loopback requests unconditionally bypass `HTTP_PROXY`/`HTTPS_PROXY`. Non-loopback plaintext `http://`, embedded credentials, reserved signature headers, and HTTP redirects (`3xx`) are rejected.
- **Redaction everywhere**: `hook list`, CLI/MCP responses, error messages, and SQLite dispatch logs mask URL paths/queries (`https://host/<redacted>`) and never emit secrets.
- **Router hardening (`t3-job router`)**:
  - Loopback-only bind (`127.0.0.1` or `[::1]`).
  - Mandatory Bearer authentication by default (SHA-256 constant-time comparison; `--allow-unauthenticated` requires explicit opt-in).
  - DNS-rebinding & CSRF defenses: rejects any `Origin` header (`403`), rejects missing or non-loopback `Host` headers, and enforces `Content-Type: application/json` (`415`) on `POST /v1/chat/completions`.
  - Deterministic SQLite `dispatch_id` verification with atomic at-most-once forwarding (`dispatches.router_forwarded_at`), cancelled-watcher rejection, `[t3-job] ` self-loop guard, `router_thread_id` deny-list, and strict tool allowlist (`t3_thread_send` only).
- **Shell safety**: Leading `-` executable names (`-c`, `-a`, `-l`) are rejected at submit time and guarded in POSIX `case` blocks (compatible with both `dash` and `bash`).

---

## Operations & Troubleshooting

- **Upgrading `t3-job` while T3 threads are running**:
  - Restart the router service after installing a new binary: `systemctl --user restart t3-job-router.service`.
  - Already-running T3 Code threads keep their existing `t3-job mcp` subprocess in memory until a new thread starts. If `config.toml` gained new fields after an upgrade, use the shell `t3-job` CLI inside those already-running threads (newly launched threads automatically spawn the updated MCP binary).
- **Checking or retrying failed notifications**:
  ```bash
  t3-job watch list --all
  t3-job watch retry
  journalctl --user -u t3-job-router.service -n 50 --no-pager
  ```
- **Health check**: `curl -sS http://127.0.0.1:18789/health` should return `200 OK` (`{"model":"t3-job-router","service":"t3-job-router","status":"ok"}`).

---

## Development & Testing

`Cargo.toml` enforces strict `rustc` + `clippy` lints (`deny` on `all`, `pedantic`, `nursery`, `cargo`, `unsafe_code`, `unwrap_used`, `expect_used`, `panic`, etc.):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
